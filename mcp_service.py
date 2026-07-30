"""
mcp_service.py — LEX-MEX v1.1
═══════════════════════════════════════════════════════════════════════
Servicio FastAPI SEPARADO y dedicado exclusivamente a servir el
servidor MCP (mcp_agentic.py). No monta ningún router del API
principal (auth, RAG, casos, pagos, etc.) — su único trabajo es
recibir tráfico MCP y hacerle proxy al API principal por HTTP,
autenticado con la API key real del Bearer token OAuth (ver v1.1).

POR QUÉ EXISTE ESTE ARCHIVO (no reutilizamos app.py):
El SDK `mcp` guarda el estado de sesión de streamable-HTTP en un dict
en memoria del proceso (confirmado leyendo
mcp/server/streamable_http_manager.py — self._server_instances). Si
este servicio corriera con más de 1 worker de Uvicorn, tendríamos el
mismo bug de "Session not found" que tenía app.py con 2 workers. Por
eso este servicio se despliega SIEMPRE con UVICORN_WORKERS=1 (ver
start_mcp.sh) — un solo proceso, cero ambigüedad de a qué worker le
tocó la sesión.

Ligero a propósito: NO importa nada de rag/, db/chroma.py, fastembed,
chromadb, pymupdf, opencv — nada de lo pesado del API principal. Solo
necesita fastapi, uvicorn, mcp, httpx y las piezas chiquitas que usa
mcp_agentic.py (auth/planes.py, agentic_routes._plan_a_pricing_publico).
Esto también significa menos RAM y arranque más rápido que si el MCP
compartiera proceso con el resto del API.

CÓMO SE EXPONE AL PÚBLICO: este servicio NO tiene dominio público
propio. app.py (el API principal) le hace de gateway/proxy
transparente en /mcp/* y en /.well-known/oauth-protected-resource/mcp
— ver la sección "MCP GATEWAY" en app.py — así que la URL pública que
ven los clientes MCP y el Directorio de Anthropic sigue siendo
https://SITE_URL/mcp/, sin cambios. Railway conecta ambos servicios
por red privada (mismo proyecto Railway); INTERNAL_API_URL debe
apuntar a esa dirección privada del servicio principal, no a la URL
pública (evita un salto extra por internet).

━━━ v1.1 — MCP OAUTH 2.0: ESTE SERVICIO ES EL RESOURCE SERVER ━━━━━
Este proceso NUNCA toca Postgres ni emite tokens — eso lo hace app.py
(el Authorization Server, ver mcp_auth_provider.py). Su único trabajo
de auth es verificar el Bearer token de cada request MCP, y para eso
NO valida nada localmente: le pregunta a app.py por HTTP interno
(POST {INTERNAL_API_URL}/mcp-oauth/introspect, protegido con
MCP_INTROSPECT_SECRET) vía _IntrospectTokenVerifier de abajo. Esto es
justo el patrón AS/RS que separa la responsabilidad sin duplicar la
lógica de validación de token en dos procesos.

Si MCP_INTROSPECT_SECRET no está configurada, este servicio arranca
igual (no es de las variables "requeridas" para vivir) pero CADA
verificación de token falla cerrado (verify_token devuelve None) — se
loggea una sola vez al arrancar, no en cada request, para no inundar
los logs.

Variables de entorno requeridas:
  INTERNAL_API_URL      URL del API principal, idealmente la de red
                         privada de Railway (ej.
                         http://lexmex-api.railway.internal:8080).
                         Fallback: SITE_URL (útil solo en local/dev).
  MCP_INTROSPECT_SECRET Secreto compartido con app.py para
                         /mcp-oauth/introspect (ver config.py). Sin
                         ella, el flujo OAuth completo queda
                         deshabilitado (fail-closed) — pero el
                         servicio arranca.
  PORT                   Puerto en el que Railway espera que escuche
                         este servicio (lo inyecta Railway solo).

Changelog:
  v1.0 (2026-07-28) — Primera versión, separa el MCP de app.py para
  resolver el 404 "Session not found" con 2 workers (ver
  mcp_agentic.py changelog v2.0 para el detalle completo).
  v1.1 (2026-07-29) — MCP OAuth 2.0 + PKCE: este servicio pasa de
  recibir X-API-Key manual por parámetro de tool a validar un Bearer
  token real vía introspección HTTP contra app.py (_IntrospectTokenVerifier).
"""

import logging
import os
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions
from pydantic import AnyHttpUrl

# Activa el modo "servicio ligero" de config.py ANTES de importarlo —
# evita que las validaciones de arranque pensadas para el monolito
# (JWT_SECRET_KEY, REDIS_URL no-localhost, STRIPE_WEBHOOK_SECRET, al
# menos 1 API key de LLM) truenen este proceso, que no las necesita.
# Efecto colateral bueno: este servicio no requiere que le copies
# NINGÚN secreto de producción a sus Variables en Railway — solo
# INTERNAL_API_URL y MCP_INTROSPECT_SECRET. Ver el porqué en config.py,
# sección "Modo servicio ligero".
os.environ.setdefault("LEXMEX_LIGHT_SERVICE", "1")

from config import SITE_URL, MCP_INTROSPECT_SECRET
from mcp_agentic import construir_mcp_server

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("lexmex.mcp_service")

# Red privada de Railway si está configurada; si no, cae a SITE_URL
# (sirve para correrlo en local apuntando al API principal en :8000).
INTERNAL_API_URL = os.getenv("INTERNAL_API_URL", SITE_URL)

if not MCP_INTROSPECT_SECRET:
    log.warning(
        "⚠️  MCP_INTROSPECT_SECRET no configurada — el flujo MCP OAuth queda "
        "deshabilitado (fail-closed: todo Bearer token se rechaza). Define "
        "esta variable en Railway (mismo valor en este servicio y en el "
        "principal) para habilitarlo."
    )


class _IntrospectTokenVerifier(TokenVerifier):
    """TokenVerifier del SDK mcp — la ÚNICA pieza de auth que vive en
    este proceso. No valida nada localmente (este servicio no tiene
    Postgres): reenvía el token a app.py por red privada y traduce su
    respuesta al AccessToken que espera FastMCP. Ver docstring del
    módulo, sección v1.1."""

    def __init__(self, cliente: httpx.AsyncClient, secreto: str):
        self._cliente = cliente
        self._secreto = secreto

    async def verify_token(self, token: str) -> AccessToken | None:
        if not self._secreto:
            return None  # fail-closed — ya se avisó una vez al arrancar

        try:
            resp = await self._cliente.post(
                "/mcp-oauth/introspect",
                json={"token": token},
                headers={"X-Introspect-Secret": self._secreto},
                timeout=10.0,
            )
        except httpx.RequestError as e:
            log.warning(f"⚠️  Introspección MCP: no se pudo alcanzar {INTERNAL_API_URL}: {e}")
            return None

        if resp.status_code != 200:
            log.warning(f"⚠️  Introspección MCP: respuesta inesperada {resp.status_code}")
            return None

        datos = resp.json()
        if not datos.get("active"):
            return None

        return AccessToken(
            token=token,
            client_id=datos.get("client_id", ""),
            scopes=datos.get("scopes") or [],
            expires_at=datos.get("expires_at"),
            subject=datos.get("subject"),
            claims=datos.get("claims"),
        )


_introspect_client = httpx.AsyncClient(base_url=INTERNAL_API_URL, timeout=None)
_token_verifier = _IntrospectTokenVerifier(_introspect_client, MCP_INTROSPECT_SECRET)

# resource_server_url usa la URL PÚBLICA (SITE_URL + /mcp), no
# INTERNAL_API_URL: es el identificador que ven los clientes MCP
# externos y el valor con el que app.py construye
# /.well-known/oauth-protected-resource/mcp (ver "MCP GATEWAY" en
# app.py) — tiene que coincidir con lo que de verdad resuelve el
# público, sin importar por dónde entre el tráfico interno.
_auth_settings = AuthSettings(
    issuer_url=AnyHttpUrl(SITE_URL),
    resource_server_url=AnyHttpUrl(f"{SITE_URL.rstrip('/')}/mcp"),
    required_scopes=["lexmex:query"],
    client_registration_options=ClientRegistrationOptions(
        enabled=True, valid_scopes=["lexmex:query"], default_scopes=["lexmex:query"],
    ),
)

mcp_server = construir_mcp_server(
    INTERNAL_API_URL, token_verifier=_token_verifier, auth_settings=_auth_settings,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info(f"🚀 MCP service iniciando | backend real: {INTERNAL_API_URL}")
    async with mcp_server.session_manager.run():
        log.info("✅ MCP session_manager arrancado (1 worker, sesiones en memoria de este único proceso)")
        yield
    await mcp_server.lexmex_http_client.aclose()
    await _introspect_client.aclose()
    log.info("🛑 MCP service apagando — clientes HTTP cerrados")


app = FastAPI(
    title="LEX-MEX MCP Service",
    description="Servicio dedicado al servidor MCP de LexMex (interno — el tráfico público entra vía proxy de app.py en /mcp).",
    lifespan=lifespan,
)


@app.get("/health")
async def health():
    """Healthcheck simple para Railway — no depende del API principal."""
    return {"status": "ok", "service": "mcp", "backend": INTERNAL_API_URL}


# El SDK mcp ya monta streamable_http_path="/" (ver mcp_agentic.py),
# así que este servicio sirve el protocolo MCP directo en su raíz —
# es app.py quien le pone el prefijo /mcp cuando hace el proxy. Con
# auth_settings configurado (v1.1), streamable_http_app() también
# monta aquí /.well-known/oauth-protected-resource/mcp — es lo que
# _mcp_well_known_gateway (app.py) proxea.
app.mount("/", mcp_server.streamable_http_app())
