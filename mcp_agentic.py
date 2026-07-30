"""
mcp_agentic.py — LEX-MEX v1.0 (nuevo)
═══════════════════════════════════════════════════════════════════════
Servidor MCP (Model Context Protocol) real para que agentes de IA
(Claude, LangChain, CrewAI, etc.) descubran y consuman LexMex.

Reemplaza el borrador en lexmex-agentic-commerce/mcp-server/server.py,
que nunca se montó, usaba planes/precios inventados ($490/$1990/$7990
MXN — no existen en el Stripe real) y devolvía respuestas 100%
hardcodeadas en vez de consultar el motor real de LexMex.

DISEÑO — este módulo NO reimplementa lógica de negocio. Cada tool es
un proxy delgado hacia endpoints públicos que YA existen y YA están
asegurados (auth, rate limit, planes, throttle) — mismo principio que
ya sigue /api/v1/consulta al reusar chat() en vez de duplicar el RAG.
Las llamadas van por httpx.ASGITransport directo al `app` en memoria:
mismo proceso, sin salir por red, sin depender de DNS/red de Railway.

DECISIÓN DE SEGURIDAD DELIBERADA (mismo razonamiento que ya está
documentado en agentic_routes.py) — NO existe un tool "comprar_plan"
ni "registrar_agente" con billing_token pre-autorizado de terceros.
Aceptar eso en un endpoint público es el patrón que usan las redes de
fraude con tarjetas robadas (probar cargos automatizados). La compra
real sigue requiriendo un humano: Google OAuth + Stripe Checkout, tal
como ya lo documenta .well-known/ai-plugin.json (onboarding_status).
Cuando el alta KYB con Stripe/OpenAI para ACP esté lista, ese flujo se
agrega aparte — no se improvisa aquí como "un tool más".

Montaje (v2.0): construir_mcp_server(api_base_url) se llama UNA VEZ,
hoy desde mcp_service.py — un proceso FastAPI SEPARADO del API
principal (app.py). Ya NO recibe la instancia `app` en memoria.

POR QUÉ CAMBIÓ (v1.0 → v2.0): el transporte streamable-HTTP del SDK
mcp guarda las sesiones en un dict de Python en memoria del proceso
(mcp/server/streamable_http_manager.py: self._server_instances).
Con app.py corriendo en 2+ workers de Uvicorn, una sesión creada en
el worker A no existe en el worker B → 404 "Session not found" en
cuanto Railway balancea la siguiente petición al otro proceso.
Confirmado leyendo el SDK: no expone ningún backend de sesión
pluggable (Redis u otro) en esta versión — el único parámetro
inyectable es `event_store`, y ese es para resumability dentro de
la MISMA sesión, no para compartir estado entre procesos.

Solución: el servidor MCP corre en su PROPIO servicio Railway, con
UVICORN_WORKERS=1 — un solo proceso, un solo dict de sesiones, sin
ambigüedad posible. app.py (el API principal, que sí se beneficia de
2 workers para picos de OCR) le hace de gateway/proxy transparente
en /mcp/* hacia este servicio por red privada de Railway, así que la
URL pública (https://SITE_URL/mcp/) no cambia — importante porque es
la URL que se registra en el Directorio MCP de Anthropic.

Consecuencia directa: ya NO se puede usar httpx.ASGITransport (eso
solo funciona llamando a un `app` en el mismo proceso). Las tools que
antes llamaban in-memory ahora llaman por HTTP real a `api_base_url`
(típicamente la URL de red privada del servicio principal en Railway,
ej. http://lexmex-api.railway.internal:8080) usando exactamente el
mismo mecanismo de auth (X-API-Key) que ya usa cualquier cliente
externo real — no se inventó ningún esquema de auth interno nuevo.

Requiere agregar a requirements.txt:  mcp>=1.28.0

Changelog:
  v1.0 (2026-07-17) — Primera versión real, en reemplazo del borrador
  nunca montado en lexmex-agentic-commerce/.
  v2.0 (2026-07-28) — Servicio MCP separado (fix del 404 de sesión con
  2 workers). ASGITransport → HTTP real vía api_base_url.
"""

import json
import logging
from urllib.parse import urlparse

import httpx
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

from config import SITE_URL
from auth.planes import PLANES
from agentic_routes import _plan_a_pricing_publico

log = logging.getLogger("lexmex")


def _tabla_precios_publica() -> dict:
    """Única fuente de verdad: PLANES (auth/planes.py) + el mismo
    transform que ya usa GET /api/v1/agents/pricing. Cero datos nuevos
    inventados aquí — si cambian los precios reales, cambian solos."""
    return {clave: _plan_a_pricing_publico(clave, datos) for clave, datos in PLANES.items()}


def _detalle_error(resp: httpx.Response) -> str:
    try:
        return resp.json().get("detail", resp.text)
    except Exception:
        return resp.text


def construir_mcp_server(
    api_base_url: str,
    token_verifier: TokenVerifier | None = None,
    auth_settings: AuthSettings | None = None,
) -> FastMCP:
    """
    Construye y devuelve el servidor MCP de LexMex. Llamar UNA sola vez
    desde mcp_service.py (proceso separado, ver docstring del módulo).

    Args:
        api_base_url: URL base del API principal de LexMex al que este
            servicio le hace HTTP real (X-API-Key incluido) para cada
            tool. En Railway, usar la URL de red privada del servicio
            principal (ej. http://lexmex-api.railway.internal:8080)
            para que la llamada nunca salga a internet público. En
            local/dev, SITE_URL (http://localhost:8000) funciona igual.
        token_verifier: (v1.1, opcional) verificador de Bearer tokens
            OAuth — ver mcp_service.py::_IntrospectTokenVerifier. Si se
            omite, el servidor MCP arranca SIN auth (retrocompatible
            con v1.0/v2.0): todas las tools quedan disponibles sin
            requerir un token, y consultar_ley_mexicana solo funciona
            si el caller pasa `api_key` explícito (ver esa tool).
        auth_settings: (v1.1, opcional) AuthSettings del SDK — issuer_url,
            resource_server_url y scopes requeridos. Debe venir junto
            con token_verifier o ninguno de los dos (el SDK exige
            ambos o ninguno cuando se pasa `auth=`).
    """
    mcp = FastMCP(
        name="lexmex-legal-mcp",
        instructions=(
            "API legal mexicana (LexMex) con leyes federales indexadas y "
            "sincronizadas con diputados.gob.mx. El acceso programático "
            "(consultar_ley_mexicana) requiere una API key real de plan VIP, "
            "obtenida por un humano en " + SITE_URL + " — hoy no existe compra "
            "100% autónoma por agentes (ver tool 'como_obtener_acceso' para el "
            "porqué). Autentícate vía OAuth (flujo estándar MCP: el cliente te "
            "guiará a una pantalla de login/consentimiento en " + SITE_URL + ") "
            "y las tools usarán tu API key automáticamente — no hace falta "
            "pasarla a mano salvo integraciones manuales. Usa 'consultar_precios' "
            "antes de recomendar una suscripción."
        ),
        website_url=SITE_URL,
        streamable_http_path="/",  # el prefijo /mcp ya lo pone el mount en app.py
        token_verifier=token_verifier,
        auth=auth_settings,
        # FIX 421 "Invalid Host header" — el SDK mcp>=1.28 trae protección
        # anti-DNS-rebinding activada por defecto que solo confía en
        # localhost/127.0.0.1 como Host header. Sin esto, cualquier cliente
        # MCP remoto (VS Code, Windsurf, etc.) que conecte a SITE_URL real
        # es rechazado antes de llegar al código de este archivo.
        # Host se deriva de SITE_URL (única fuente de verdad, mismo
        # principio que _tabla_precios_publica) en vez de hardcodearlo.
        #
        # FIX v1.1 (2026-07-28): la primera versión solo agregaba el host
        # pelón (ej. "lex-mex.xyz") a allowed_hosts, SIN comodín de puerto.
        # mcp.server.transport_security._validate_host() hace match EXACTO
        # contra entradas que no terminan en ":*" — solo las que sí
        # terminan en ":*" (aquí, antes, solo localhost/127.0.0.1) aceptan
        # cualquier puerto. Railway reenvía el request con un Host header
        # que incluye el puerto interno (ej. "lex-mex.xyz:8080"), que nunca
        # calzaba contra el host pelón → 421 en producción, aunque en local
        # (sin proxy de por medio) sí pasaba — por eso no se detectó antes.
        # Ahora se agregan AMBAS formas (con y sin comodín de puerto) para
        # el dominio real, cubriendo los dos casos sin adivinar cuál manda
        # Railway en cada request.
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[
                urlparse(SITE_URL).netloc,
                f"{urlparse(SITE_URL).netloc}:*",
                "localhost:*",
                "127.0.0.1:*",
            ],
            allowed_origins=[SITE_URL, "http://localhost:*", "http://127.0.0.1:*"],
        ),
    )

    # Cliente HTTP real (v2.0) — este servicio corre en su propio
    # proceso, ya no tiene acceso a un `app` en memoria. Timeout amplio
    # en la tool de consulta (RAG+LLM puede tardar); timeout corto en
    # el catálogo (lectura simple). Cada tool sigue pasando sus propias
    # credenciales (X-API-Key) exactamente como lo haría cualquier
    # cliente externo real — no hay secreto compartido "interno".
    _cliente = httpx.AsyncClient(base_url=api_base_url, timeout=30.0)

    @mcp.tool()
    async def consultar_precios() -> dict:
        """
        Tabla de precios y features de los planes LexMex (gratuito,
        premium, vip) en MXN. Solo el plan VIP incluye acceso API
        (api_access=true). Úsalo antes de recomendar una suscripción o
        de decidir si conviene el acceso programático.
        """
        return _tabla_precios_publica()

    @mcp.tool()
    async def como_obtener_acceso() -> dict:
        """
        Explica el flujo real (con humano) para obtener acceso a LexMex.
        Hoy no existe compra 100% autónoma por agentes de IA — es una
        decisión deliberada de seguridad, no una limitación técnica.
        """
        return {
            "resumen": "El acceso programático requiere plan VIP, contratado por un humano.",
            "pasos": [
                f"1. Un humano se registra en {SITE_URL}/app con Google OAuth.",
                f"2. Contrata el plan VIP vía Stripe Checkout en {SITE_URL}.",
                "3. El cliente MCP (tú) inicia el flujo OAuth estándar: te redirige a "
                f"{SITE_URL}/mcp-oauth/consent, el humano inicia sesión y aprueba el acceso.",
                "4. A partir de ahí, 'consultar_ley_mexicana' se autentica solo — no "
                "hace falta pasar ninguna credencial a mano.",
                "(Alternativa manual, sin OAuth: el humano genera una API key en "
                f"POST {SITE_URL}/api/v1/keys y la pasa como parámetro `api_key` en "
                "cada llamada a 'consultar_ley_mexicana'.)",
            ],
            "por_que_no_es_autonomo_hoy": (
                "Aceptar un token de pago pre-autorizado de un tercero no "
                "verificado en un endpoint público es el mismo patrón que usan "
                "redes de fraude con tarjetas robadas contra APIs abiertas. "
                "Hacerlo bien requiere KYC/KYB y límites de fraude explícitos "
                "(Stripe Radar, límites por huella/IP) — está identificado como "
                "una fase aparte, no algo que deba colarse como 'un tool más'."
            ),
        }

    @mcp.tool()
    async def consultar_ley_mexicana(pregunta: str, api_key: str | None = None) -> dict:
        """
        Consulta jurídica programática sobre legislación federal mexicana.
        Reutiliza el mismo motor RAG+LLM que el chat humano.

        Si el cliente MCP ya completó el flujo de login OAuth (recomendado
        — ver tool 'como_obtener_acceso'), la autenticación es automática:
        no pases `api_key`. El parámetro sigue existiendo solo para
        integraciones manuales que ya guardaban una API key propia.

        Args:
            pregunta: Consulta legal en lenguaje natural, en español.
            api_key: (opcional) API key del plan VIP (formato lmx_live_...).
                Solo necesario si el cliente MCP no está autenticado vía
                OAuth — de lo contrario se ignora y se usa el token de la
                sesión autenticada.
        """
        # El access token OAuth de la sesión ES la API key real (ver
        # mcp_auth_provider.py::exchange_authorization_code) — cero
        # traducción entre "token MCP" y "credencial LexMex", son el
        # mismo valor. get_access_token() devuelve None si el cliente
        # no mandó Bearer token o este servidor arrancó sin auth
        # (token_verifier=None, ver construir_mcp_server) — en ese caso
        # se cae al parámetro explícito, igual que antes de v1.1.
        token = get_access_token()
        credencial = (token.token if token else None) or api_key
        if not credencial:
            return {
                "error": True,
                "detalle": (
                    "Se requiere autenticación: conecta este cliente MCP vía OAuth "
                    "(ver tool 'como_obtener_acceso') o pasa `api_key` explícito."
                ),
            }

        try:
            resp = await _cliente.post(
                "/api/v1/consulta",
                json={"pregunta": pregunta},
                headers={"X-API-Key": credencial},
                timeout=60.0,
            )
        except Exception as e:
            log.warning(f"⚠️ MCP consultar_ley_mexicana: error de conexión interna: {e}")
            return {"error": True, "detalle": "Error interno al consultar LexMex. Intenta de nuevo."}

        if resp.status_code >= 400:
            return {"error": True, "status": resp.status_code, "detalle": _detalle_error(resp)}
        return resp.json()

    @mcp.tool()
    async def ver_catalogo_leyes() -> dict:
        """
        Catálogo real de leyes federales mexicanas indexadas en LexMex,
        sincronizadas con diputados.gob.mx. No requiere autenticación.
        """
        try:
            resp = await _cliente.get("/leyes", timeout=15.0)
            resp.raise_for_status()
            return resp.json()
        except Exception as e:
            log.warning(f"⚠️ MCP ver_catalogo_leyes: {e}")
            return {"error": True, "detalle": "No se pudo obtener el catálogo de leyes."}

    @mcp.resource("lexmex://precios")
    def recurso_precios() -> str:
        """Precios vigentes de LexMex (mismos datos que la tool consultar_precios)."""
        return json.dumps(_tabla_precios_publica(), ensure_ascii=False, indent=2)

    @mcp.prompt()
    def onboarding_agente_ia() -> str:
        """Guía para que un agente de IA integre LexMex correctamente."""
        return (
            f"Para usar LexMex ({SITE_URL}) desde un agente de IA:\n"
            "1. Un humano debe registrarse y contratar el plan VIP (Stripe Checkout) — "
            "no hay compra autónoma todavía, ver tool 'como_obtener_acceso'.\n"
            f"2. Genera una API key en {SITE_URL}/app/dashboard o POST /api/v1/keys.\n"
            "3. Llama a la tool 'consultar_ley_mexicana' con esa key.\n"
            "4. Usa 'consultar_precios' para evaluar costos antes de recomendar upgrade."
        )

    # Expuesto para que mcp_service.py pueda cerrarlo ordenadamente en
    # su shutdown (await mcp.lexmex_http_client.aclose()) — evita dejar
    # conexiones HTTP colgando al apagar el proceso.
    mcp.lexmex_http_client = _cliente

    return mcp
