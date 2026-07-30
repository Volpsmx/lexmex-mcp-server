"""
mcp_auth_provider.py — LEX-MEX v1.0 (NUEVO MÓDULO — MCP OAuth 2.0 + PKCE)
═══════════════════════════════════════════════════════════════════════
Implementa OAuthAuthorizationServerProvider (mcp.server.auth.provider) —
la interfaz que el SDK mcp espera para que este proceso (app.py, el API
principal) actúe como Servidor de Autorización OAuth 2.0 del MCP.

Vive en app.py, NO en mcp_service.py — a propósito. El servicio MCP
(mcp_service.py) es deliberadamente ligero y sin acceso a Postgres (ver
su docstring); todo lo que necesita saber sobre tokens lo pregunta por
HTTP interno a este proveedor vía el endpoint /mcp-oauth/introspect
(mcp_oauth_routes.py) — el servicio MCP actúa como "Resource Server"
puro (TokenVerifier), este módulo es el "Authorization Server" completo.
Esta separación AS/RS es justo el patrón que el propio SDK recomienda
para setups nuevos (ver ProviderTokenVerifier docstring en el SDK).

━━━ EL "ACCESS TOKEN" ES UNA API KEY REAL, NO UN TIPO NUEVO ━━━━━━━
Ver el docstring de db/mcp_oauth.py para el razonamiento completo. En
resumen: exchange_authorization_code() llama a crear_api_key_async()
del sistema de API keys que YA EXISTE (db/usuarios.py) — el mismo que
usa cualquier integración manual. Cero credenciales nuevas que auditar,
revocación de una sola fuente de verdad.

━━━ authorize() NO HACE UN SEGUNDO REDIRECT A UN IDP EXTERNO ━━━━━━
LexMex YA ES el identity provider (login propio + Google OAuth ya
existentes). authorize() simplemente guarda la solicitud pendiente y
devuelve la URL de la pantalla de consentimiento propia de LexMex
(/mcp-oauth/consent) — el humano inicia sesión ahí (si no lo estaba) y
aprueba o rechaza. mcp_oauth_routes.py completa el resto del flujo.

Changelog:
  v1.0 (2026-07-29) — Primera versión.
"""

import time

from mcp.server.auth.provider import (
    OAuthAuthorizationServerProvider, AuthorizationParams, AuthorizationCode,
    RefreshToken, AccessToken, TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl

from config import log, SITE_URL
from db.mcp_oauth import (
    guardar_cliente_async, obtener_cliente_async,
    crear_pending_async, obtener_codigo_async, consumir_codigo_async,
)
from db.usuarios import crear_api_key_async, validar_api_key_async, revocar_api_key_async


class LexMexOAuthProvider(OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]):
    """Servidor de Autorización OAuth 2.0 de LexMex para clientes MCP."""

    # ── Clientes (registro dinámico, RFC 7591) ──────────────────────

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        raw = await obtener_cliente_async(client_id)
        if raw is None:
            return None
        return OAuthClientInformationFull.model_validate_json(raw)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        # client_info.client_id ya viene generado por el handler /register
        # del SDK antes de llamar aquí (ver mcp/server/auth/handlers/register.py).
        await guardar_cliente_async(client_info.client_id, client_info.model_dump_json())
        log.info(f"✅ MCP OAuth: cliente registrado — client_id={client_info.client_id} nombre={client_info.client_name}")

    # ── Autorización (consentimiento) ───────────────────────────────

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        request_id = await crear_pending_async(
            client_id=client.client_id,
            scopes=params.scopes or ["lexmex:query"],
            code_challenge=params.code_challenge,
            redirect_uri=str(params.redirect_uri),
            redirect_uri_explicita=params.redirect_uri_provided_explicitly,
            resource=params.resource,
            state=params.state,
        )
        return f"{SITE_URL}/mcp-oauth/consent?request_id={request_id}"

    # ── Códigos de autorización ─────────────────────────────────────

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        row = await obtener_codigo_async(authorization_code, client.client_id)
        if row is None or row["usado"] or row["expira_en"] <= int(time.time()):
            return None
        return AuthorizationCode(
            code=row["code"],
            scopes=list(row["scopes"]),
            expires_at=float(row["expira_en"]),
            client_id=row["client_id"],
            code_challenge=row["code_challenge"],
            redirect_uri=AnyUrl(row["redirect_uri"]),
            redirect_uri_provided_explicitly=row["redirect_uri_explicita"],
            resource=row["resource"],
            subject=row["uid"],
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        # Canje atómico anti-replay — si dos requests llegan con el mismo
        # código (reintento de red, doble clic, etc.) solo UNA gana.
        row = await consumir_codigo_async(authorization_code.code, client.client_id)
        if row is None:
            raise TokenError(error="invalid_grant", error_description="Código de autorización inválido, expirado o ya usado.")

        uid = row["uid"]
        nombre_key = f"MCP: {client.client_name or client.client_id}"[:60]
        resultado = await crear_api_key_async(uid, nombre_key)
        log.info(f"✅ MCP OAuth: access token emitido (API key nueva) — uid={uid} cliente={client.client_id}")

        return OAuthToken(
            access_token=resultado["key"],
            token_type="Bearer",
            scope=" ".join(row["scopes"]),
            refresh_token=None,   # las API keys de LexMex no expiran — no hay nada que refrescar
            expires_in=None,
        )

    # ── Refresh tokens — nunca se emiten (ver arriba), pero la interfaz
    #    del SDK los exige definidos. Cualquier intento de usarlos falla
    #    limpio con invalid_grant en vez de un AttributeError feo. ────

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        return None

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str],
    ) -> OAuthToken:
        raise TokenError(error="unsupported_grant_type", error_description="LexMex no emite refresh tokens — las API keys no expiran.")

    # ── Access tokens (carga y revocación) ───────────────────────────
    # NOTA: mcp_service.py (el Resource Server) NO llama estos métodos
    # directo — llama al endpoint HTTP /mcp-oauth/introspect, que por
    # dentro sí usa load_access_token(). Ver mcp_oauth_routes.py.

    async def load_access_token(self, token: str) -> AccessToken | None:
        usuario = await validar_api_key_async(token)
        if usuario is None:
            return None
        return AccessToken(
            token=token,
            client_id=usuario.get("mcp_client_id", ""),
            scopes=["lexmex:query"],
            expires_at=None,
            subject=usuario["uid"],
            claims={"api_key_id": usuario.get("api_key_id"), "plan": usuario.get("plan")},
        )

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        if not isinstance(token, AccessToken):
            return  # nunca emitimos refresh tokens — nada que revocar ahí
        uid = token.subject
        api_key_id = (token.claims or {}).get("api_key_id")
        if uid and api_key_id:
            await revocar_api_key_async(uid, api_key_id)
            log.info(f"🔒 MCP OAuth: token revocado — uid={uid} api_key_id={api_key_id}")
