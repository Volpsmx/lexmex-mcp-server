"""
mcp_oauth_routes.py — LEX-MEX v1.0 (NUEVO MÓDULO — MCP OAuth 2.0 + PKCE)
═══════════════════════════════════════════════════════════════════════
Dos superficies muy distintas, un solo archivo porque son chicas y
ambas pertenecen al mismo flujo:

  1) PANTALLA DE CONSENTIMIENTO (humano, navegador) — GET /mcp-oauth/consent
     Es a donde LexMexOAuthProvider.authorize() (mcp_auth_provider.py)
     redirige al cliente MCP. Página estática con JS mínimo (reusa el
     mismo localStorage("lexmex_token") que ya usan static/index.html y
     static/dashboard.html — cero mecanismo de sesión nuevo). Llama a
     los endpoints JSON de abajo para leer los datos del cliente que
     pide acceso y para aprobar/rechazar.

       GET  /mcp-oauth/consent          → HTML
       GET  /mcp-oauth/consent/info     → JSON (público, solo lo mínimo
                                            para pintar la pantalla —
                                            nombre del cliente y scopes,
                                            NUNCA el code_challenge ni
                                            nada del PKCE)
       POST /mcp-oauth/consent/aprobar  → JSON {redirect_url}
       POST /mcp-oauth/consent/rechazar → JSON {redirect_url}

  2) INTROSPECCIÓN INTERNA (máquina, red privada) — POST /mcp-oauth/introspect
     Lo único que mcp_service.py (el Resource Server ligero, sin
     Postgres) necesita para verificar un Bearer token: le pregunta a
     este proceso (que sí tiene Postgres) si el token es válido. Nunca
     se expone a un navegador ni a un cliente MCP directo — protegido
     con MCP_INTROSPECT_SECRET (X-Introspect-Secret), ver config.py.
     Internamente reusa provider.load_access_token() — cero lógica de
     validación duplicada entre esta ruta y mcp_auth_provider.py.

Changelog:
  v1.0 (2026-07-29) — Primera versión.
"""

from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from config import SITE_URL, log, mcp_introspect_token_valido
from auth import get_usuario_actual
from db.mcp_oauth import aprobar_pending_async, obtener_pending_async, rechazar_pending_async
from mcp_auth_provider import LexMexOAuthProvider

router = APIRouter(prefix="/mcp-oauth", tags=["MCP OAuth"])

# Única instancia del provider — la reusa también app.py al montar
# create_auth_routes() (/authorize, /token, /register, /revoke), así
# que hay una sola fuente de verdad para todo el flujo AS.
provider = LexMexOAuthProvider()


def _redirect_con_error(redirect_uri: str, state: str | None, error: str) -> str:
    """Arma la URL de vuelta al cliente MCP con un error OAuth estándar
    (RFC 6749 §4.1.2.1) — mismo shape que usaría el SDK si rechazara él
    mismo la solicitud."""
    sep = "&" if "?" in redirect_uri else "?"
    url = f"{redirect_uri}{sep}error={error}"
    if state:
        url += f"&state={state}"
    return url


# ══════════════════════════════════════════════════════════════════
# 1) PANTALLA DE CONSENTIMIENTO
# ══════════════════════════════════════════════════════════════════

@router.get("/consent/info", summary="Datos públicos de una solicitud de consentimiento pendiente")
async def consent_info(request_id: str = Query(...)):
    """Sin autenticación — el request_id ya es la capacidad secreta
    (impredecible, TTL de 10 min, un solo uso). Devuelve solo lo
    necesario para pintar la pantalla; nunca el code_challenge."""
    pending = await obtener_pending_async(request_id)
    if pending is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Solicitud no encontrada, expirada o ya resuelta.")
    return {
        "client_name": pending.get("client_name") or pending["client_id"],
        "scopes": pending["scopes"],
        "redirect_uri": pending["redirect_uri"],
    }


class _AccionConsentimiento(BaseModel):
    request_id: str


@router.post("/consent/aprobar", summary="Aprobar una solicitud de acceso MCP")
async def consent_aprobar(data: _AccionConsentimiento, usuario: dict = Depends(get_usuario_actual)):
    resultado = await aprobar_pending_async(data.request_id, usuario["uid"])
    if resultado is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Solicitud no encontrada, expirada o ya resuelta.")

    redirect_uri = resultado["redirect_uri"]
    sep = "&" if "?" in redirect_uri else "?"
    redirect_url = f"{redirect_uri}{sep}code={resultado['code']}"
    if resultado["state"]:
        redirect_url += f"&state={resultado['state']}"
    return {"redirect_url": redirect_url}


@router.post("/consent/rechazar", summary="Rechazar una solicitud de acceso MCP")
async def consent_rechazar(data: _AccionConsentimiento):
    # No requiere login a propósito: negar acceso nunca debe estar
    # bloqueado detrás de una sesión válida — un humano indeciso o sin
    # cuenta todavía tiene que poder cerrar el flujo limpio.
    resultado = await rechazar_pending_async(data.request_id)
    if resultado is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Solicitud no encontrada, expirada o ya resuelta.")
    return {"redirect_url": _redirect_con_error(resultado["redirect_uri"], resultado["state"], "access_denied")}


@router.get("/consent", response_class=HTMLResponse, summary="Pantalla de consentimiento MCP (humano)")
async def consent_page(request_id: str = Query(...)):
    """
    Página estática con JS mínimo — a propósito no es parte del
    frontend SPA (static/index.html): este flujo lo abre un cliente
    MCP externo (Claude Desktop, VS Code) en un navegador del sistema,
    no dentro de la app de LexMex, así que tiene que sostenerse sola.

    Reusa localStorage/sessionStorage("lexmex_token") — el mismo JWT
    que ya usa el resto del sitio (ver static/dashboard.html,
    static/index.html) — así que si el humano ya tenía sesión iniciada
    en el navegador, esta pantalla la detecta sola y no vuelve a pedir
    login.
    """
    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Autorizar acceso — LexMex</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
          background: #0f172a; color: #e2e8f0; display: flex; align-items: center;
          justify-content: center; min-height: 100vh; margin: 0; padding: 24px; }}
  .card {{ background: #1e293b; border-radius: 12px; padding: 32px; max-width: 420px;
           width: 100%; box-shadow: 0 10px 30px rgba(0,0,0,.3); }}
  h1 {{ font-size: 20px; margin: 0 0 8px; }}
  .cliente {{ color: #38bdf8; font-weight: 600; }}
  .scopes {{ background: #0f172a; border-radius: 8px; padding: 12px 16px; margin: 16px 0;
             font-size: 14px; color: #94a3b8; }}
  .campo {{ margin: 12px 0; }}
  input {{ width: 100%; padding: 10px 12px; border-radius: 8px; border: 1px solid #334155;
           background: #0f172a; color: #e2e8f0; box-sizing: border-box; font-size: 14px; }}
  .botones {{ display: flex; gap: 12px; margin-top: 20px; }}
  button {{ flex: 1; padding: 12px; border-radius: 8px; border: none; font-size: 15px;
            cursor: pointer; font-weight: 600; }}
  .aprobar {{ background: #16a34a; color: white; }}
  .rechazar {{ background: #334155; color: #e2e8f0; }}
  .error {{ color: #f87171; font-size: 13px; margin-top: 8px; min-height: 16px; }}
  .oculto {{ display: none; }}
</style>
</head>
<body>
  <div class="card">
    <h1>Un cliente MCP solicita acceso</h1>
    <p><span class="cliente" id="cliente_nombre">Cargando…</span> quiere consultar LexMex en tu nombre.</p>
    <div class="scopes" id="scopes_lista"></div>

    <div id="bloque_login">
      <p style="font-size:14px;color:#94a3b8;">Inicia sesión en LexMex para continuar:</p>
      <div class="campo"><input id="email" type="email" placeholder="Correo"></div>
      <div class="campo"><input id="password" type="password" placeholder="Contraseña"></div>
      <button class="aprobar" style="width:100%" onclick="login()">Iniciar sesión</button>
      <div class="error" id="login_error"></div>
    </div>

    <div id="bloque_consentimiento" class="oculto">
      <div class="botones">
        <button class="rechazar" onclick="resolver('rechazar')">Rechazar</button>
        <button class="aprobar" onclick="resolver('aprobar')">Aprobar</button>
      </div>
      <div class="error" id="accion_error"></div>
    </div>
  </div>

<script>
  const REQUEST_ID = {request_id!r};
  const AUTH_TOKEN_KEY = "lexmex_token";

  function token() {{
    return localStorage.getItem(AUTH_TOKEN_KEY) || sessionStorage.getItem(AUTH_TOKEN_KEY);
  }}

  async function cargarInfo() {{
    const resp = await fetch(`/mcp-oauth/consent/info?request_id=${{encodeURIComponent(REQUEST_ID)}}`);
    if (!resp.ok) {{
      document.querySelector(".card").innerHTML =
        "<h1>Solicitud no válida</h1><p>Este enlace expiró o ya fue usado. Vuelve a intentar la conexión desde tu cliente MCP.</p>";
      return;
    }}
    const info = await resp.json();
    document.getElementById("cliente_nombre").textContent = info.client_name;
    document.getElementById("scopes_lista").textContent = "Permisos solicitados: " + info.scopes.join(", ");
    document.getElementById(token() ? "bloque_consentimiento" : "bloque_login").classList.remove("oculto");
  }}

  async function login() {{
    const email = document.getElementById("email").value;
    const password = document.getElementById("password").value;
    const errEl = document.getElementById("login_error");
    errEl.textContent = "";
    try {{
      const resp = await fetch("/login", {{
        method: "POST", headers: {{"Content-Type": "application/json"}},
        body: JSON.stringify({{email, password}}),
      }});
      const data = await resp.json();
      if (!resp.ok) {{ errEl.textContent = data.detail || "No se pudo iniciar sesión."; return; }}
      sessionStorage.setItem(AUTH_TOKEN_KEY, data.access_token);
      document.getElementById("bloque_login").classList.add("oculto");
      document.getElementById("bloque_consentimiento").classList.remove("oculto");
    }} catch (e) {{
      errEl.textContent = "Error de conexión. Intenta de nuevo.";
    }}
  }}

  async function resolver(accion) {{
    const errEl = document.getElementById("accion_error");
    errEl.textContent = "";
    const headers = {{"Content-Type": "application/json"}};
    if (accion === "aprobar") headers["Authorization"] = "Bearer " + token();
    try {{
      const resp = await fetch(`/mcp-oauth/consent/${{accion}}`, {{
        method: "POST", headers, body: JSON.stringify({{request_id: REQUEST_ID}}),
      }});
      const data = await resp.json();
      if (!resp.ok) {{ errEl.textContent = data.detail || "Ocurrió un error."; return; }}
      window.location.href = data.redirect_url;
    }} catch (e) {{
      errEl.textContent = "Error de conexión. Intenta de nuevo.";
    }}
  }}

  cargarInfo();
</script>
</body>
</html>"""
    return HTMLResponse(content=html)


# ══════════════════════════════════════════════════════════════════
# 2) INTROSPECCIÓN INTERNA — llamada solo por mcp_service.py
# ══════════════════════════════════════════════════════════════════

class _IntrospectRequest(BaseModel):
    token: str


@router.post("/introspect", summary="[interno] Verifica un Bearer token para el Resource Server MCP")
async def introspect(data: _IntrospectRequest, x_introspect_secret: str | None = Header(None)):
    if not mcp_introspect_token_valido(x_introspect_secret):
        # 503, no 403: distingue "mal configurado" de "credencial
        # incorrecta" — mismo razonamiento que admin_token_valido()
        # en config.py. Si MCP_INTROSPECT_SECRET nunca se configuró en
        # Railway, mcp_service.py debe fallar audible (logs), no
        # silenciosamente aceptar/rechazar todo.
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "MCP_INTROSPECT_SECRET no configurado o credencial inválida.",
        )

    access_token = await provider.load_access_token(data.token)
    if access_token is None:
        return {"active": False}

    return {
        "active": True,
        "client_id": access_token.client_id,
        "scopes": access_token.scopes,
        "subject": access_token.subject,
        "claims": access_token.claims,
        "expires_at": access_token.expires_at,
    }
