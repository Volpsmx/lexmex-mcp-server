"""
config.py — STUB PÚBLICO, no es el config.py real de producción.
═══════════════════════════════════════════════════════════════════
El config.py real de LexMex (~740 líneas) carga y valida ~20 secretos
de producción (claves de LLM, Stripe, Redis, JWT, etc.) y no se
publica por razones obvias. Este stub existe únicamente para que los
5 archivos de este repo (el servidor MCP y su capa OAuth) se puedan
leer e importar de forma aislada, sin arrastrar el resto del backend
propietario de LexMex.

Lo que ves aquí es la FORMA de las variables que estos archivos
consumen — los valores reales viven en las variables de entorno de
producción (Railway), nunca en código.
"""

import logging
import os

log = logging.getLogger("lexmex")

SITE_URL = os.getenv("SITE_URL", "https://lex-mex.xyz")

# Ver auth_provider.py / mcp_service.py — secreto compartido entre el
# Authorization Server (app.py, no incluido en este repo) y el
# Resource Server (mcp_service.py) para /mcp-oauth/introspect.
MCP_INTROSPECT_SECRET = os.getenv("MCP_INTROSPECT_SECRET", "")


def mcp_introspect_token_valido(token) -> bool:
    """Ver la implementación real (con hmac.compare_digest, constante
    en tiempo) en el LexMex core privado. Aquí solo se preserva la
    firma para que mcp_oauth_routes.py importe sin errores."""
    import hmac
    if not MCP_INTROSPECT_SECRET or not token:
        return False
    return hmac.compare_digest(token, MCP_INTROSPECT_SECRET)
