"""
db/mcp_oauth.py — LEX-MEX v1.0 (NUEVO MÓDULO — MCP OAuth 2.0 + PKCE)
═══════════════════════════════════════════════════════════════════
Capa de datos para mcp_auth_provider.py (LexMexOAuthProvider). Sigue
EXACTAMENTE el mismo patrón de aislamiento que db/agentic_creditos.py:
tablas propias, RLS activo (admin-only — estas tablas no son "datos
del usuario" en el sentido de auth/planes, son estado interno del
handshake OAuth), advisory lock propio, conexion_migracion() (rol
OWNER) para el DDL. Cero infraestructura nueva, cero pool propio.

━━━ TRES TABLAS, TRES ETAPAS DEL FLUJO ━━━━━━━━━━━━━━━━━━━━━━━━━━━
  mcp_oauth_clientes   — registro dinámico de clientes (RFC 7591):
                          Claude Desktop, VS Code, etc. Se registran
                          una vez, se reusan en cada login.
  mcp_oauth_pending     — una fila por intento de autorización, creada
                          cuando el cliente MCP redirige al humano a
                          /authorize (antes de saber quién es — no hay
                          `uid` todavía). mcp_oauth_routes.py la lee
                          para pintar la pantalla de consentimiento y
                          la resuelve (aprobada/rechazada) una vez que
                          el humano inicia sesión y decide.
  mcp_oauth_codigos     — el authorization code de un solo uso que se
                          entrega tras aprobar. Vive segundos (hasta el
                          POST /token) — ya con el `uid` fijo, listo
                          para canjearse por la API key real en
                          exchange_authorization_code().

━━━ ANTI-REPLAY DEL CÓDIGO ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  consumir_codigo_async() marca `usado=TRUE` con un UPDATE
  condicionado (WHERE usado=FALSE) dentro de la misma sentencia que
  lo lee, y solo devuelve la fila si el UPDATE afectó una fila —
  mismo principio de atomicidad SQL que debitar_creditos_async() en
  agentic_creditos.py. Dos requests concurrentes con el mismo code
  (replay, doble clic, retry de red) nunca pueden canjearlo dos veces.

━━━ LIMPIEZA ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  No hay un job de limpieza aparte todavía — las filas expiradas de
  mcp_oauth_pending/mcp_oauth_codigos se ignoran por su propio TTL en
  cada lectura (comparación contra expira_en), igual que
  db/verificaciones.py. Si el volumen crece, un DELETE periódico por
  `expira_en < now()` es trivial de agregar sin tocar la interfaz.

━━━ INTEGRACIÓN ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Llamar init_mcp_oauth_schema() UNA VEZ en el startup de app.py
  (lifespan), igual que init_agentic_creditos_schema().

  API PÚBLICA:
    init_mcp_oauth_schema()                                    (startup)
    guardar_cliente_async(client_id, datos_json)               -> None
    obtener_cliente_async(client_id)                           -> str | None (JSON crudo)
    crear_pending_async(client_id, scopes, code_challenge,
                         redirect_uri, redirect_uri_explicita,
                         resource, state)                      -> str (request_id)
    obtener_pending_async(request_id)                          -> dict | None
    aprobar_pending_async(request_id, uid)                     -> dict (code, redirect_uri, state)
    rechazar_pending_async(request_id)                         -> dict (redirect_uri, state)
    obtener_codigo_async(code, client_id)                      -> dict | None (NO consume)
    consumir_codigo_async(code, client_id)                     -> dict | None (atómico, un solo uso)

Changelog:
  v1.0 (2026-07-29) — Primera versión.
"""

import json
import secrets
import time
from contextlib import asynccontextmanager

import asyncpg

from config import log
from db.usuarios import get_pg_pool, _conn_con_uid, conexion_migracion, UID_SENTINEL_SISTEMA

# ══════════════════════════════════════════════════════════════════
# TTLs — cortos a propósito: son pasos de un flujo interactivo, no
# estado persistente. Mismo orden de magnitud que OAUTH_STATE_TTL_SECONDS
# (config.py, login con Google) para el pending; el code sigue el
# estándar de facto de OAuth 2.0 (RFC 6749 §4.1.2: "recommended
# maximum lifetime is 10 minutes"), aquí más corto porque el canje es
# inmediato en un flujo automatizado (cliente MCP), no un humano
# copiando y pegando algo.
# ══════════════════════════════════════════════════════════════════
_PENDING_TTL_SECONDS = 600   # 10 minutos para que el humano decida
_CODIGO_TTL_SECONDS  = 120   # 2 minutos para el canje código→token

# ══════════════════════════════════════════════════════════════════
# ESQUEMA SQL — idempotente, igual que agentic_creditos.py
# ══════════════════════════════════════════════════════════════════

_DDL_MCP_OAUTH = """
CREATE TABLE IF NOT EXISTS mcp_oauth_clientes (
    client_id       TEXT   PRIMARY KEY,
    client_name     TEXT,
    datos           JSONB  NOT NULL,
    creado_en       BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS mcp_oauth_pending (
    request_id              TEXT    PRIMARY KEY,
    client_id                TEXT    NOT NULL REFERENCES mcp_oauth_clientes(client_id),
    scopes                    TEXT[]  NOT NULL,
    code_challenge            TEXT    NOT NULL,
    redirect_uri              TEXT    NOT NULL,
    redirect_uri_explicita    BOOLEAN NOT NULL,
    resource                  TEXT,
    state                     TEXT,
    estado                    TEXT    NOT NULL DEFAULT 'pendiente'
                               CHECK (estado IN ('pendiente', 'aprobado', 'rechazado')),
    uid                        TEXT,
    creado_en                  BIGINT  NOT NULL,
    expira_en                  BIGINT  NOT NULL
);

CREATE TABLE IF NOT EXISTS mcp_oauth_codigos (
    code                       TEXT    PRIMARY KEY,
    client_id                  TEXT    NOT NULL REFERENCES mcp_oauth_clientes(client_id),
    uid                         TEXT    NOT NULL,
    scopes                      TEXT[]  NOT NULL,
    code_challenge              TEXT    NOT NULL,
    redirect_uri                TEXT    NOT NULL,
    redirect_uri_explicita      BOOLEAN NOT NULL,
    resource                    TEXT,
    usado                       BOOLEAN NOT NULL DEFAULT FALSE,
    creado_en                    BIGINT  NOT NULL,
    expira_en                    BIGINT  NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mcp_oauth_codigos_client ON mcp_oauth_codigos(client_id);

ALTER TABLE mcp_oauth_clientes  ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_oauth_clientes  FORCE  ROW LEVEL SECURITY;
ALTER TABLE mcp_oauth_pending   ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_oauth_pending   FORCE  ROW LEVEL SECURITY;
ALTER TABLE mcp_oauth_codigos   ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_oauth_codigos   FORCE  ROW LEVEL SECURITY;
"""

_IS_ADMIN = "current_setting('app.is_admin', TRUE) = '1'"

# Admin-only en las tres tablas: a diferencia de agentic_creditos.py,
# aquí NO hay policy de "dueño lee lo suyo" — el humano nunca consulta
# estas tablas directo, siempre a través del backend (mcp_oauth_routes.py
# valida el JWT del humano con get_usuario_actual y luego opera estas
# filas él mismo, ya autenticado como sistema). Evita exponer accidentalmente
# el code_challenge o el client_id de otro usuario si algún día se
# expusiera una lectura sin filtrar por request_id exacto.
_POLICIES_MCP_OAUTH: list[dict] = [
    {"name": "rls_mcp_oauth_clientes_all_admin", "table": "mcp_oauth_clientes",
     "cmd": "SELECT", "using": _IS_ADMIN},
    {"name": "rls_mcp_oauth_clientes_insert_admin", "table": "mcp_oauth_clientes",
     "cmd": "INSERT", "check": _IS_ADMIN},
    {"name": "rls_mcp_oauth_pending_select_admin", "table": "mcp_oauth_pending",
     "cmd": "SELECT", "using": _IS_ADMIN},
    {"name": "rls_mcp_oauth_pending_insert_admin", "table": "mcp_oauth_pending",
     "cmd": "INSERT", "check": _IS_ADMIN},
    {"name": "rls_mcp_oauth_pending_update_admin", "table": "mcp_oauth_pending",
     "cmd": "UPDATE", "using": _IS_ADMIN},
    {"name": "rls_mcp_oauth_codigos_select_admin", "table": "mcp_oauth_codigos",
     "cmd": "SELECT", "using": _IS_ADMIN},
    {"name": "rls_mcp_oauth_codigos_insert_admin", "table": "mcp_oauth_codigos",
     "cmd": "INSERT", "check": _IS_ADMIN},
    {"name": "rls_mcp_oauth_codigos_update_admin", "table": "mcp_oauth_codigos",
     "cmd": "UPDATE", "using": _IS_ADMIN},
]

_SCHEMA_LOCK_KEY_MCP_OAUTH = 727_727_010  # distinto a verificaciones (009) y al resto


async def _apply_policies_mcp_oauth(conn: asyncpg.Connection) -> None:
    existing: set[tuple[str, str]] = set(
        (row["tablename"], row["policyname"])
        for row in await conn.fetch(
            "SELECT tablename, policyname FROM pg_policies WHERE schemaname = 'public'"
        )
    )
    created = 0
    for p in _POLICIES_MCP_OAUTH:
        key = (p["table"], p["name"])
        if key in existing:
            continue
        sql = f"CREATE POLICY {p['name']} ON {p['table']} FOR {p['cmd']}"
        if "using" in p:
            sql += f" USING ({p['using']})"
        if "check" in p:
            sql += f" WITH CHECK ({p['check']})"
        await conn.execute(sql)
        log.info(f"  ✅ Policy creada: {p['name']} ON {p['table']} FOR {p['cmd']}")
        created += 1

    if created:
        log.info(f"✅ RLS mcp_oauth: {created} policy/policies creadas")
    else:
        log.info("✅ RLS mcp_oauth: todas las policies ya existían")


async def init_mcp_oauth_schema() -> None:
    """Aplica el esquema de MCP OAuth. Idempotente. Llamar UNA VEZ en el
    startup de app.py, después de init_pg_pool()."""
    async with conexion_migracion() as conn:
        await conn.execute("SELECT pg_advisory_lock($1)", _SCHEMA_LOCK_KEY_MCP_OAUTH)
        try:
            async with conn.transaction():
                await conn.execute(_DDL_MCP_OAUTH)
                log.info("✅ Schema mcp_oauth aplicado: tablas, índices y RLS habilitado")
                await _apply_policies_mcp_oauth(conn)
        finally:
            await conn.execute("SELECT pg_advisory_unlock($1)", _SCHEMA_LOCK_KEY_MCP_OAUTH)


# ══════════════════════════════════════════════════════════════════
# CONEXIÓN ADMIN — mismo patrón que db/agentic_creditos.py
# ══════════════════════════════════════════════════════════════════

@asynccontextmanager
async def _conn_admin_mcp_oauth():
    pool = get_pg_pool()
    async with pool.acquire() as conn:
        async with conn.transaction():
            await conn.execute("SELECT set_config('app.current_uid', $1, TRUE)", UID_SENTINEL_SISTEMA)
            await conn.execute("SELECT set_config('app.is_admin', '1', TRUE)")
            yield conn


def _row_a_dict(row: asyncpg.Record) -> dict:
    return dict(row)


# ══════════════════════════════════════════════════════════════════
# CLIENTES (registro dinámico, RFC 7591)
# ══════════════════════════════════════════════════════════════════

async def guardar_cliente_async(client_id: str, datos_json: str) -> None:
    """Inserta o actualiza un cliente MCP registrado dinámicamente
    (Claude Desktop, VS Code, etc). `datos_json` es el
    OAuthClientInformationFull completo serializado — se guarda tal
    cual para reconstruirlo byte a byte en get_client()."""
    ahora = int(time.time())
    try:
        client_name = json.loads(datos_json).get("client_name")
    except (ValueError, AttributeError):
        client_name = None

    async with _conn_admin_mcp_oauth() as conn:
        await conn.execute(
            """
            INSERT INTO mcp_oauth_clientes (client_id, client_name, datos, creado_en)
            VALUES ($1, $2, $3::jsonb, $4)
            ON CONFLICT (client_id) DO UPDATE
                SET datos = EXCLUDED.datos, client_name = EXCLUDED.client_name
            """,
            client_id, client_name, datos_json, ahora,
        )


async def obtener_cliente_async(client_id: str) -> str | None:
    """Devuelve el JSON crudo del cliente (para
    OAuthClientInformationFull.model_validate_json) o None si no existe."""
    async with _conn_admin_mcp_oauth() as conn:
        row = await conn.fetchrow(
            "SELECT datos FROM mcp_oauth_clientes WHERE client_id=$1", client_id
        )
    if row is None:
        return None
    # asyncpg devuelve las columnas jsonb ya como str JSON — se pasa
    # tal cual a model_validate_json() en mcp_auth_provider.py.
    return row["datos"]


# ══════════════════════════════════════════════════════════════════
# PENDING — solicitud de consentimiento, creada por authorize() antes
# de saber quién es el humano
# ══════════════════════════════════════════════════════════════════

async def crear_pending_async(
    client_id: str, scopes: list[str], code_challenge: str, redirect_uri: str,
    redirect_uri_explicita: bool, resource: str | None, state: str | None,
) -> str:
    request_id = secrets.token_urlsafe(24)
    ahora = int(time.time())
    async with _conn_admin_mcp_oauth() as conn:
        await conn.execute(
            """
            INSERT INTO mcp_oauth_pending
                (request_id, client_id, scopes, code_challenge, redirect_uri,
                 redirect_uri_explicita, resource, state, estado, creado_en, expira_en)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pendiente', $9, $10)
            """,
            request_id, client_id, scopes, code_challenge, redirect_uri,
            redirect_uri_explicita, resource, state, ahora, ahora + _PENDING_TTL_SECONDS,
        )
    return request_id


async def obtener_pending_async(request_id: str) -> dict | None:
    """Para que mcp_oauth_routes.py pinte la pantalla de consentimiento
    (nombre del cliente, scopes solicitados). Devuelve None si no existe,
    expiró, o ya fue resuelta (aprobada/rechazada) — evita reusar una
    pantalla de consentimiento vieja."""
    async with _conn_admin_mcp_oauth() as conn:
        row = await conn.fetchrow(
            """
            SELECT p.*, c.client_name, c.datos AS cliente_datos
            FROM mcp_oauth_pending p
            JOIN mcp_oauth_clientes c ON c.client_id = p.client_id
            WHERE p.request_id=$1
            """,
            request_id,
        )
    if row is None:
        return None
    d = _row_a_dict(row)
    if d["estado"] != "pendiente" or d["expira_en"] <= int(time.time()):
        return None
    return d


async def aprobar_pending_async(request_id: str, uid: str) -> dict | None:
    """El humano (ya autenticado — ver get_usuario_actual en
    mcp_oauth_routes.py) aprueba el consentimiento. Marca el pending
    como resuelto (anti-doble-submit) y emite el authorization code en
    la misma transacción. Devuelve None si el request_id no existe,
    expiró, o ya fue resuelto antes."""
    ahora = int(time.time())
    code = secrets.token_urlsafe(32)

    async with _conn_admin_mcp_oauth() as conn:
        row = await conn.fetchrow(
            """
            UPDATE mcp_oauth_pending
            SET estado='aprobado', uid=$2
            WHERE request_id=$1 AND estado='pendiente' AND expira_en > $3
            RETURNING *
            """,
            request_id, uid, ahora,
        )
        if row is None:
            return None

        await conn.execute(
            """
            INSERT INTO mcp_oauth_codigos
                (code, client_id, uid, scopes, code_challenge, redirect_uri,
                 redirect_uri_explicita, resource, usado, creado_en, expira_en)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, FALSE, $9, $10)
            """,
            code, row["client_id"], uid, row["scopes"], row["code_challenge"],
            row["redirect_uri"], row["redirect_uri_explicita"], row["resource"],
            ahora, ahora + _CODIGO_TTL_SECONDS,
        )

    log.info(f"✅ MCP OAuth: consentimiento aprobado — uid={uid} cliente={row['client_id']}")
    return {
        "code": code,
        "redirect_uri": row["redirect_uri"],
        "state": row["state"],
    }


async def rechazar_pending_async(request_id: str) -> dict | None:
    """El humano niega el consentimiento. Devuelve redirect_uri/state
    para que el caller pueda mandar al cliente MCP de vuelta con
    error=access_denied (RFC 6749 §4.1.2.1)."""
    async with _conn_admin_mcp_oauth() as conn:
        row = await conn.fetchrow(
            """
            UPDATE mcp_oauth_pending
            SET estado='rechazado'
            WHERE request_id=$1 AND estado='pendiente'
            RETURNING redirect_uri, state, client_id
            """,
            request_id,
        )
    if row is None:
        return None
    log.info(f"🚫 MCP OAuth: consentimiento rechazado — cliente={row['client_id']}")
    return {"redirect_uri": row["redirect_uri"], "state": row["state"]}


# ══════════════════════════════════════════════════════════════════
# CÓDIGOS DE AUTORIZACIÓN
# ══════════════════════════════════════════════════════════════════

async def obtener_codigo_async(code: str, client_id: str) -> dict | None:
    """Lectura SIN consumir — usada por load_authorization_code() del
    SDK, que valida el code antes de que el handler de /token llame a
    exchange_authorization_code() (que sí consume). No marca `usado`."""
    async with _conn_admin_mcp_oauth() as conn:
        row = await conn.fetchrow(
            "SELECT * FROM mcp_oauth_codigos WHERE code=$1 AND client_id=$2",
            code, client_id,
        )
    return _row_a_dict(row) if row else None


async def consumir_codigo_async(code: str, client_id: str) -> dict | None:
    """Canje atómico y de un solo uso — ver docstring del módulo
    (sección ANTI-REPLAY). Devuelve None si el code no existe, no
    pertenece a ese client_id, ya fue usado, o expiró."""
    ahora = int(time.time())
    async with _conn_admin_mcp_oauth() as conn:
        row = await conn.fetchrow(
            """
            UPDATE mcp_oauth_codigos
            SET usado=TRUE
            WHERE code=$1 AND client_id=$2 AND usado=FALSE AND expira_en > $3
            RETURNING *
            """,
            code, client_id, ahora,
        )
    return _row_a_dict(row) if row else None
