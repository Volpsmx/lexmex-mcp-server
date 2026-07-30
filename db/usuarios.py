"""
db/usuarios.py — STUB PÚBLICO, no es el módulo real de usuarios de LexMex.
═══════════════════════════════════════════════════════════════════
El módulo real (~2200 líneas) implementa el schema completo de
usuarios, planes, API keys, refresh tokens, Row-Level Security de
Postgres, y todo el ciclo de vida de autenticación — es el corazón
del backend privado de LexMex y no se publica.

Este stub preserva únicamente las firmas que db/mcp_oauth.py y
mcp_auth_provider.py importan, para que ambos se puedan leer e
importar de forma aislada. Ver el flujo real descrito en el README
de este repo.
"""

from contextlib import asynccontextmanager

UID_SENTINEL_SISTEMA = "sistema"


def get_pg_pool():
    """STUB — devuelve el pool de conexiones asyncpg real en producción."""
    raise NotImplementedError("Stub público — implementación real en el backend privado de LexMex.")


@asynccontextmanager
async def conexion_migracion():
    """STUB — conexión con rol OWNER usada solo para aplicar DDL/schema."""
    raise NotImplementedError("Stub público — implementación real en el backend privado de LexMex.")
    yield  # pragma: no cover


@asynccontextmanager
async def _conn_con_uid(uid: str):
    """STUB — conexión con app.current_uid fijado, para que las
    policies de Row-Level Security de Postgres apliquen."""
    raise NotImplementedError("Stub público — implementación real en el backend privado de LexMex.")
    yield  # pragma: no cover


async def crear_api_key_async(uid: str, nombre: str = "Default") -> dict:
    """STUB — genera y persiste una API key nueva (hash SHA-256, nunca
    texto plano) para el usuario. Ver exchange_authorization_code() en
    mcp_auth_provider.py para cómo se usa dentro del flujo OAuth."""
    raise NotImplementedError("Stub público — implementación real en el backend privado de LexMex.")


async def validar_api_key_async(key_plana: str) -> dict | None:
    """STUB — busca una API key por su hash; si es válida y está
    activa, devuelve el usuario dueño. None si no existe o está
    revocada."""
    raise NotImplementedError("Stub público — implementación real en el backend privado de LexMex.")


async def revocar_api_key_async(uid: str, key_id: str) -> bool:
    """STUB — marca una API key como inactiva (revocada)."""
    raise NotImplementedError("Stub público — implementación real en el backend privado de LexMex.")
