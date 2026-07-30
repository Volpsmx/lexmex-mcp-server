"""
auth/__init__.py — STUB PÚBLICO, no es el sistema de auth real de LexMex.
═══════════════════════════════════════════════════════════════════
El módulo real valida el JWT del humano (Authorization: Bearer) contra
la sesión almacenada en Postgres y devuelve sus datos. Aquí solo se
preserva la firma que consume mcp_oauth_routes.py — get_usuario_actual
es una dependencia de FastAPI (Depends) que debe devolver un dict con
al menos la llave "uid".
"""

from fastapi import Header, HTTPException, status


async def get_usuario_actual(authorization: str = Header(None)) -> dict:
    """STUB — ver el LexMex core privado para la implementación real
    (verificación de JWT, expiración de 15 min, lookup en Postgres)."""
    raise HTTPException(
        status.HTTP_501_NOT_IMPLEMENTED,
        "Stub público — implementación real en el backend privado de LexMex.",
    )
