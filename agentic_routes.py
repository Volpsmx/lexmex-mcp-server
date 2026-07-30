"""
agentic_routes.py — extracto real, no un stub.
═══════════════════════════════════════════════════════════════════
El archivo completo (rutas de Agentic Commerce, checkout, etc.) es
parte del backend privado de LexMex y no se incluye aquí. Esta función
en particular sí es el código real de producción: solo re-empaqueta
precios que ya son públicos en https://lex-mex.xyz en un shape estable
para consumo máquina-a-máquina — no contiene lógica de negocio ni
datos sensibles, por eso se deja tal cual en vez de convertirla en stub.
"""


def _ilimitado_o_valor(valor):
    return "ilimitado" if valor is None else valor


def _plan_a_pricing_publico(clave: str, datos: dict) -> dict:
    """
    Traduce un plan interno (auth/planes.py) a un shape público apto
    para que un agente de IA calcule costos. No inventa features ni
    categorías: solo re-empaqueta los mismos campos que ya son públicos
    en la página de precios humana, con nombres estables para consumo
    máquina-a-máquina.
    """
    return {
        "plan":                         clave,
        "nombre":                       datos["nombre"],
        "precio_mensual_mxn":           datos["precio_mensual_mxn"],
        "consultas_por_dia":            _ilimitado_o_valor(datos["consultas_por_dia"]),
        "documentos_por_mes":           _ilimitado_o_valor(datos["documentos_por_mes"]),
        "analisis_documentos_por_mes":  _ilimitado_o_valor(datos["analisis_documentos_por_mes"]),
        "acceso_scjn":                  datos["acceso_scjn"],
        "acceso_estados":               datos["acceso_estados"],
        "api_access":                   datos["api_access"],
        "rate_limit_por_min":           datos["rate_limit_por_min"],
    }
