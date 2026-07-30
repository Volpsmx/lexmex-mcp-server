"""
auth/planes.py — STUB PÚBLICO, no es la definición real de planes de LexMex.
═══════════════════════════════════════════════════════════════════
Muestra únicamente la FORMA de los datos que mcp_agentic.py necesita
para armar la tool `consultar_precios` — los valores reales (precios
vigentes, límites) se actualizan en el backend privado y se sirven en
vivo. Ver la página pública de precios en https://lex-mex.xyz para los
valores reales y actuales.
"""

PLANES = {
    "gratuito": {
        "nombre": "Gratuito",
        "precio_mensual_mxn": 0,
        "consultas_por_dia": 10,
        "documentos_por_mes": 0,
        "analisis_documentos_por_mes": 0,
        "acceso_scjn": False,
        "acceso_estados": False,
        "api_access": False,
        "rate_limit_por_min": 5,
    },
    "premium": {
        "nombre": "Premium",
        "precio_mensual_mxn": 350,
        "consultas_por_dia": None,  # None = ilimitado, ver _ilimitado_o_valor()
        "documentos_por_mes": 20,
        "analisis_documentos_por_mes": 20,
        "acceso_scjn": True,
        "acceso_estados": False,
        "api_access": False,
        "rate_limit_por_min": 30,
    },
    "vip": {
        "nombre": "VIP",
        "precio_mensual_mxn": None,  # contacto directo
        "consultas_por_dia": None,
        "documentos_por_mes": None,
        "analisis_documentos_por_mes": None,
        "acceso_scjn": True,
        "acceso_estados": True,
        "api_access": True,
        "rate_limit_por_min": 120,
    },
}
