"""Guías de diagnóstico (app/guides/*.md) que el agente consulta bajo demanda.

No van en el prompt del sistema para no pagarlas en cada pregunta: el prompt solo lista los temas y la
herramienta troubleshooting_guide devuelve la que haga falta. Para agregar o ajustar una guía basta con
editar su archivo y, si es nueva, añadirla a TOPICS.
"""

from pathlib import Path

from anthropic import beta_tool

_DIR = Path(__file__).parent / "guides"

TOPICS = {
    "metodologia": "cómo abordar cualquier caso, sobre todo con varias fallas encadenadas",
    "capa2": "VLAN, troncales, STP, EtherChannel",
    "ospf": "vecindades y rutas OSPF",
    "eigrp": "vecindades, topología y SIA",
    "bgp": "sesiones, prefijos y políticas",
    "redistribucion": "redistribución, bucles y rutas subóptimas",
    "mpls-vrf": "VRF, LDP, VPNv4 y L3VPN",
    "dmvpn-ipsec": "GRE, DMVPN, NHRP, IKE e IPsec",
    "fhrp": "HSRP, VRRP y GLBP",
    "plano-datos": "ACL, NAT, PBR, uRPF, MTU y QoS cuando la ruta existe pero no pasa el tráfico",
}
GUIDES = {t: (_DIR / f"{t}.md").read_text(encoding="utf-8") for t in TOPICS}
INDEX = "\n".join(f"  - {t}: {d}" for t, d in TOPICS.items())


@beta_tool
def troubleshooting_guide(topic: str) -> str:
    """Devuelve la guía de diagnóstico de un tema: orden de comandos, qué significa cada síntoma y errores típicos.
    Consúltala ANTES de diagnosticar una falla de ese protocolo. No toca ningún equipo. Los comandos son de Cisco
    IOS/IOS-XE: adáptalos a la marca, y cambia las IP, interfaces y VRF de ejemplo por las reales.

    Args:
        topic: metodologia, capa2, ospf, eigrp, bgp, redistribucion, mpls-vrf, dmvpn-ipsec, fhrp o plano-datos.
    """
    return GUIDES.get(topic.strip().lower()) or f"No hay guía para '{topic}'. Temas disponibles:\n{INDEX}"
