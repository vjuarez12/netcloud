# VRF, MPLS y L3VPN

Sigue este orden. No pases al siguiente paso sin probar el anterior.

**1. IGP del núcleo:** cada PE alcanza la loopback /32 del otro.
- `show ip route 10.0.0.2`, `ping 10.0.0.2 source Loopback0`

**2. LDP y LSP:**
- `show mpls interfaces`, `show mpls ldp neighbor`, `show mpls ldp discovery`
- `show mpls forwarding-table 10.0.0.2 32`
- `ping mpls ipv4 10.0.0.2/32`

| Evidencia | Causa |
|---|---|
| Sin discovery | Falta `mpls ip` en la interfaz, o ACL que bloquea UDP 646 |
| Discovery sí, sesión no | La transport address (router-id de LDP) no es alcanzable, o la clave no coincide |
| `No Label` en un salto intermedio | LSP roto: falta LDP en ese enlace. El ping IP funciona y la VPN no |
| La loopback del PE no es /32 | OSPF la anuncia como /32 y LDP asigna etiqueta a otra máscara |

**3. VPNv4 entre PE:**
- `show ip bgp vpnv4 all summary`
- Vecino con `activate` y `send-community extended` en la address-family vpnv4; si hay RR, cliente también en vpnv4.

**4. VRF y route-targets:**
- `show vrf detail CLIENTE`, `show ip bgp vpnv4 vrf CLIENTE`
- El RT de exportación de un PE debe ser de importación en el otro. El RD no necesita coincidir.

**5. PE-CE:**
- `show ip route vrf CLIENTE`, `ping vrf CLIENTE 172.16.1.2`
- EIGRP: `show ip eigrp vrf CLIENTE neighbors`. BGP: `show ip bgp vpnv4 vrf CLIENTE summary`
- Falta redistribuir entre el protocolo del CE y BGP en la address-family de la VRF.

**6. Reenvío:** `show ip cef vrf CLIENTE 172.16.2.0 detail` debe mostrar dos etiquetas (o una, si el PE remoto es vecino directo).

Trampas:
- `vrf forwarding` BORRA la IP de la interfaz: hay que volver a ponerla.
- CE en el mismo AS en dos sedes: descarta por AS-path (`as-override` en el PE o `allowas-in` en el CE).
- OSPF como PE-CE con enlace de respaldo entre sedes: la ruta intra-área gana a la del núcleo (sham-link).
- CE con VRF-lite y OSPF: ignora rutas con el down-bit (`capability vrf-lite`).
- Las etiquetas suman 4 bytes cada una: los pings pequeños pasan y los grandes no.
