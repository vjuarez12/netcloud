# BGP

Sesión:
- `show ip bgp summary`
- `show ip bgp neighbors 10.0.0.2` (última causa de reinicio, TTL, update-source, familias)
- `show ip route 10.0.0.2`
- `ping 10.0.0.2 source Loopback0` con el mismo origen que usa la sesión

| Estado | Causa habitual |
|---|---|
| Idle | Sin ruta al vecino, o `neighbor shutdown`, o máximo de prefijos superado |
| Active / Connect | TCP 179 no se establece: ACL, `update-source` ausente en un lado, eBGP multihop sin `ebgp-multihop`, el otro lado no tiene configurada esta IP |
| OpenSent / OpenConfirm | AS remoto incorrecto, router-id duplicado o capacidades incompatibles |
| `%TCP-6-BADAUTH` | Clave distinta ("No MD5 digest" = falta en el otro lado; "Invalid" = no coincide) |
| Sube y cae cada pocos minutos | MTU del camino, o hold timer por pérdidas |

Prefijos, con la sesión arriba:
- `show ip bgp 10.1.0.0/16` (¿tiene `best`? ¿por qué no?)
- `show ip bgp neighbors 10.0.0.2 advertised-routes`
- `show ip bgp neighbors 10.0.0.2 routes`
- `show route-map` y `show ip prefix-list`

| Evidencia | Causa |
|---|---|
| `(inaccessible)` en el next-hop | iBGP sin `next-hop-self` o la red del enlace no está en el IGP |
| Bandera `r` (RIB-failure) | Otra ruta con menor distancia; se sigue anunciando |
| No se origina | `network` exige coincidencia EXACTA de prefijo y máscara en la tabla de rutas |
| No pasa de un iBGP a otro | Split-horizon de iBGP: malla completa o route-reflector |
| El receptor no lo tiene y el emisor sí lo anuncia | AS propio en el AS-path, o filtro de entrada |
| 0 prefijos en una familia | Falta `activate` en la address-family |

Elección: weight, local-preference, origen local, AS-path, origen, MED, eBGP sobre iBGP, métrica al next-hop, y desempates.

Trampas: las políticas nuevas no afectan lo ya recibido hasta un refresh, y un route-map sin entrada final `permit` descarta todo lo demás.
