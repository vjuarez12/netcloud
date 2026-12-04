# EIGRP

Vecindad:
- `show ip eigrp neighbors` (columna Q distinta de 0 de forma sostenida = entrega con problemas)
- `show ip eigrp interfaces detail`
- `show ip protocols` en ambos extremos: AS, valores K, passive, redes, filtros
- En una VRF: `show ip eigrp vrf CLIENTE neighbors`

| Evidencia | Causa |
|---|---|
| No hay vecino | AS distinto, valores K, autenticación, passive, red no anunciada, ACL que bloquea el protocolo 88 |
| `not on common subnet` | Direcciones primarias en subredes distintas |
| `K-value mismatch` | `metric weights` distinto |
| `retry limit exceeded` cíclico | El unicast no llega: pérdidas, ACL o MTU |
| Un solo lado con `neighbor` estático | Ambos deben usarlo en esa interfaz: deshabilita el multicast |

Los timers hello/hold NO tienen que coincidir, pero el hold debe ser mayor que el hello del otro lado.

Rutas:
- `show ip eigrp topology 10.0.0.0/24` y `show ip eigrp topology all-links`
- `show ip route eigrp`

| Evidencia | Causa |
|---|---|
| Ruta en la topología, no en la tabla | Otra ruta con menor distancia, o `distribute-list` |
| Externas ausentes y las internas bien | Redistribución sin métrica, o router-id duplicado con el de origen |
| No balancea con `variance` | La alternativa no es feasible successor (su distancia reportada no es menor que la feasible distance) |
| Rutas en Active prolongado (SIA) | Una consulta sin respuesta: usa stub o resúmenes |
| Falta tras un spoke | Split-horizon en el hub, o el vecino es `stub` |
| Ruta a Null0 con distancia 5 | Resumen propio; descarta lo que no tenga una ruta más específica |

Trampas: distancia 90 interna, 170 externa. El modo con nombre usa métricas de 64 bits; compara distancias, no números entre modos.
