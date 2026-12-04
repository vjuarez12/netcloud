# Redistribución, bucles y rutas subóptimas

- `show ip protocols` en cada punto de redistribución
- `show ip route 10.1.0.0` en varios equipos: protocolo, distancia, tag y edad
- `show route-map`, `show ip prefix-list detail`
- `show running-config | section router`
- `traceroute 10.1.0.1` (saltos repetidos = bucle)

| Evidencia | Causa |
|---|---|
| Nada entra en EIGRP desde OSPF o BGP | Falta la métrica semilla (`default-metric` o `metric` en el redistribute) |
| En OSPF solo entran redes con clase | Falta `subnets` (IOS clásico) |
| Las externas de OSPF no llegan a BGP | BGP solo toma las internas por defecto: `match internal external 1 external 2` |
| Las rutas iBGP no pasan al IGP | Es el comportamiento por defecto (`bgp redistribute-internal` lo cambia, con riesgo de bucles) |
| La edad de la ruta vuelve a 00:00:0x una y otra vez | Realimentación entre dos puntos de redistribución |
| Un equipo prefiere dar la vuelta por otro dominio | Distancia menor en el protocolo equivocado |

Caso clásico: dos puntos de redistribución mutua. Una red externa de EIGRP (distancia 170) entra en OSPF por R1; R2 la aprende por OSPF (110), la prefiere y la devuelve a EIGRP. Resultado: bucle o ruta subóptima.

Solución estándar, en AMBOS puntos y en ambos sentidos:
1. Marcar con `set tag` al redistribuir.
2. Denegar ese tag en el sentido contrario.
3. Si queda una ruta subóptima, ajustar la distancia de las externas.

Trampas:
- Arreglar solo un punto deja el bucle por el otro.
- Verifica también qué pasa si cae uno de los dos puntos.
- Una ruta por defecto redistribuida en varios puntos puede apuntar en círculo.
- Estos cambios afectan a todo el dominio: pide confirmación del diseño antes de proponerlos.
