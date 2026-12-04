# OSPF

Vecindad:
- `show ip ospf neighbor`
- `show ip ospf interface brief` (¿la interfaz participa y en qué área?)
- `show ip ospf interface GigabitEthernet0/1` en AMBOS extremos: área, tipo de red, timers, MTU, autenticación, passive
- `show ip protocols`

| Estado | Causa habitual |
|---|---|
| No aparece el vecino | Área, hello/dead, máscara (en broadcast), autenticación, bandera stub/NSSA, passive, o ACL que bloquea el protocolo 89 |
| INIT | Hello en un solo sentido: ACL, autenticación o multicast |
| 2WAY entre DROTHER | Normal, no es una falla |
| EXSTART / EXCHANGE | MTU distinta, o router-id duplicado |
| LOADING | Paquetes LSU perdidos o MTU del camino |
| FULL intermitente | Enlace con pérdidas, o router-id duplicado |

Rutas, con la vecindad en FULL:
- `show ip ospf database` y `show ip ospf database router 10.0.0.1` (¿existe el LSA?)
- `show ip ospf border-routers`
- `show ip route ospf` y `show ip ospf rib`

| Evidencia | Causa habitual |
|---|---|
| FULL pero el LSA dice "Adv Router is not-reachable" | Tipo de red distinto en cada extremo (broadcast contra point-to-point) |
| LSA en la base, ruta ausente | `distribute-list in` (filtra la tabla, no la base), o gana otra ruta con menor distancia |
| Falta un área completa | Área sin conexión al área 0 o virtual-link caído |
| Externas tipo 5 ausentes | Área stub; en NSSA viajan como tipo 7 |
| Tipo 5 presente sin instalar | La forwarding address no es alcanzable por OSPF |
| Ruta por el camino malo | Intra-área gana a inter-área sin importar el costo; revisa `auto-cost reference-bandwidth` |

Trampas:
- Un virtual-link no cruza áreas stub, y hereda la autenticación del área 0.
- Timers por defecto: 10/40 en broadcast y point-to-point; 30/120 en NBMA y point-to-multipoint.
- Una loopback se anuncia como /32 salvo que sea `ip ospf network point-to-point`.
