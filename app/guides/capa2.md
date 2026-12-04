# Capa 2: VLAN, troncales, STP, EtherChannel

Orden de comandos:
- `show interfaces status` y `show interfaces status err-disabled`
- `show interfaces GigabitEthernet0/1` (errores CRC, dúplex, descartes)
- `show vlan brief` y `show interfaces trunk`
- `show mac address-table address 0011.2233.4455` para seguir al equipo
- `show spanning-tree vlan 10` y `show spanning-tree inconsistentports`
- `show etherchannel summary`
- `show cdp neighbors detail` para confirmar el cableado

| Evidencia | Causa probable |
|---|---|
| VLAN en "allowed" pero no en "active in management domain" | La VLAN no existe en ese switch |
| VLAN activa pero no en "forwarding state and not pruned" | Bloqueada por STP o podada por VTP |
| Un lado trunk y el otro access | Modo forzado distinto, o ambos en `dynamic auto` |
| `%CDP-4-NATIVE_VLAN_MISMATCH` o puerto PVID inconsistente | VLAN nativa distinta |
| Puerto "Root Inconsistent" | Root guard recibió un BPDU superior |
| Puerto "Loop Inconsistent" | Loop guard dejó de recibir BPDU (enlace unidireccional) |
| err-disabled por bpduguard | Hay un switch en un puerto de acceso |
| EtherChannel con bandera `I` o `s` | Protocolos incompatibles, o velocidad/VLAN/modo distintos entre miembros |
| Port-channel `SD` | Ningún miembro agrupado |
| SVI down/down | VLAN inexistente o sin ningún puerto activo en forwarding |
| La misma MAC salta entre puertos | Bucle, o un port-channel mal formado en un lado |

Trampas:
- LACP necesita al menos un lado `active`; PAgP, al menos un `desirable`. `on` solo funciona con `on`.
- MST: nombre, revisión y mapeo de VLAN deben ser idénticos (`show spanning-tree mst configuration`).
- Port-security, DHCP snooping y DAI descartan sin tirar la interfaz: `show port-security`, `show ip dhcp snooping`, `show ip arp inspection`.
