# HSRP, VRRP y GLBP

- `show standby brief`, `show standby` (o `show vrrp`, `show glbp brief`)
- `show spanning-tree vlan 10` y `show interfaces trunk`
- `show track`

| Evidencia | Causa |
|---|---|
| Ambos Active (o Master) | No se oyen: VLAN no permitida en el troncal, ACL, o grupo, versión o autenticación distintos |
| Uno en Init | Interfaz caída o sin IP |
| Standby "unknown" | El otro equipo no participa o no llegan sus hello |
| No recupera el rol al volver | Falta `preempt` (en VRRP viene activo por defecto; en HSRP no) |
| Cambia de rol sin parar | Enlace inestable, CPU alta o un `track` oscilante |
| El rol no baja al caer el uplink | Falta `track`, o el decremento no deja la prioridad por debajo del otro |
| Los hosts no salen, con HSRP correcto | El gateway del host no es la IP virtual, o hay un ARP viejo |

Trampas:
- HSRP v1 y v2 no son compatibles, y la MAC virtual cambia al pasar de una a otra.
- El Active de una VLAN debería coincidir con el root de STP de esa VLAN; si no, el tráfico cruza el enlace entre switches.
- El retorno puede entrar por el otro equipo: revisa NAT, firewall con estado y uRPF.
