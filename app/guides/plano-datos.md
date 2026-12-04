# La ruta existe pero el tráfico no pasa: ACL, NAT, PBR, uRPF, MTU, QoS

- `show ip route 10.1.0.1` y `show ip cef 10.1.0.1 detail` (¿coinciden?)
- `show ip cef exact-route 10.2.0.1 10.1.0.1` cuando hay balanceo: puede fallar solo uno de los caminos
- `show ip interface GigabitEthernet0/1` (ACL de entrada y salida, uRPF, política de enrutamiento)
- `show ip access-lists` dos veces, con una prueba en medio: mira qué contador sube
- `show ip policy` y `show route-map`
- `show ip nat translations` y `show ip nat statistics`
- `show policy-map interface GigabitEthernet0/1`
- `show ip arp 10.1.0.1` (Incomplete = capa 2 o host apagado)

| Evidencia | Causa |
|---|---|
| Falla en un solo sentido | ACL, ruta de retorno o NAT |
| Ping bien y la aplicación no | ACL por puerto, MTU o firewall |
| Ping pequeño bien y grande no | MTU: `ping 10.1.0.1 size 1500 df-bit` |
| El router hace ping y los hosts no | NAT, PBR, ACL de entrada o máscara del host (el tráfico propio no pasa la ACL de salida) |
| NAT sin traducciones | Inside/outside al revés o la ACL del NAT no coincide |
| Traducciones creadas y sin respuesta | Falta la ruta de retorno hacia el pool |
| "verification drops" en aumento | uRPF estricto con enrutamiento asimétrico |
| Pérdidas solo con carga | Política de QoS o descartes de cola |

Trampas:
- Toda ACL termina en un `deny` implícito. Al editarla, usa números de secuencia y comprueba que no cortas tu propia gestión.
- La primera prueba puede perder un paquete por ARP: 4 de 5 no es una falla.
- De dentro hacia fuera se enruta ANTES de traducir; de fuera hacia dentro se traduce ANTES de enrutar.
