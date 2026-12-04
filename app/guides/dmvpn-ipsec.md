# DMVPN, GRE e IPsec

Por capas, en orden:

**1. Transporte (NBMA):** las IP públicas de los túneles se alcanzan. Con VRF de transporte, prueba en esa VRF.
- `show interfaces Tunnel0` (origen, destino, modo, key), `ping 198.51.100.1 source GigabitEthernet0/0`

**2. IKE e IPsec:**
- `show crypto isakmp sa` o `show crypto ikev2 sa`
- `show crypto ipsec sa` (contadores encaps/decaps)

| Evidencia | Causa |
|---|---|
| `MM_NO_STATE` | Sin respuesta del otro extremo (UDP 500/4500 filtrado) o políticas IKE distintas |
| `MM_KEY_EXCH` | Clave precompartida distinta, o identidad incorrecta |
| `QM_IDLE` pero sin SA de IPsec | Transform-set, perfil o ACL de cifrado no coinciden |
| encaps sube y decaps no | El retorno no llega: ruta, ESP filtrado o el otro lado no cifra |
| decaps sube y encaps no | Este lado no envía por el túnel: ruta o ACL de cifrado |

**3. NHRP:**
- `show dmvpn detail`, `show ip nhrp`, `show ip nhrp nhs detail`

| Evidencia | Causa |
|---|---|
| Spoke ausente en el hub | `ip nhrp nhs` o `map` incorrectos, network-id, autenticación NHRP o `tunnel key` distinta |
| Registrado pero sin vecino de enrutamiento | Falta `ip nhrp map multicast` en el spoke, o `map multicast dynamic` en el hub |

**4. Enrutamiento sobre el túnel:**
- EIGRP en el hub: `no split-horizon`; en fase 2, además `no next-hop-self`.
- OSPF: el tipo de red debe ser compatible en todos; si es broadcast, los spokes con prioridad 0.
- Fase 3: `ip nhrp redirect` en el hub y `ip nhrp shortcut` en los spokes.

Trampas:
- `%TUN-5-RECURDOWN`: el destino del túnel se aprende por el propio túnel.
- Sesiones que abren y se cuelgan: MTU. Valores usuales: `ip mtu 1400` e `ip tcp adjust-mss 1360`.
- Dos túneles con el mismo origen y protección IPsec necesitan `shared` en el perfil.
