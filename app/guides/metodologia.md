# Método general de troubleshooting

1. **Delimita.** Origen, destino, VRF, protocolo, desde cuándo, y qué SÍ funciona. Si el usuario no dio el síntoma exacto, pregúntalo.
2. **Reproduce con una prueba concreta** desde el equipo más cercano al origen: `ping 10.0.0.1 source Loopback0`, `traceroute 10.0.0.1`. Fija el origen: un ping sin `source` prueba otra cosa.
3. **Encuentra el primer salto que falla** siguiendo el camino equipo por equipo, ida Y vuelta: `show ip route 10.0.0.1`, `show ip cef 10.0.0.1 detail`. El retorno roto es una causa muy común.
4. **En ese equipo, de abajo hacia arriba:** interfaz, capa 2, direccionamiento, vecindad, base del protocolo, tabla de rutas, CEF, filtros.
5. **Formula una hipótesis y busca la prueba que la descarte.** Compara los DOS extremos del enlace: casi toda vecindad rota es una diferencia entre ambos.
6. **Corrige UNA causa y repite la prueba del paso 2.** Suele haber varias fallas encadenadas: si sigue fallando, vuelve al paso 3 con el nuevo primer salto que falla.

Reglas:
- Cada causa que afirmes necesita una salida que la demuestre. Distingue **confirmado**, **probable** y **sin verificar**.
- No confundas síntoma con causa: "BGP en Active" es un síntoma; "falta la ruta a la loopback del vecino" es una causa.
- Prefiere el cambio mínimo. No quites autenticación, ACL ni filtros para "que funcione": corrige lo que está mal.
- Respeta las restricciones del usuario (no agregar rutas estáticas, no tocar cierto equipo…).
- Revisa los registros pronto: `show logging | include OSPF|BGP|DUAL|LINEPROTO|BADAUTH|SPANTREE`.
- Claves: el mismo [SECRETO#n] en dos equipos significa claves iguales. Números DISTINTOS no prueban que difieran si son tipo 7 (la misma clave se codifica de varias formas): busca otra evidencia, como `%TCP-6-BADAUTH` o errores de autenticación en el protocolo.
- Si no tienes acceso a un equipo del camino, dilo: no supongas su configuración.
