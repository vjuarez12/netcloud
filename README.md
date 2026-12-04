# NetAgent: panel de red portátil con agente de IA

Un "mini NetCloud" que corre en un contenedor Docker, en cualquier VM o laptop. Desde el navegador:

- Ves tu **inventario de equipos** (routers, switches, firewalls) con su estado en línea y latencia.
- **Chateas con un agente de IA** (Claude) que entra por SSH a tus equipos, ejecuta comandos de
  diagnóstico, analiza resultados y te explica qué pasa.
- El agente puede **proponer cambios de configuración**, pero no se aplica nada sin que hagas clic en **Aprobar**.
- Todo lo que se ejecuta en un equipo queda en una **bitácora de auditoría**.

```
 Navegador ──HTTPS/HTTP──▶ ┌──────────── Contenedor NetAgent ─────────────┐
                           │ Panel web ── Agente (Claude API) ── Netmiko  │──SSH──▶ Cisco, MikroTik,
                           │     │              │                         │         Fortinet, Juniper...
                           │ Inventario cifrado + bitácora  (/data)       │
                           └──────────────────────────────────────────────┘
```

## Marcas soportadas

| Marca | Plataformas |
|---|---|
| Cisco | IOS, IOS-XE, NX-OS (Nexus), ASA, Firepower (FTD), IOS-XR |
| MikroTik | RouterOS |
| Ubiquiti | EdgeRouter, EdgeSwitch, UniFi Switch |
| Fortinet | FortiGate |
| Palo Alto | PAN-OS |
| Juniper | JunOS |
| Aruba / HP | AOS-CX, ArubaOS, ProCurve, Comware (H3C) |

> **Meraki** se administra solo por su API en la nube (no tiene SSH), así que todavía no está incluido.

## Instalación en una VM (Ubuntu/Debian)

**VM recomendada:** Ubuntu Server 26.04 LTS, 2 vCPU, 2 GB de RAM, 20 GB de disco, red en modo **puente**
(bridge) y una **IP fija**, para que la VM esté en la misma red que tus equipos.

### Instalación rápida (recomendada)

```bash
git clone https://github.com/vjuarez12/netcloud.git
cd netcloud
./scripts/install.sh
```

El script instala Docker si falta, te pregunta la IP del panel, el usuario y la contraseña del
administrador (los valida con las mismas reglas que el panel), si trabajarás solo y, de forma opcional, la
API key de Anthropic. Después crea la llave de cifrado, abre los puertos 80/443 en `ufw` si está activo,
arranca todo y espera a que el panel responda por HTTPS. Se puede volver a ejecutar sin romper nada.

Para una instalación desatendida, define antes `NETAGENT_HOST`, `ADMIN_USER`, `ADMIN_PASSWORD`,
`FOUR_EYES` y, si quieres, `ANTHROPIC_API_KEY` como variables de entorno.

### Instalación manual

```bash
# 1. Instalar Docker (una sola vez)
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER   # luego cierra sesión y vuelve a entrar

# 2. Copiar esta carpeta a la VM (git, scp, USB...) y entrar en ella
cd netagent

# 3. Configurar
cp .env.example .env
nano .env        # pon ANTHROPIC_API_KEY, ADMIN_PASSWORD y NETAGENT_HOST (la IP de la VM)

# 4. Crear la llave de cifrado del inventario (una sola vez; queda en secrets/, fuera de data/)
./scripts/init-secrets.sh

# 5. Arrancar
docker compose up -d --build
```

> **Respalda `secrets/netagent.key` aparte** (gestor de contraseñas, USB cifrado…). Sin ella no se pueden
> descifrar las contraseñas de los equipos ni los respaldos de configuración. Y no la guardes junto a la
> copia de `data/`: quien tenga ambas cosas puede descifrarlo todo.

Abre `https://IP-DE-LA-VM` (HTTPS, sin puerto) e inicia sesión con `ADMIN_USER` / `ADMIN_PASSWORD`.
En el primer inicio de sesión el panel te pedirá **configurar el segundo factor**: escanea el QR con
Google Authenticator, Microsoft Authenticator, 1Password u otra app TOTP. Después, crea los demás usuarios
en la pestaña *Usuarios*.

> **¿Eres el único usuario?** Con la regla de cuatro ojos (`FOUR_EYES=true`, por defecto) un cambio de
> configuración debe aprobarlo otra persona. Si trabajas solo, pon `FOUR_EYES=false` en `.env`; podrás
> aprobar tus propios cambios, siempre con la tarjeta de aprobación y el respaldo previo.

> **¿Todavía no tienes API key de Anthropic?** NetAgent funciona igual como **inventario y monitor de
> disponibilidad** (equipos, estado en línea, latencia, usuarios, auditoría). El panel del agente muestra
> "Agente sin configurar" y desactiva el chat. Cuando tengas la key, configúrala **desde el panel**:
> *Usuarios → Agente de IA → Configurar API key* (o el botón del aviso en el chat). Se aplica al instante,
> sin reiniciar. Si la API rechaza la key (revocada o de otro workspace), el panel lo indica, deja de
> intentarlo y lo registra en la auditoría.

### API key de Anthropic desde el panel

Solo un **administrador** puede configurarla, y debe confirmar su contraseña para guardarla o quitarla.

- **Se verifica con Anthropic antes de guardarla**, listando los modelos, una llamada que no consume
  tokens. Si la key no sirve, se rechaza y no se guarda.
- **Se guarda cifrada** con la llave maestra (la misma que protege las contraseñas de los equipos) y
  **nunca se vuelve a mostrar completa**: el panel solo enseña `sk-ant-…abcd`.
- **Queda en la auditoría** quién la configuró, la cambió o la quitó, sin el valor.
- **Tiene prioridad** sobre `ANTHROPIC_API_KEY` de `.env`. Si la quitas del panel, NetAgent vuelve a usar la
  de `.env`, si existe.

El panel solo se sirve por **HTTPS** a través de Caddy, que es el único contenedor expuesto a la red.
El certificado lo emite una CA local de Caddy, así que la primera vez el navegador mostrará una advertencia.
Para eliminarla, instala la CA raíz en tu PC (una sola vez):

```bash
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./netagent-ca.crt
```

- **Windows:** doble clic en `netagent-ca.crt` → *Instalar certificado* → *Equipo local* →
  *Entidades de certificación raíz de confianza*.
- **macOS:** ábrelo con Acceso a Llaveros y márcalo como *Confiar siempre*.
- **Linux:** cópialo a `/usr/local/share/ca-certificates/` y ejecuta `sudo update-ca-certificates`.

Si tienes un dominio público apuntando a la VM, quita `tls internal` del `Caddyfile` y Caddy obtendrá un
certificado de Let's Encrypt automáticamente.

También funciona en Windows o Mac con Docker Desktop, en Proxmox, VMware, Hyper-V o una Raspberry Pi 4/5.

### Llevarlo a otro lado (portabilidad)

El estado vive en dos lugares, a propósito separados:
- `data/`: inventario cifrado, respaldos de configuración cifrados, bitácora y claves SSH conocidas.
- `secrets/netagent.key`: la llave que descifra lo anterior.

Para mover NetAgent a otra VM, copia la carpeta del proyecto con `data/` y `.env`, lleva la llave por
**otro medio** a `secrets/netagent.key`, y ejecuta `docker compose up -d --build`. Si la llave no
corresponde al inventario, NetAgent no arranca y te lo dice. Para tener una imagen lista sin conexión a internet:

```bash
docker save netagent:latest | gzip > netagent.tar.gz    # en la máquina origen
docker load < netagent.tar.gz                           # en la máquina destino
```

### Ver la red de la VM directamente

Por defecto el contenedor sale a la red por NAT de Docker: llega a todos tus equipos, pero las herramientas
de diagnóstico ven las interfaces del contenedor. En una VM Linux puedes activar `network_mode: host` en
`docker-compose.yml` (servicio `netagent`) para que el agente vea las interfaces reales, la tabla ARP y haga
barridos de la LAN. En ese modo quita también `expose` y `sysctls`, y en el `Caddyfile` cambia
`netagent:8080` por `host.docker.internal:8080`, agregando al servicio `caddy`
`extra_hosts: ["host.docker.internal:host-gateway"]`. Ojo: en modo host, el puerto 8080
queda abierto en la VM; bloquéalo con el firewall (`sudo ufw deny 8080`) para que solo se entre por HTTPS.

## Uso

1. **Agregar equipos**: en *Equipos* → *+ Agregar equipo*. Elige la marca, IP, usuario y contraseña
   (y el *enable secret* en Cisco si aplica).
2. **Diagnosticar**: usa el botón *Diagnosticar* de un equipo o escribe en el chat, por ejemplo:
   - "Revisa el estado de todos mis equipos"
   - "¿Qué interfaces están caídas en router-core?"
   - "Compara la tabla de rutas de los dos routers de la oficina"
   - "¿Por qué el sitio de Laboratorio no tiene internet?"
   - "Agrega la descripción 'Enlace ISP' a Gi0/1 de router-core" → te pedirá aprobación
3. **Auditoría**: la pestaña *Auditoría* muestra cada comando ejecutado, en qué equipo, si fue exitoso
   y si un cambio fue aprobado o rechazado.
4. **Respaldos**: antes y después de cada cambio se guarda la configuración completa, cifrada. En la
   auditoría, cada cambio tiene enlaces *antes* / *después* para descargarla (la descarga queda registrada).
   Para revertir un cambio, pídele al agente "revierte el último cambio en router-core": tiene el diff y
   propondrá los comandos inversos, que tú apruebas.
5. **Cumplimiento**: la pestaña *Cumplimiento* muestra, por equipo, las reglas de endurecimiento que no
   cumple (con la corrección exacta), los cambios sin guardar y los cambios hechos fuera de NetAgent.

## Operación de red (cambios seguros, salud y cumplimiento)

### Cada cambio se verifica y se revierte solo si algo se rompe

Al aplicar un cambio aprobado, NetAgent sigue el procedimiento de un ingeniero cuidadoso:

1. **Respaldo previo** cifrado. Si no se puede obtener, el cambio no se aplica.
2. **Foto del estado**, en la tabla global y en cada VRF: interfaces up/up, vecinos OSPF (FULL), EIGRP y BGP,
   sesiones LDP y vecinos VPNv4 (MPLS), y total de rutas.
3. **Aplica con el mecanismo nativo de reversión** de cada plataforma:

   | Plataforma | Mecanismo | Si se pierde la conexión |
   |---|---|---|
   | IOS / IOS-XE | `configure terminal revert timer 5` + `configure confirm` (requiere `archive`) | El equipo revierte solo a los 5 min |
   | Junos / IOS-XR | `commit confirmed 5` + `commit` | El equipo revierte solo a los 5 min |
   | NX-OS | `checkpoint` + `rollback running-config checkpoint` | Se revierte si la verificación falla |
   | Otras | Respaldo previo (reversión manual) | — |

4. **Espera la convergencia y toma otra foto.** Un vecino no cae al instante (OSPF tarda unos 40 s), así que
   espera `CHANGE_SETTLE_SECONDS` (45 s). Si ve regresiones, espera una vez más por si el protocolo está
   reconvergiendo. Por eso un cambio tarda uno o dos minutos. Si algo que funcionaba dejó de funcionar y el cambio no lo
   explica (por ejemplo, se perdió un vecino OSPF que el cambio no menciona), es una **regresión**: el
   cambio se revierte (`configure revert now` / `rollback`) y nunca se guarda. Si el cambio sí lo explica (apagar
   la interfaz o el vecino que se nombra), se informa como **cambio esperado**.
5. **Confirmación**, respaldo posterior y diff.

**Qué no detecta:** una ACL, NAT o política mal escrita que no tire vecinos ni rutas; la caída de un BGP que
depende del hold timer de 180 s; OSPF y EIGRP dentro de VRF en IOS-XR, y las VRF a partir de la número 20 en
IOS/IOS-XE (en ese caso avisa). "Sin regresiones" significa que no se rompió lo que se mide, no que el problema
original quedó resuelto.

Para habilitar la reversión en IOS/IOS-XE, configura `archive` en el equipo (una sola vez):

```
archive
 path flash:archive
 maximum 10
```

### Revisión diaria de salud y cumplimiento (solo lectura)

Cada día a las `HEALTH_CHECK_HOUR` (02:00 UTC por defecto), y cuando un aprobador pulsa **Revisar ahora**:

- **Respaldo programado** cifrado de cada equipo (se conservan `BACKUP_RETENTION_DAYS`, 90 días por defecto).
- **Cambios fuera de NetAgent**: si la configuración cambió desde el último respaldo sin un cambio hecho
  por NetAgent, alguien la modificó por fuera (otro administrador, un script o un atacante). Se alerta y se
  registra en la auditoría con las líneas distintas, con los secretos ocultos.
- **Cambios sin guardar**: configuración activa contra la guardada (`startup-config`). Son cambios que se
  pierden si el equipo se reinicia.
- **Versión, modelo, serie y uptime** del equipo.
- **Cumplimiento de endurecimiento** con reglas fijas (sin IA) para IOS/IOS-XE (18 reglas), NX-OS, ASA y
  Junos: telnet, SSH v2, ACL en VTY, `exec-timeout`, `enable secret`, hashes tipo 8/9, AAA, `ip http server`,
  SNMP v1/v2c, syslog, NTP y su autenticación, `login block-for`, source routing, banner y CoPP.

El estado de cada equipo en *Equipos* distingue **verde** (SSH OK), **amarillo** (responde ping pero no
SSH: SSH caído o ACL en las VTY) y **rojo** (no responde).

### Guías de diagnóstico

El agente consulta guías propias antes de diagnosticar: qué comandos ejecutar y en qué orden, qué significa cada
síntoma y los errores típicos. Hay diez: metodología general, capa 2, OSPF, EIGRP, BGP, redistribución, MPLS/VRF,
DMVPN/IPsec, HSRP/VRRP/GLBP y plano de datos (ACL, NAT, MTU…). Solo se cargan cuando hacen falta, para no gastar
tokens en cada pregunta.

Son archivos de texto en `app/guides/`: puedes ajustarlas a tu red y reconstruir con
`docker compose up -d --build`. Para agregar un tema, crea el archivo y añádelo a `TOPICS` en `app/runbooks.py`.

### Salidas estructuradas

Las salidas que tienen plantilla TextFSM (`ntc-templates`: `show ip interface brief`, `show ip bgp summary`,
`show ip ospf neighbor`, `show version`, `show interfaces`…) le llegan al agente como **tabla**. El análisis
es más preciso y usa menos tokens. El agente puede pedir el texto crudo cuando lo necesite.

### Control de salida también desde los equipos

Un `ping` o `traceroute` que el agente ejecuta **desde un router** pasa por el mismo control de destinos que
las herramientas de la VM: metadatos de nube bloqueados y destinos externos no permitidos con aprobación.

## Privacidad: la IA no ve tus secretos, pero sigue siendo objetiva

Toda salida de los equipos pasa por un filtro **en tu VM, antes de enviarse a la IA**
([app/privacy.py](app/privacy.py)). Los secretos se reemplazan por marcadores que conservan lo necesario
para un diagnóstico objetivo:

| En el equipo | Lo que ve la IA |
|---|---|
| `snmp-server community public RO` | `snmp-server community [SECRETO#4: community SNMP, texto plano, 6 caracteres, valor por defecto/débil] RO` |
| `username admin password 7 0822455D0A16` | `username admin password 7 [SECRETO#3: secreto, tipo 7 (cifrado reversible, débil)]` |
| `enable secret 9 $9$nhEm...` | `enable secret 9 [SECRETO#1: secreto, tipo 9 (hash scrypt, fuerte)]` |
| `crypto isakmp key VpnPsk2024 address ...` | `crypto isakmp key [SECRETO#6: PSK de VPN, texto plano, 10 caracteres] address ...` |

Así la IA puede reportar con objetividad: contraseñas en texto plano, cifrados débiles (tipo 7, MD5),
valores por defecto (`public`, `cisco`, `admin`...) y **secretos reutilizados**: el mismo valor recibe
siempre el mismo número, aunque esté en equipos distintos.

**Qué se filtra:** contraseñas y hashes, enable secret, communities SNMP y llaves SNMPv3, llaves
TACACS/RADIUS, PSK de VPN e IPsec, llaves OSPF/BGP/NTP, claves WiFi y llaves privadas. Hay reglas para
Cisco, Juniper, FortiGate, MikroTik, HP Comware, Palo Alto y una regla genérica para el resto.
También se filtra lo que pegues en el chat.

**Niveles** (`PRIVACY_LEVEL` en `.env`):
- `secrets` (por defecto): solo secretos. Las IP y los nombres se ven, porque son necesarios para diagnosticar.
- `strict`: además, las IP públicas se vuelven `IP-PUBLICA-1`, `IP-PUBLICA-2`... y los usuarios `USUARIO-1`...
  Los seudónimos son consistentes, así que la IA puede seguir razonando (ej. "el siguiente salto del
  traceroute es el mismo que el gateway de la ruta por defecto") y usarlos en herramientas: si pide
  `ping IP-PUBLICA-2`, el sistema hace ping a la IP real localmente. Las IP privadas no se ocultan.
- `off`: sin filtro.

**Cambios de configuración:** la IA puede escribir `[SECRETO#4]` para reutilizar un secreto existente
(por ejemplo, para quitar una community débil). El valor real se sustituye **solo en tu VM y solo
después de que apruebes el cambio**. En el panel y en la bitácora se guardan los marcadores, no los valores.

**Límites honestos:**
- El filtro se basa en reglas por marca. Puede haber formatos raros que no reconozca. Si lo notas,
  agrega la regla en `_RULES` de `app/privacy.py`.
- Nombres de equipos, descripciones de interfaces, VLANs, rutas e IP privadas sí se envían, porque sin
  ellos no hay diagnóstico posible. Usa el modo `strict` si también quieres ocultar las IP públicas.
- Según los términos comerciales de Anthropic, los datos de la API no se usan para entrenar modelos.
  Aun así, con este filtro las contraseñas nunca salen de tu VM.

## Costo y límites de la API de Claude

### Uso eficiente de tokens

| Técnica | Qué ahorra |
|---|---|
| Caché de prompts | El prompt del sistema, las herramientas y el historial se guardan en caché. Releerlos cuesta ~5 % del precio normal en Sonnet 5.5 y Opus 5.5 |
| Limpieza de contexto en el servidor | En conversaciones largas (más de 40 000 tokens), el servidor borra las salidas de herramientas antiguas antes de que el modelo las lea, y conserva las 6 más recientes y los cambios de configuración. Se hace en el servidor y no editando el historial, porque los modelos actuales descartan su razonamiento si el historial se modifica |
| Presupuesto por pregunta | El modelo sabe cuántos tokens le quedan (60 000 por defecto) y cierra con un resumen en vez de cortarse. Si al usuario le queda poco presupuesto diario, se reduce automáticamente |
| Filtros en los comandos | El agente pide solo lo necesario (`\| section`, `\| include`) en vez de configuraciones completas, y las salidas se recortan a ~12 000 caracteres |
| Esfuerzo `medium` y máximo 30 pasos | Evita razonar de más en preguntas simples y bucles sin fin |

El panel mide la **tasa de aciertos de caché** (pestaña *Usuarios* y el indicador de uso). Más alta significa
más barato; en conversaciones largas lo normal es más del 70 %. Si se queda baja, algo está invalidando la caché.

**¿Qué modelo usar?** NetAgent usa por defecto **Sonnet 5.5** (US$2/US$10 por millón de tokens de
entrada/salida), con buen equilibrio entre costo y calidad. Para diagnósticos complejos puedes subir a
**Opus 5.5** (US$4/US$20). **Haiku 5.5** (US$0.10/US$0.50) es mucho más barato, pero comete más errores en
troubleshooting largo y no tiene reintento automático en otro modelo cuando rechaza una petición. Se cambia
con `MODEL` en `.env` y luego `docker compose up -d`.

### Límites de gasto en tres capas

1. **Límite definitivo en Anthropic (el más importante).** En la consola de Anthropic (platform.claude.com)
   crea un **workspace** dedicado para NetAgent, ponle un **límite de gasto mensual** y genera ahí la API key
   que usarás en `.env`. Ese límite lo aplica Anthropic: no se puede saltar aunque alguien robe la key.
2. **Límites por usuario y por rol en NetAgent.** Sirven para el reparto justo y para saber quién gasta qué.
   En la pestaña *Usuarios* el administrador fija el límite diario de cada rol, el de usuarios concretos (manda
   sobre el del rol) y el mensual total. Aplican al instante y cada cambio queda auditado. Al alcanzar un
   límite, el agente se detiene **sin ejecutar más herramientas**.
3. **Presupuesto por pregunta.** Evita que una sola pregunta se coma el presupuesto del día.

Los límites de NetAgent son una **estimación** con precios de lista (`PRICES` en `app/usage.py`): pueden
pasarse del límite como mucho en una respuesta. Por eso la capa 1 es el respaldo.

## Seguridad

| Medida | Detalle |
|---|---|
| HTTPS por defecto | Caddy es el único servicio expuesto; NetAgent no publica puertos. HSTS y cookie `__Host-` con `Secure`, `HttpOnly` y `SameSite=strict` |
| Usuarios y roles | Lector, Operador, Aprobador y Administrador (ver tabla abajo). El rol se aplica al instante si un admin lo cambia |
| Segundo factor (MFA) | TOTP obligatorio para todos (`MFA_REQUIRED`). El secreto se guarda cifrado y un código no se puede reutilizar |
| Contraseñas | Hash scrypt, mínimo 12 caracteres y sin el nombre de usuario. Las contraseñas temporales que asigna un admin se deben cambiar en el primer inicio de sesión |
| Sesiones | Del lado del servidor: cerrar sesión, deshabilitar un usuario o cambiar su contraseña invalida sus sesiones al instante (una cookie robada deja de servir). Expiran tras 30 min de inactividad y 12 h máximo. Nuevo identificador tras el segundo factor |
| Bloqueo de intentos | 5 intentos fallidos (contraseña o código) por IP y por usuario → bloqueo de 5 minutos |
| Anti-CSRF | Cookie `SameSite=strict` más una cabecera obligatoria en toda petición que modifica algo |
| Cuatro ojos | Un cambio de configuración lo aprueba **otra persona** con rol Aprobador o Administrador, desde su propia bandeja de *Aprobaciones*. La bitácora registra quién lo pidió y quién lo aprobó |
| Credenciales de equipos | Cifradas (AES/Fernet) en `data/inventory.db`. Nunca se muestran en el panel ni se envían al modelo de IA |
| Filtro de privacidad | Los secretos se ocultan antes de llegar a la IA, con una segunda pasada "segura por defecto" para formatos desconocidos ([detalles](#privacidad-la-ia-no-ve-tus-secretos-pero-sigue-siendo-objetiva)) |
| Control de salida | Las herramientas no pueden contactar destinos externos sin tu aprobación (salvo `EGRESS_ALLOWLIST`). Los metadatos de nube, link-local y loopback (en HTTP) se bloquean siempre. Los dominios no se resuelven antes de aprobarse (evita exfiltración por DNS). `check_http` no sigue redirecciones |
| Defensa ante prompt injection | La IA trata toda salida de herramientas como datos no confiables. Aunque la engañaran, no puede sacar datos sin pasar por el control de salida y la aprobación |
| Solo lectura por defecto | Los comandos de consulta se validan por marca (`show`, `display`, `get`, `print`…), y después de un `\|` solo se permiten modificadores de una **lista blanca** por plataforma (`include`, `section`, `match`, `json`…). Se bloquean `configure`, `reload`, encadenar comandos y redirecciones, y también `\| email`, `\| bash` o `\| python` de NX-OS. El modo `enable` solo se activa si el comando lo necesita |
| Cambios con aprobación | Toda configuración pasa por una tarjeta de aprobación; sin respuesta en 15 min se rechaza. Un secreto solo puede reutilizarse en su propio contexto: `description [SECRETO#n]` se bloquea antes de pedirle nada a nadie |
| Verificación de clave SSH | Modo TOFU: se recuerda la clave de cada equipo y se bloquea la conexión si cambia (posible suplantación). La clave se verifica en la **conexión real** de Netmiko, no solo en una comprobación previa, así que un atacante en medio no puede presentar la clave correcta una vez y otra distinta después |
| Respaldo antes de cada cambio | Configuración completa antes y después, cifrada en `data/backups/`, con diff. Si no se puede obtener el respaldo previo, el cambio **no se aplica** |
| Llave de cifrado separada | La llave vive en `secrets/` y llega al contenedor como Docker secret, no en `data/`. NetAgent comprueba al arrancar que la llave corresponde al inventario |
| Escaneos limitados | Escaneo de puertos y barridos solo dentro de `ALLOWED_NETWORKS` |
| Contenedores endurecidos | Usuario sin privilegios, `cap_drop: ALL` (NetAgent no conserva ninguna capacidad; ping usa sockets ICMP sin privilegios; Caddy solo `NET_BIND_SERVICE`), `no-new-privileges`, sistema de archivos de **solo lectura** (solo se escribe en los volúmenes y en `/tmp` en memoria), límites de memoria, CPU y procesos, logs rotados, y `pip` eliminado de la imagen final |
| Cadena de suministro | Imágenes base fijadas por **digest**. Las 48 dependencias de Python están fijadas con versión exacta y **hash** (`--require-hashes`): un paquete alterado no se instala. Dependabot propone actualizaciones, y la CI corre las pruebas, `pip-audit` y Trivy en cada cambio y cada semana |
| Límites de gasto | Límite diario por usuario o rol (editable desde el panel) y mensual total, más un presupuesto de tokens por pregunta ([detalles](#costo-y-límites-de-la-api-de-claude)). Solo un administrador puede cambiarlos y cada cambio queda auditado |
| Auditoría completa | Inicios de sesión (exitosos, fallidos, bloqueados), MFA, cierres de sesión, usuarios creados o modificados, contraseñas, altas, cambios y bajas del inventario (qué campo cambió, nunca la contraseña), comandos en equipos, cambios pedidos, aprobados, rechazados, bloqueados o expirados, herramientas de red, accesos externos y descargas de respaldos |
| Auditoría a prueba de manipulación | Cada entrada lleva número de secuencia y una firma HMAC encadenada con la anterior, con una llave derivada de la llave maestra (fuera de `data/`). Editar, borrar o reordenar una línea se detecta, y la pestaña *Auditoría* muestra "✓ Integridad verificada" o dónde se rompió la cadena |
| Copia fuera de la VM | Cada entrada también sale por la salida estándar (`docker logs`) y, con `SYSLOG_HOST`, a tu servidor syslog o SIEM. Así ni siquiera borrar las últimas líneas pasa desapercibido |

**Roles:**

| Rol | Puede |
|---|---|
| Lector | Ver equipos, su estado y la auditoría |
| Operador | Lo anterior + usar el agente (diagnóstico, comandos de lectura) y proponer cambios |
| Aprobador | Lo anterior + aprobar cambios de **otros** usuarios y descargar respaldos de configuración |
| Administrador | Todo: usuarios, roles, restablecer contraseñas y MFA, e inventario de equipos |

**Recomendaciones:**
- Crea en tus equipos un **usuario dedicado** para NetAgent. Si solo quieres diagnóstico, dale privilegios
  de solo lectura (Cisco `privilege 1`/vista *parser view*, MikroTik grupo `read`, FortiGate perfil *read-only*).
  Es el control más fuerte: aunque todo lo demás fallara, el equipo rechazaría los cambios.
- Para entrar desde fuera de tu LAN, usa una VPN o un túnel (Tailscale, WireGuard, Cloudflare Tunnel) en vez
  de abrir el puerto 443 a internet.
- Limita `ALLOWED_NETWORKS` a tus subredes reales.
- Respalda `data/` y `secrets/netagent.key` **por separado**: quien tenga ambos puede descifrar las contraseñas.
- Configura `SYSLOG_HOST` para que la auditoría quede también fuera de la VM.
- Usa un **workspace dedicado con límite de gasto** en la consola de Anthropic (ver
  [Costo y límites](#costo-y-límites-de-la-api-de-claude)).
- No crees a mano las carpetas `caddy_data/` y `caddy_config/`: deja que Docker las cree. Caddy corre sin
  capacidades extra y necesita que esas carpetas sean suyas.
- La carpeta `data/`, en cambio, debe pertenecer al usuario del contenedor (uid 1000). El instalador la crea
  así. En una instalación manual, ejecuta `mkdir -p data && sudo chown 1000:1000 data` antes de
  `docker compose up`. Si no, NetAgent se detiene con un mensaje que indica exactamente ese comando.

Todos los hallazgos de la revisión de seguridad (altos, medios y mejoras opcionales) están corregidos.

### Mantener las dependencias al día

`requirements.in` lista las dependencias directas, y `requirements.txt` es el archivo **bloqueado** con
versiones exactas y hashes que usa la imagen. Para actualizar (o tras agregar una dependencia):

```bash
pip install uv
uv pip compile requirements.in --universal --python-version 3.12 --upgrade --generate-hashes -o requirements.txt
./scripts/check-deps.sh      # pip-audit (y Trivy sobre la imagen si existe)
docker compose up -d --build
```

Si subes el proyecto a GitHub, `.github/workflows/security.yml` corre las pruebas, `pip-audit` y Trivy en cada
cambio y cada lunes, y `.github/dependabot.yml` abre pull requests con actualizaciones de Python, de las
imágenes base y de las acciones.

### Pruebas de seguridad

```bash
python tests/test_privacy.py    # 56 casos: que no se filtre ningún secreto y que no se oculte de más
python tests/test_readonly.py   # 51 casos: comandos de solo lectura y lista blanca de modificadores "|"
python tests/test_security.py   # control de salida, SSRF, auditoría y restauración segura de secretos
python tests/test_ssh.py        # router Cisco falso: TOFU, ataque MITM, respaldos cifrados y diff
python tests/test_auth.py       # usuarios, roles, MFA, sesiones, cuatro ojos y bitácora a prueba de manipulación
python tests/test_budget.py     # límites de gasto de la API (diario por usuario y mensual)
python tests/test_agent_status.py # sin API key, API key inválida (401) y API key válida
python tests/test_change_safety.py # verificación y reversión automática, cambios externos/sin guardar, cumplimiento
python tests/test_troubleshooting.py # guías de diagnóstico y lectura del estado en IOS, NX-OS, IOS-XR y Junos
python tests/test_settings.py    # API key desde el panel: solo admin, verificación, cifrado, prioridad sobre .env
```

Si descubres un formato de configuración que se filtra, agrégalo primero a `tests/test_privacy.py`.

## Configuración (`.env`)

| Variable | Por defecto | Descripción |
|---|---|---|
| `ANTHROPIC_API_KEY` | — | API key de Claude (platform.claude.com) |
| `MODEL` | `claude-sonnet-5-5` | Modelo: `claude-sonnet-5-5`, `claude-opus-5-5` (más capaz) o `claude-haiku-5-5` (más barato) |
| `EFFORT` | `medium` | Profundidad de razonamiento: `low` a `max` |
| `NETAGENT_HOST` | — | IP o nombre con el que abres el panel por HTTPS (certificado de Caddy) |
| `ADMIN_USER` / `ADMIN_PASSWORD` | `admin` / — | Primer administrador (solo si no hay usuarios todavía) |
| `MFA_REQUIRED` | `true` | Segundo factor obligatorio para todos |
| `FOUR_EYES` | `true` | Un cambio lo aprueba otra persona. `false` si eres el único usuario |
| `SESSION_IDLE_MINUTES` / `SESSION_MAX_HOURS` | `30` / `12` | Expiración de sesiones |
| `APPROVAL_TIMEOUT_MINUTES` | `15` | Tiempo para aprobar un cambio antes de rechazarlo |
| `SYSLOG_HOST` / `SYSLOG_PORT` / `SYSLOG_PROTO` | — / `514` / `udp` | Copia de la auditoría a un servidor syslog o SIEM |
| `DAILY_BUDGET_USD_PER_USER` | `5` | Límite diario inicial por usuario (US$). Se ajusta por rol y por usuario desde el panel. `0` = sin límite |
| `MONTHLY_BUDGET_USD` | `100` | Límite mensual inicial para todos (US$), editable desde el panel. `0` = sin límite |
| `TASK_BUDGET_TOKENS` | `60000` | Tokens máximos por pregunta (mínimo 20 000) |
| `CONTEXT_CLEAR_TRIGGER_TOKENS` | `40000` | A partir de cuántos tokens se borran las salidas de herramientas antiguas |
| `CHANGE_REVERT_MINUTES` | `5` | Minutos del revert timer / commit confirmed al aplicar un cambio |
| `CHANGE_SETTLE_SECONDS` | `45` | Espera antes de verificar un cambio (máximo: la cuarta parte del temporizador de reversión) |
| `HEALTH_CHECK_HOUR` | `2` | Hora (UTC) de la revisión diaria de salud y cumplimiento. `-1` = desactivada |
| `BACKUP_RETENTION_DAYS` | `90` | Días que se conservan los respaldos programados (los de cambios, siempre) |
| `COOKIE_SECURE` | `true` | Ponlo en `false` solo para desarrollo local sin HTTPS |
| `PRIVACY_LEVEL` | `secrets` | Qué se oculta a la IA: `secrets`, `strict` u `off` |
| `EGRESS_ALLOWLIST` | DNS públicos | Destinos externos permitidos sin aprobación (IPs, CIDR o dominios) |
| `ALLOWED_NETWORKS` | redes privadas | Redes donde se permite escanear |
| `SSH_HOST_KEY_POLICY` | `tofu` | `tofu`, `strict` (solo `data/known_hosts`) u `off` |
| `SECRET_KEY_FILE` | `/run/secrets/netagent_key` (Docker) | Archivo con la llave de cifrado; lo pone `docker-compose.yml`. En desarrollo se usa `secrets/netagent.key` |

## Desarrollo sin Docker

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env      # y complétalo; agrega COOKIE_SECURE=false (sin HTTPS en local)
uvicorn app.main:app --reload --host 127.0.0.1 --port 8080
```

## Estructura

```
app/
  main.py         ← servidor web (FastAPI): login, usuarios, inventario, chat, aprobaciones, auditoría
  auth.py         ← usuarios, roles, contraseñas (scrypt), MFA TOTP y sesiones del lado del servidor
  approvals.py    ← aprobaciones compartidas entre usuarios (regla de cuatro ojos)
  settings.py     ← ajustes sensibles cifrados (API key de Anthropic configurada desde el panel)
  audit.py        ← bitácora firmada y encadenada, verificación y reenvío a syslog
  agent.py        ← agente de Claude (Tool Runner) y herramientas de equipos
  devices.py      ← SSH multimarca (Netmiko), validación de solo lectura, TOFU, auditoría
  privacy.py      ← filtro que oculta secretos antes de enviarlos a la IA
  db.py           ← inventario SQLite con contraseñas cifradas
  config.py       ← configuración desde .env
  tools/network.py← diagnóstico: ping, traceroute, DNS, puertos, HTTP/TLS, ARP...
  tools/safety.py ← control de salida (egress), bloqueo de metadatos/SSRF, redes permitidas
  static/         ← panel web (HTML/CSS/JS sin dependencias externas)
tests/            ← pruebas del filtro de privacidad, controles de seguridad y SSH (router falso)
  usage.py        ← gasto estimado, aciertos de caché, límites por usuario/rol/mes y presupuesto por pregunta
  netstate.py     ← foto del estado (interfaces, OSPF, EIGRP, BGP, MPLS, VRF, rutas) y detección de regresiones
  runbooks.py     ← guías de diagnóstico que el agente consulta (textos en guides/)
  compliance.py   ← reglas de endurecimiento por plataforma
  scheduler.py    ← revisión diaria: respaldos, cambios externos, cambios sin guardar, cumplimiento
scripts/init-secrets.sh ← crea la llave de cifrado en secrets/ (fuera de data/)
scripts/check-deps.sh   ← escaneo de vulnerabilidades (pip-audit y Trivy)
requirements.in / requirements.txt ← dependencias directas / bloqueadas con hashes
.github/          ← CI (pruebas, pip-audit, Trivy) y Dependabot
Dockerfile, docker-compose.yml, Caddyfile
```

## Agregar una marca o herramienta

- **Otra marca con SSH**: agrégala en `VENDORS` de `app/devices.py` con su `device_type` de
  [Netmiko](https://github.com/ktbyers/netmiko/blob/develop/PLATFORMS.md) y su familia de comandos de lectura.
- **Otra herramienta para el agente**: escribe una función con `@beta_tool` en `app/tools/network.py`
  (el docstring le explica a Claude cuándo usarla) y agrégala a `ALL_TOOLS`.
