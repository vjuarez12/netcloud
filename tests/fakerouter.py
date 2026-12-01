"""Router Cisco IOS falso (servidor SSH con paramiko) para las pruebas.

El estado operativo DEPENDE de la configuración, como en un equipo real:
  - una interfaz con 'shutdown' en su bloque queda down/down
  - el vecino OSPF existe solo si hay 'router ospf 1'
  - el vecino BGP 203.0.113.1 está establecido salvo ' neighbor 203.0.113.1 shutdown'
  - el total de rutas baja si se quita OSPF
Soporta: show running-config/startup-config/version/archive/ip interface brief/ip ospf neighbor/
ip bgp summary/ip route summary, write memory, configure terminal [revert timer N], configure confirm,
configure revert now. 'crypto key zeroize' corta la conexión (simula perder el acceso a mitad del cambio).
"""

import socket
import threading

import paramiko

KEY_A = paramiko.RSAKey.generate(2048)
KEY_B = paramiko.RSAKey.generate(2048)  # mismo tipo, otra clave
KEY_C = paramiko.ECDSAKey.generate()  # otro tipo de clave

BASE_CONFIG = [
    "hostname R1",
    "enable secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM",
    "username admin privilege 15 password 7 0822455D0A16",
    "ip ssh version 2",
    "snmp-server community Sup3rS3cret RO",
    "ntp server 10.0.0.50",
    "interface GigabitEthernet0/0",
    " ip address 10.0.0.1 255.255.255.0",
    "interface GigabitEthernet0/1",
    " description WAN",
    " ip address 198.51.100.2 255.255.255.252",
    "router ospf 1",
    " network 10.0.0.0 0.0.0.255 area 0",
    "router bgp 65001",
    " neighbor 203.0.113.1 remote-as 65000",
    "line vty 0 4",
    " transport input telnet ssh",
    " exec-timeout 0 0",
]

VERSION = """Cisco IOS Software, C2900 Software (C2900-UNIVERSALK9-M), Version 15.7(3)M4b, RELEASE SOFTWARE (fc1)
ROM: System Bootstrap, Version 15.0(1r)M16, RELEASE SOFTWARE (fc1)
R1 uptime is 12 weeks, 3 days, 4 hours, 10 minutes
System image file is "flash:c2900-universalk9-mz.SPA.157-3.M4b.bin"
cisco CISCO2911/K9 (revision 1.0) with 491520K/32768K bytes of memory.
Processor board ID FTX1234ABCD
Configuration register is 0x2102"""


def _block(config: list[str], header: str) -> tuple[int, int] | None:
    if header not in config:
        return None
    start = config.index(header)
    end = start + 1
    while end < len(config) and config[end].startswith(" "):
        end += 1
    return start, end


class FakeRouter:
    def __init__(self):
        self.config = list(BASE_CONFIG)
        self.startup = list(BASE_CONFIG)
        self.archive_enabled = True
        self.pending_revert: list[str] | None = None
        self.commands_seen: list[str] = []
        self.keys_by_connection = lambda n: KEY_A
        self.broken_show_run = False
        self.connections = 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(20)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    # ---------- estado operativo derivado de la configuración ----------

    def interfaces(self) -> list[tuple[str, str, bool]]:
        out = []
        for name, ip in (("GigabitEthernet0/0", "10.0.0.1"), ("GigabitEthernet0/1", "198.51.100.2")):
            blk = _block(self.config, f"interface {name}")
            up = bool(blk) and " shutdown" not in self.config[blk[0]:blk[1]]
            out.append((name, ip, up))
        return out

    def ospf_up(self) -> bool:
        return "router ospf 1" in self.config and self.interfaces()[0][2]

    def bgp_up(self) -> bool:
        return "router bgp 65001" in self.config and " neighbor 203.0.113.1 shutdown" not in self.config

    def show(self, cmd: str) -> str:
        if cmd == "show running-config":
            if self.broken_show_run:
                return "% Invalid input detected at '^' marker."
            return "Building configuration...\n\nCurrent configuration : 1234 bytes\n!\n" + "\n".join(self.config) + "\nend"
        if cmd == "show startup-config":
            return "Using 1234 out of 262136 bytes\n!\n" + "\n".join(self.startup) + "\nend"
        if cmd == "show version":
            return VERSION
        if cmd == "show archive":
            return ("The maximum archive configurations allowed is 10.\nThere are currently 1 archive configurations saved."
                    if self.archive_enabled else "Archive feature not enabled")
        if cmd == "show ip interface brief":
            rows = ["Interface              IP-Address      OK? Method Status                Protocol"]
            for name, ip, up in self.interfaces():
                st = "up                    up" if up else "administratively down down"
                rows.append(f"{name:<22} {ip:<15} YES NVRAM  {st}")
            return "\n".join(rows)
        if cmd == "show ip ospf neighbor":
            if not self.ospf_up():
                return ""
            return ("Neighbor ID     Pri   State           Dead Time   Address         Interface\n"
                    "10.255.0.2        1   FULL/DR         00:00:35    10.0.0.2        GigabitEthernet0/0")
        if cmd == "show ip bgp summary":
            if "router bgp 65001" not in self.config:
                return "% BGP not active"
            state = "3" if self.bgp_up() else "Idle (Admin)"
            return ("BGP router identifier 10.255.0.1, local AS number 65001\n\n"
                    "Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd\n"
                    f"203.0.113.1     4        65000     120     118        5    0    0 01:52:10 {state}")
        if cmd == "show ip route summary":
            subnets = 8 + (12 if self.ospf_up() else 0) + (3 if self.bgp_up() else 0)
            return ("IP routing table name is default (0x0)\nRoute Source    Networks    Subnets     Replicates  Overhead    Memory (bytes)\n"
                    f"connected       0           4           0           384         1216\nTotal           2           {subnets}           0           1152        3648")
        return "% Invalid input detected at '^' marker."

    def apply_line(self, raw: str, context: list[str]) -> None:
        line = raw.rstrip()
        stripped = line.strip()
        if stripped.startswith("interface ") or stripped.startswith("router "):
            header = stripped
            context[:] = [header]
            if header not in self.config:
                self.config.append(header)
            return
        if stripped.startswith("no ") and not line.startswith(" "):
            target = stripped[3:]
            blk = _block(self.config, target)
            if blk:
                del self.config[blk[0]:blk[1]]
            elif target in self.config:
                self.config.remove(target)
            context[:] = []
            return
        if line.startswith(" ") and context:
            blk = _block(self.config, context[0])
            sub = " " + stripped
            if stripped.startswith("no "):
                if " " + stripped[3:] in self.config[blk[0]:blk[1]]:
                    self.config.pop(self.config.index(" " + stripped[3:], blk[0], blk[1]))
            elif sub not in self.config[blk[0]:blk[1]]:
                self.config.insert(blk[1], sub)
            return
        context[:] = []
        self.config.append(stripped)

    # ---------- servidor SSH ----------

    def _accept(self):
        while True:
            client, _ = self.sock.accept()
            self.connections += 1
            threading.Thread(target=self._serve, args=(client, self.connections), daemon=True).start()

    def _serve(self, client, n):
        t = paramiko.Transport(client)
        t.add_server_key(self.keys_by_connection(n))
        router = self

        class Server(paramiko.ServerInterface):
            def check_auth_password(self, username, password):
                return paramiko.AUTH_SUCCESSFUL if password == "lab-pass" else paramiko.AUTH_FAILED

            def get_allowed_auths(self, username):
                return "password"

            def check_channel_request(self, kind, chanid):
                return paramiko.OPEN_SUCCEEDED

            def check_channel_pty_request(self, *a):
                return True

            def check_channel_shell_request(self, channel):
                threading.Thread(target=router._shell, args=(channel,), daemon=True).start()
                return True

        try:
            t.start_server(server=Server())
        except Exception:
            return

    def _shell(self, chan):
        mode = "exec"
        context: list[str] = []
        prompt = lambda: "R1(config)#" if mode == "config" else "R1#"  # noqa: E731
        chan.send(prompt())
        buf = ""
        try:
            while True:
                data = chan.recv(1024)
                if not data:
                    return
                for ch in data.decode(errors="ignore"):
                    if ch not in "\r\n":
                        buf += ch
                        chan.send(ch)  # eco, como un equipo real
                        continue
                    raw, cmd, buf = buf.rstrip(), buf.strip(), ""
                    if cmd:
                        self.commands_seen.append(cmd)
                    out = ""
                    if cmd in ("", "terminal width 511", "terminal length 0", "terminal no monitor"):
                        pass
                    elif cmd == "crypto key zeroize":
                        chan.close()  # el cambio "corta" el acceso de gestión
                        return
                    elif cmd.startswith("configure terminal revert timer"):
                        self.pending_revert = list(self.config)
                        mode = "config"
                    elif cmd in ("configure terminal", "conf t"):
                        mode = "config"
                    elif cmd == "configure confirm":
                        self.pending_revert = None
                    elif cmd == "configure revert now":
                        if self.pending_revert is not None:
                            self.config, self.pending_revert = self.pending_revert, None
                            out = "Rollback Done"
                    elif cmd in ("end",) or (cmd == "exit" and mode == "config"):
                        mode, context = "exec", []
                    elif mode == "config":
                        self.apply_line(raw, context)
                    elif cmd in ("write mem", "write memory", "copy running-config startup-config"):
                        self.startup = list(self.config)
                        out = "Building configuration...\n[OK]"
                    elif cmd.startswith("ping "):
                        out = "!!!!!\nSuccess rate is 100 percent (5/5)"
                    else:
                        out = self.show(cmd)
                    chan.send("\r\n" + (out.replace("\n", "\r\n") + "\r\n" if out else "") + prompt())
        except Exception:
            return
