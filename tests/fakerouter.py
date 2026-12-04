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
import time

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

# Se añade a BASE_CONFIG en las pruebas de EIGRP, MPLS y VRF (PE de una L3VPN)
PE_CONFIG = [
    "vrf definition CLIENTE",
    " rd 65001:1",
    " route-target import 65001:1",
    "interface GigabitEthernet0/2",
    " vrf forwarding CLIENTE",
    " ip address 172.16.1.1 255.255.255.252",
    "router eigrp 100",
    " network 198.51.100.0",
    "mpls ldp router-id Loopback0",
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
        self.applied_at: dict[str, float] = {}  # línea -> momento en que se aplicó
        self.broken_after: str | None = None  # este comando deja de responder tras aplicar un cambio
        self.connections = 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(20)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    # ---------- estado operativo derivado de la configuración ----------

    def interfaces(self) -> list[tuple[str, str, bool]]:
        out = []
        for name, ip in (("GigabitEthernet0/0", "10.0.0.1"), ("GigabitEthernet0/1", "198.51.100.2"),
                         ("GigabitEthernet0/2", "172.16.1.1")):
            blk = _block(self.config, f"interface {name}")
            if not blk and name.endswith("0/2"):
                continue  # solo existe con PE_CONFIG
            up = bool(blk) and " shutdown" not in self.config[blk[0]:blk[1]]
            out.append((name, ip, up))
        return out

    def ospf_up(self) -> bool:
        # Un hello-interval distinto al del vecino no lo tira al instante: cae cuando vence el dead timer
        if " ip ospf hello-interval 5" in self.config and self._since(" ip ospf hello-interval 5") > 0.6:
            return False
        return "router ospf 1" in self.config and self.interfaces()[0][2]

    def _since(self, line: str) -> float:
        return time.monotonic() - self.applied_at.get(line, 0.0)

    def eigrp_up(self) -> bool:
        return "router eigrp 100" in self.config and self.interfaces()[1][2]

    def ldp_up(self) -> bool:
        return "mpls ldp router-id Loopback0" in self.config and self.interfaces()[0][2]

    def vpnv4_up(self) -> bool:
        # send-community reinicia la sesión, pero vuelve sola a los 1.5 s
        return self._since(" neighbor 10.255.0.2 send-community both") > 1.5

    def has_vrf(self) -> bool:
        return "vrf definition CLIENTE" in self.config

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
        if cmd == "show ip eigrp neighbors":
            return self._eigrp(100, "198.51.100.1", "Gi0/1") if self.eigrp_up() else ""
        if cmd == "show mpls ldp neighbor":
            return ("    Peer LDP Ident: 10.255.0.2:0; Local LDP Ident 10.255.0.1:0\n"
                    "\tTCP connection: 10.255.0.2.646 - 10.255.0.1.31337\n\tState: Oper; Msgs sent/rcvd: 120/118; Downstream\n"
                    "\tLDP discovery sources:\n\t  GigabitEthernet0/0, Src IP addr: 10.0.0.2\n") if self.ldp_up() else ""
        if cmd == "show vrf":
            return ("  Name                             Default RD            Protocols   Interfaces\n"
                    "  CLIENTE                          65001:1               ipv4        Gi0/2\n") if self.has_vrf() else ""
        if cmd == "show ip bgp vpnv4 all summary":
            if not self.has_vrf():
                return ""
            return self._bgp([("10.255.0.2", "7" if self.vpnv4_up() else "Active"), ("172.16.1.2", "4" if self.interfaces()[2][2] else "Idle")])
        if "vrf CLIENTE" in cmd:
            if not self.has_vrf():
                return "% VRF CLIENTE does not exist"
            up = self.interfaces()[2][2]
            if cmd == "show ip eigrp vrf CLIENTE neighbors":
                return self._eigrp(200, "172.16.1.2", "Gi0/2") if up else ""
            if cmd == "show ip bgp vpnv4 vrf CLIENTE summary":
                return self._bgp([("172.16.1.2", "4" if up else "Idle")])
            if cmd == "show ip route vrf CLIENTE summary":
                n = (2 if up else 0) + (4 if " route-target import 65001:1" in self.config and up else 0)
                if " route-target import 65001:1" not in self.config:
                    n = 0
                return f"IP routing table name is CLIENTE (0x1)\nTotal           0           {n}           0           576         1824"
        return "% Invalid input detected at '^' marker."

    @staticmethod
    def _eigrp(asn: int, ip: str, iface: str) -> str:
        return (f"EIGRP-IPv4 Neighbors for AS({asn})\n"
                "H   Address                 Interface              Hold Uptime   SRTT   RTO  Q  Seq\n"
                "                                                   (sec)         (ms)       Cnt Num\n"
                f"0   {ip:<23} {iface:<22} 12 01:10:22    5   100  0  42")

    @staticmethod
    def _bgp(peers: list[tuple[str, str]]) -> str:
        return ("BGP router identifier 10.255.0.1, local AS number 65001\n\n"
                "Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd\n"
                + "\n".join(f"{ip:<15} 4        65001     120     118        5    0    0 01:52:10 {st}" for ip, st in peers))

    def apply_line(self, raw: str, context: list[str]) -> None:
        line = raw.rstrip()
        stripped = line.strip()
        self.applied_at[line] = time.monotonic()
        if stripped.startswith(("interface ", "router ", "vrf definition ")):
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
                    elif self.broken_after == cmd and self.applied_at:
                        continue  # el equipo deja de contestar (p. ej. el cambio cortó el acceso)
                    else:
                        out = self.show(cmd)
                    chan.send("\r\n" + (out.replace("\n", "\r\n") + "\r\n" if out else "") + prompt())
        except Exception:
            return
