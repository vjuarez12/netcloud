"""Pruebas de las guías de diagnóstico y de la lectura del estado en cada plataforma (sin equipos).

Ejecutar:  python tests/test_troubleshooting.py
"""

import os
import re
import sys
import tempfile

from cryptography.fernet import Fernet

os.environ.update({"DATA_DIR": tempfile.mkdtemp(), "SECRET_KEY": Fernet.generate_key().decode(), "AUDIT_STDOUT": "false"})
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app import agent, db, netstate, runbooks  # noqa: E402
from app.devices import validate_read_only  # noqa: E402

db.init_db()


class FakeConn:
    """Responde con las salidas dadas; lo demás es un comando no soportado."""

    def __init__(self, outputs):
        self.outputs = outputs

    def send_command(self, command, read_timeout=0):
        out = self.outputs.get(command, "% Invalid input detected at '^' marker.")
        if isinstance(out, Exception):
            raise out
        return out


NXOS = {
    "show ip interface brief vrf all": """IP Interface Status for VRF "default"(1)
Interface            IP Address      Interface Status
Lo0                  10.255.0.1      protocol-up/link-up/admin-up
Eth1/1               10.0.0.1        protocol-up/link-up/admin-up
Eth1/2               10.0.1.1        protocol-down/link-down/admin-up
IP Interface Status for VRF "PROD"(3)
Vlan10               172.16.10.1     protocol-up/link-up/admin-up""",
    "show ip ospf neighbors vrf all": """ OSPF Process ID 1 VRF default
 Total number of neighbors: 1
 Neighbor ID     Pri State            Up Time  Address         Interface
 10.255.0.2        1 FULL/DR          1w2d     10.0.0.2        Eth1/1
 OSPF Process ID 1 VRF PROD
 Total number of neighbors: 2
 Neighbor ID     Pri State            Up Time  Address         Interface
 10.255.0.2        1 FULL/ -          1w2d     172.16.10.2     Vlan10
 10.255.0.3        1 INIT/DROTHER     00:00:03 172.16.10.3     Vlan10""",
    "show ip eigrp neighbors vrf all": """IP-EIGRP neighbors for process 100 VRF default
H   Address                 Interface       Hold  Uptime  SRTT   RTO  Q  Seq
                                            (sec)         (ms)       Cnt Num
0   10.0.0.2                Eth1/1          13   00:02:10  1    50    0   8
IP-EIGRP neighbors for process 100 VRF PROD""",
    "show ip bgp summary vrf all": """BGP summary information for VRF default, address family IPv4 Unicast
BGP router identifier 10.255.0.1, local AS number 65001
Neighbor        V    AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
10.255.0.2      4 65001   12000   12001       30    0    0     1w2d 12
BGP summary information for VRF PROD, address family IPv4 Unicast
Neighbor        V    AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
172.16.10.9     4 65010      50      51       30    0    0 00:40:01 5
172.16.10.8     4 65011       0       0        0    0    0 00:40:01 Idle""",
    "show ip route summary": "IP Route Table for VRF \"default\"\nTotal number of routes: 40\nTotal number of paths:  41",
    "show ip route summary vrf all": """IP Route Table for VRF "default"
Total number of routes: 40
IP Route Table for VRF "PROD"
Total number of routes: 9""",
}

XR = {
    "show ipv4 interface brief": """Interface                      IP-Address      Status          Protocol Vrf-Name
Loopback0                      10.255.0.1      Up              Up       default
GigabitEthernet0/0/0/0         10.0.0.1        Up              Up       default
GigabitEthernet0/0/0/1         unassigned      Shutdown        Down     default""",
    "show ospf neighbor": """Neighbors for OSPF 1
Neighbor ID     Pri   State           Dead Time   Address         Interface
10.255.0.2      1     FULL/  -        00:00:33    10.0.0.2        GigabitEthernet0/0/0/0
    Neighbor is up for 1w2d""",
    "show bgp summary": """Neighbor        Spk    AS MsgRcvd MsgSent   TblVer  InQ OutQ  Up/Down  St/PfxRcd
10.255.0.2        0 65001   12000   12001       30    0    0    1w2d         12""",
    "show bgp vrf all summary": """VRF: CLIENTE
-------------
Neighbor        Spk    AS MsgRcvd MsgSent   TblVer  InQ OutQ  Up/Down  St/PfxRcd
172.16.1.2        0 65010      50      51       30    0    0 00:40:01          5""",
    "show bgp vpnv4 unicast summary": """Neighbor        Spk    AS MsgRcvd MsgSent   TblVer  InQ OutQ  Up/Down  St/PfxRcd
10.255.0.9        0 65001   12000   12001       30    0    0    1w2d         44""",
    "show mpls ldp neighbor brief": """Peer               GR  NSR  Up Time     Discovery   Addresses     Labels
                                        ipv4  ipv6  ipv4  ipv6  ipv4   ipv6
-----------------  --  ---  ----------  ----------  ----------  ------------
10.255.0.2:0       N   N    1w2d        1     0     3     0     12     0""",
    "show route summary": "Route Source   Routes  Backup  Deleted  Memory(bytes)\nospf 1         20      0       0        4800\nTotal          31      1       0        7680",
    "show route vrf all summary": """VRF: CLIENTE
Route Source   Routes  Backup  Deleted  Memory(bytes)
Total          7       0       0        1680""",
}

JUNOS = {
    "show interfaces terse": """Interface               Admin Link Proto    Local                 Remote
ge-0/0/0                up    up
ge-0/0/0.0              up    up   inet     10.0.0.1/30
ge-0/0/1                up    down""",
    "show ospf neighbor": """Address          Interface              State           ID               Pri  Dead
10.0.0.2         ge-0/0/0.0             Full            10.255.0.2       128    36""",
    "show bgp summary": """Peer                     AS      InPkt     OutPkt    OutQ   Flaps Last Up/Dwn State|#Active/Received/Accepted/Damped...
10.255.0.2            65001       1200       1201       0       0     1w2d Establ
  inet.0: 5/12/12/0
10.255.0.3            65001          0          0       0       0     1w2d Active""",
    "show ldp session": """  Address                           State       Connection  Hold time  Adv. Mode
10.255.0.2                          Operational Open          25         DU""",
    "show route summary": """inet.0: 31 destinations, 35 routes (31 active, 0 holddown, 0 hidden)
CLIENTE.inet.0: 7 destinations, 7 routes (7 active, 0 holddown, 0 hidden)""",
}


def test_1_nxos_state():
    s = netstate.snapshot(FakeConn(NXOS), "cisco_nxos")
    assert set(s["interfaces"]) == {"Lo0", "Eth1/1", "Vlan10"}, s["interfaces"]
    assert set(s["ospf"]) == {"10.255.0.2 vía Eth1/1", "10.255.0.2 vía Vlan10 (VRF PROD)"}, s["ospf"]
    assert set(s["eigrp"]) == {"10.0.0.2 vía Eth1/1"}, s["eigrp"]
    assert set(s["bgp"]) == {"10.255.0.2", "172.16.10.9 (VRF PROD)"}, s["bgp"]
    assert s["routes"] == 40 and s["vrf_routes"] == {"PROD": 9}, s


def test_2_xr_state():
    s = netstate.snapshot(FakeConn(XR), "cisco_xr")
    assert set(s["interfaces"]) == {"Loopback0", "GigabitEthernet0/0/0/0"}, s["interfaces"]
    assert set(s["ospf"]) == {"10.255.0.2 vía GigabitEthernet0/0/0/0"}
    assert set(s["bgp"]) == {"10.255.0.2", "172.16.1.2 (VRF CLIENTE)"}, s["bgp"]
    assert set(s["vpnv4"]) == {"10.255.0.9"} and set(s["ldp"]) == {"10.255.0.2"}, s
    assert s["routes"] == 31 and s["vrf_routes"] == {"CLIENTE": 7}, s


def test_3_junos_state():
    s = netstate.snapshot(FakeConn(JUNOS), "juniper_junos")
    assert set(s["interfaces"]) == {"ge-0/0/0", "ge-0/0/0.0"} and set(s["ospf"]) == {"10.255.0.2 vía ge-0/0/0.0"}, s
    assert set(s["bgp"]) == {"10.255.0.2"} and set(s["ldp"]) == {"10.255.0.2"}, s
    assert s["routes"] == 31 and s["vrf_routes"] == {"CLIENTE": 7}, s
    after = netstate.snapshot(FakeConn({**JUNOS, "show interfaces terse": "", "show ospf neighbor": ""}), "juniper_junos", s)
    r = netstate.compare(s, after, ["set interfaces ge-0/0/0 disable"])
    assert not r["regressions"], r  # apagada a propósito: se llevan su unidad y su vecino
    r = netstate.compare(s, after, ["set interfaces ge-0/0/0 mtu 1400"])
    assert len(r["regressions"]) == 3, r


def test_4_intent_only_explains_what_is_turned_off():
    down = lambda *lines: netstate.intent(list(lines))["downed"]  # noqa: E731
    assert down("interface Gi0/1", " shutdown") == {"Gi0/1"}
    assert down("interface Gi0/1", " mtu 1400") == set(), "tocar una interfaz no justifica perder su vecino"
    assert down("interface Gi0/1", " shutdown", " no shutdown") == set(), "reiniciarla tampoco"
    assert down("interface range Gi0/1 - 3 , Gi0/7", " shutdown") == {"Gi0/1", "Gi0/2", "Gi0/3", "Gi0/7"}
    assert down("no interface Tunnel0") == {"Tunnel0"}
    assert down("interface Gi0/1", " description x", "router ospf 1", " shutdown") == set(), "ese shutdown es de OSPF"
    assert netstate._same_iface("GigabitEthernet0/1", "Gi0/1") and netstate._same_iface("Gi0/1.10", "gigabitethernet 0/1")
    assert not netstate._same_iface("GigabitEthernet1/0/1", "Gi0/1") and not netstate._same_iface("Gi0/11", "Gi0/1")


def test_5_direct_ebgp_on_shut_interface_is_expected():
    before = {"bgp": netstate._bgp("203.0.113.1 4 65000 1 1 1 0 0 01:00:00 3\n10.255.0.2 4 65001 1 1 1 0 0 01:00:00 3")}
    running = "interface GigabitEthernet0/1\n ip address 203.0.113.2 255.255.255.252\ninterface Loopback0\n ip address 10.255.0.1 255.255.255.255"
    r = netstate.compare(before, {"bgp": {}}, ["interface Gi0/1", " shutdown"], running)
    assert r["expected"] == ["vecinos BGP: perdido 203.0.113.1"], r
    assert r["regressions"] == ["vecinos BGP: perdido 10.255.0.2"], "perder el iBGP entre loopbacks sí es inesperado"


def test_6_vrf_names_are_safe_and_bounded():
    out = "  Name      Default RD   Protocols  Interfaces\n  BUENA     65001:1      ipv4       Gi0/1\n  mala;reload  65001:2   ipv4  Gi0/2\n  SIN-RD    <not set>    ipv4       Gi0/3\n                                                    Gi0/4"
    assert netstate._vrf_names(out) == ["BUENA", "SIN-RD"], netstate._vrf_names(out)
    many = "\n".join(f"  V{i}   1:{i}   ipv4   Gi0/{i}" for i in range(30))
    s = netstate.snapshot(FakeConn({"show vrf": many}), "cisco_ios")
    assert len(s["vrfs"]) == netstate.MAX_VRFS and "30 VRF" in s["notes"][0], "se avisa de lo que no se verificó"


def test_7_baseline_failures_are_not_compared_but_later_failures_raise():
    broken = {**NXOS, "show mpls ldp neighbor": TimeoutError("x")}
    base = netstate.snapshot(FakeConn(broken), "cisco_nxos")
    assert "ldp" not in base
    netstate.snapshot(FakeConn(broken), "cisco_nxos", base)  # ya fallaba antes del cambio: se omite
    base = netstate.snapshot(FakeConn(NXOS), "cisco_nxos")
    try:
        netstate.snapshot(FakeConn({**NXOS, "show ip ospf neighbors vrf all": TimeoutError("x")}), "cisco_nxos", base)
        raise AssertionError("debió fallar")
    except TimeoutError:
        pass


def test_8_every_guide_command_passes_the_read_only_filter():
    commands = [(t, c) for t, g in runbooks.GUIDES.items() for c in re.findall(r"`((?:show|ping|traceroute) [^`]+)`", g)]
    assert len(commands) > 80
    for topic, cmd in commands:
        try:
            validate_read_only("cisco_ios", cmd)
        except PermissionError as e:
            raise AssertionError(f"la guía '{topic}' recomienda un comando que NetAgent bloquea: {cmd}") from e


def test_9_state_commands_are_read_only():
    for vendor, checks in netstate.STATE_CHECKS.items():
        for _, command, _ in checks:
            validate_read_only(vendor, command)


def test_10_agent_has_guides_on_demand():
    tool = next(t for t in agent.ChatSession("ana").tools if t.name == "troubleshooting_guide")
    assert tool.call({"topic": " BGP "}).startswith("# BGP")
    assert "Temas disponibles" in tool.call({"topic": "../../secrets/netagent.key"}), "solo temas de la lista"
    for topic, text in runbooks.GUIDES.items():
        assert f"- {topic}:" in agent.SYSTEM_PROMPT and topic in tool.to_dict()["description"] + str(tool.to_dict()["input_schema"])
        assert max(text.splitlines(), key=len) not in agent.SYSTEM_PROMPT, "el contenido no va en el prompt: se paga solo al usarlo"
    assert agent._device_probe_targets(["ping mpls ipv4 10.0.0.2/32"]) == ["10.0.0.2"]


if __name__ == "__main__":
    import traceback

    ok = True
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            try:
                fn()
                print(f"OK    {name}")
            except Exception:
                ok = False
                print(f"FALLA {name}")
                traceback.print_exc()
    sys.exit(0 if ok else 1)
