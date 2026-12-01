"""Pruebas de las mejoras de operación (contra un router Cisco falso con estado realista):

- validación antes/después de un cambio y reversión automática (revert timer)
- cambios esperados vs regresiones
- sin 'archive': aplica sin reversión y lo advierte
- pérdida de conexión a mitad del cambio: el equipo revierte solo
- cambios sin guardar (activa vs guardada) y cambios fuera de NetAgent
- auditoría de endurecimiento, versión/uptime y salida estructurada (TextFSM)
- estado ICMP/SSH

Ejecutar:  python tests/test_change_safety.py
"""

import os
import sys
import tempfile

from cryptography.fernet import Fernet

os.environ.update({"DATA_DIR": tempfile.mkdtemp(), "SECRET_KEY": Fernet.generate_key().decode(),
                   "SSH_HOST_KEY_POLICY": "tofu", "AUDIT_STDOUT": "false", "CHANGE_REVERT_MINUTES": "5", "CHANGE_READ_TIMEOUT": "8"})
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from app import audit, compliance, db, devices, scheduler  # noqa: E402
from fakerouter import BASE_CONFIG, FakeRouter  # noqa: E402

router = FakeRouter()
db.init_db()
scheduler.init_health()
db.save_device({"name": "r1", "host": "127.0.0.1", "port": router.port, "vendor": "cisco_ios",
                "username": "netadmin", "password": "lab-pass"})
DEV = db.get_device("r1")


def reset():
    router.config, router.startup = list(BASE_CONFIG), list(BASE_CONFIG)
    router.archive_enabled, router.pending_revert = True, None
    router.commands_seen.clear()


def test_01_successful_change_is_verified_and_confirmed():
    reset()
    out = devices.apply_config("r1", ["interface GigabitEthernet0/1", " description Enlace-ISP"], False, "ana")
    assert "✅ Verificación posterior sin regresiones" in out, out
    assert "configure terminal revert timer 5" in router.commands_seen, router.commands_seen
    assert "configure confirm" in router.commands_seen and router.pending_revert is None
    assert " description Enlace-ISP" in router.config
    assert "interfaces up: 2 → 2" in out and "OSPF neighbors (FULL): 1 → 1" in out


def test_02_regression_triggers_automatic_revert():
    reset()
    out = devices.apply_config("r1", ["no router ospf 1"], False, "ana")
    assert "REGRESIÓN DETECTADA" in out and "REVIRTIÓ" in out, out
    assert "OSPF neighbors (FULL): lost 10.255.0.2" in out
    assert "configure revert now" in router.commands_seen
    assert "router ospf 1" in router.config, "la configuración debe haber vuelto a la anterior"
    entry = next(e for e in audit.read() if e["device"] == "r1" and e["action"].startswith("config"))
    assert entry["action"] == "config-revertido" and not entry["ok"]


def test_03_expected_change_is_not_a_regression():
    reset()
    out = devices.apply_config("r1", ["interface GigabitEthernet0/1", " shutdown"], False, "ana")
    assert "✅" in out and "Cambios esperados" in out and "lost GigabitEthernet0/1" in out, out
    assert "configure revert now" not in router.commands_seen
    reset()
    out = devices.apply_config("r1", ["router bgp 65001", " neighbor 203.0.113.1 shutdown"], False, "ana")
    assert "✅" in out and "BGP neighbors: lost 203.0.113.1" in out, "apagar el vecino mencionado es esperado"


def test_04_without_archive_applies_with_warning():
    reset()
    router.archive_enabled = False
    out = devices.apply_config("r1", ["interface GigabitEthernet0/1", " description X"], False, "ana")
    assert "Sin reversión automática" in out and "archive" in out, out
    assert not any(c.startswith("configure terminal revert timer") for c in router.commands_seen)
    assert " description X" in router.config


def test_05_connection_lost_mid_change_reports_auto_revert():
    reset()
    try:
        devices.apply_config("r1", ["crypto key zeroize"], False, "ana")
        raise AssertionError("debió fallar")
    except RuntimeError as e:
        assert "volverá SOLO a la configuración anterior en 5 minutos" in str(e), e
        assert "dejó de responder" in str(e) and "Pattern not detected" not in str(e), e
    assert router.pending_revert is not None, "el temporizador quedó armado en el equipo"


def test_06_unsaved_changes_and_save():
    reset()
    devices.apply_config("r1", ["ntp server 10.0.0.51"], False, "ana")
    h = scheduler.check_device(DEV)
    assert h["unsaved"] == 1 and h["unsaved_lines"] == ["+ntp server 10.0.0.51"], h["unsaved_lines"]
    devices.apply_config("r1", ["ntp server 10.0.0.52"], True, "ana")  # save=True → write memory
    h = scheduler.check_device(DEV)
    assert h["unsaved"] == 0, h["unsaved_lines"]


def test_07_out_of_band_change_detected():
    scheduler.check_device(DEV)  # línea base: respaldo programado
    router.config.append("username backdoor privilege 15 password 0 hacked")  # alguien entra por fuera
    h = scheduler.check_device(DEV)
    assert h["drift"] == 1, h
    assert any("username backdoor" in ln for ln in h["drift_lines"]) and "hacked" not in h["drift_lines"], h["drift_lines"]
    assert any(e["action"] == "cambio-no-autorizado" for e in audit.read())
    h2 = scheduler.check_device(DEV)
    assert h2["drift"] == 0, "una vez registrado, el siguiente respaldo es la nueva referencia"


def test_08_facts_and_compliance():
    reset()
    h = scheduler.check_device(DEV)
    assert h["version"] == "15.7(3)M4b" and "12 weeks" in h["uptime"] and "CISCO2911" in h["model"], h
    comp = h["compliance"]
    by_id = {f["id"]: f for f in comp["findings"]}
    assert not by_id["ios-vty-ssh"]["ok"], "telnet habilitado en VTY debe fallar"
    assert not by_id["ios-exec-timeout"]["ok"], "exec-timeout 0 0 debe fallar"
    assert not by_id["ios-snmp"]["ok"] and not by_id["ios-user-secret"]["ok"]
    assert by_id["ios-ssh-v2"]["ok"] and by_id["ios-ntp"]["ok"]
    assert "0822455D0A16" not in str(comp) and "Sup3rS3cret" not in str(comp), "la evidencia no muestra secretos"
    assert by_id["ios-enable-secret"]["evidence"] == "enable con hash: presente", "los textos propios no se ocultan"
    assert "SECRETO" not in by_id["ios-snmp"]["evidence"], by_id["ios-snmp"]["evidence"]
    hardened = "\n".join(BASE_CONFIG).replace(" transport input telnet ssh", " transport input ssh\n access-class MGMT in") \
        .replace(" exec-timeout 0 0", " exec-timeout 10 0")
    assert compliance.evaluate("cisco_ios", hardened)["passed"] > comp["passed"]


def test_09_structured_output():
    out = devices.run_show_commands("r1", ["show ip interface brief", "show ip bgp summary"], "ana")
    assert "[estructurado, 2 filas]" in out and "interface | ip_address | status | proto" in out, out
    assert "bgp_neighbor" in out and "203.0.113.1" in out
    raw = devices.run_show_commands("r1", ["show ip interface brief"], "ana", structured=False)
    assert "estructurado" not in raw and "IP-Address" in raw


def test_10_icmp_vs_ssh_status():
    st = devices.check_reachability([{"id": 1, "host": "127.0.0.1", "port": 1}])[1]
    assert st["online"] is False and st["icmp"] is True, st  # responde ping, puerto SSH cerrado


if __name__ == "__main__":
    import traceback

    ok = True
    for name, fn in sorted((n, f) for n, f in globals().items() if n.startswith("test_")):
        try:
            fn()
            print(f"OK    {name}")
        except Exception:
            ok = False
            print(f"FALLA {name}")
            traceback.print_exc()
    sys.exit(0 if ok else 1)
