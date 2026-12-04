"""Pruebas de SSH con un servidor falso que imita un router Cisco (paramiko).

Cubre: verificación TOFU, verificación de la clave en la conexión REAL de Netmiko (ataque MITM que
presenta la clave correcta solo en la primera conexión), cambio de tipo de clave, respaldos cifrados
antes/después de un cambio y que no se aplique nada si el respaldo previo falla.

Ejecutar:  python tests/test_ssh.py
"""

import os
import sys
import tempfile

from cryptography.fernet import Fernet

os.environ["DATA_DIR"] = tempfile.mkdtemp()
os.environ["SECRET_KEY"] = Fernet.generate_key().decode()
os.environ["SSH_HOST_KEY_POLICY"] = "tofu"
os.environ["AUDIT_STDOUT"] = "false"
os.environ["CHANGE_SETTLE_SECONDS"] = "0"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from app import db, devices  # noqa: E402

from fakerouter import KEY_A, KEY_B, KEY_C, FakeRouter  # noqa: E402


router = FakeRouter()
db.init_db()
db.save_device({"name": "fake-r1", "host": "127.0.0.1", "port": router.port, "vendor": "cisco_ios",
                "username": "netadmin", "password": "lab-pass"})


def expect_failure(fn, contains):
    try:
        fn()
    except Exception as e:
        assert contains in str(e), f"error inesperado: {e}"
        return str(e)
    raise AssertionError("debió fallar")


def test_1_tofu_and_show():
    out = devices.run_show_commands("fake-r1", ["show version"], "tester")
    assert "15.7(3)M4b" in out and "[estructurado" in out, out
    known = devices.KNOWN_HOSTS.read_text()
    assert f"[127.0.0.1]:{router.port}" in known, "la clave debe quedar registrada (TOFU)"


def test_2_mitm_on_real_connection_is_rejected():
    # La comprobación previa (conexión impar) ve la clave correcta; la conexión real de Netmiko, otra.
    base = router.connections
    router.keys_by_connection = lambda n: KEY_A if (n - base) % 2 == 1 else KEY_B
    msg = expect_failure(lambda: devices.run_show_commands("fake-r1", ["show version"], "tester"), "RECHAZADA")
    router.keys_by_connection = lambda n: KEY_A
    return msg


def test_3_key_type_change_on_real_connection_is_rejected():
    base = router.connections
    router.keys_by_connection = lambda n: KEY_A if (n - base) % 2 == 1 else KEY_C
    expect_failure(lambda: devices.run_show_commands("fake-r1", ["show version"], "tester"), "RECHAZADA")
    router.keys_by_connection = lambda n: KEY_A


def test_4_changed_key_detected_in_precheck():
    router.keys_by_connection = lambda n: KEY_B
    expect_failure(lambda: devices.run_show_commands("fake-r1", ["show version"], "tester"), "CAMBIÓ")
    router.keys_by_connection = lambda n: KEY_A


def test_5_config_change_with_encrypted_backups_and_diff():
    out = devices.apply_config("fake-r1", ["interface Gi0/2", " description LAN-Oficina"], False, "tester")
    assert "Respaldo previo guardado:" in out and "+ description LAN-Oficina" in out, out
    backup_id = out.split("Respaldo previo guardado: ")[1].split("\n")[0]
    files = sorted(p.name for p in devices.BACKUP_DIR.iterdir())
    assert files == [f"{backup_id}_antes.cfg.enc", f"{backup_id}_despues.cfg.enc"], files
    raw = (devices.BACKUP_DIR / f"{backup_id}_antes.cfg.enc").read_text()
    assert "Sup3rS3cret" not in raw, "el respaldo en disco debe estar cifrado"
    assert "Sup3rS3cret" in devices.read_backup(backup_id, "antes")
    assert "LAN-Oficina" in devices.read_backup(backup_id, "despues")
    assert "LAN-Oficina" not in devices.read_backup(backup_id, "antes")
    entry = devices.read_audit()[0]
    assert entry["action"] == "config" and entry["backup"] == backup_id and entry["ok"]


def test_6_no_change_if_backup_fails():
    before = list(router.config)
    router.broken_show_run = True
    expect_failure(lambda: devices.apply_config("fake-r1", ["hostname HACKED"], False, "tester"), "respaldo previo")
    router.broken_show_run = False
    assert router.config == before, "no se debe aplicar nada si no hay respaldo previo"


def test_7_backup_path_traversal_rejected():
    for bad in ["../../secrets/netagent", "..%2f..%2fetc", "fake-r1_20260101T000000Z_abc"]:
        expect_failure(lambda bad=bad: devices.read_backup(bad, "antes"), "inválido")


if __name__ == "__main__":
    import traceback

    ok = True
    for name, fn in sorted((n, f) for n, f in globals().items() if n.startswith("test_")):
        try:
            result = fn()
            print(f"OK    {name}" + (f"\n      mensaje: {result[:140]}" if isinstance(result, str) else ""))
        except Exception:
            ok = False
            print(f"FALLA {name}")
            traceback.print_exc()
    sys.exit(0 if ok else 1)
