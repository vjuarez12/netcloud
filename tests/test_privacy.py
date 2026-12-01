"""Pruebas de regresión del filtro de privacidad.

Ejecutar:  python -m pytest tests  (o  python tests/test_privacy.py)

Cada caso: (marca, texto, secretos que NO deben aparecer, textos que SÍ deben seguir visibles).
Cuando encuentres un formato que se filtre, agrégalo aquí antes de corregir la regla.
"""

import os
import sys
import tempfile

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.privacy import Redactor  # noqa: E402

CASES = [
    # ---------------- Cisco IOS / IOS-XE ----------------
    ("cisco_ios", "enable secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM",
     ["$9$nhEm"], ["enable secret 9", "tipo 9"]),
    ("cisco_ios", "username admin privilege 15 secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0",
     ["$1$mERr"], ["username admin privilege 15 secret 5"]),
    ("cisco_ios", "username backup password 7 0822455D0A16", ["0822455D0A16"], ["tipo 7"]),
    ("cisco_ios", "username lab password 0 cisco", ["password 0 cisco"], ["valor por defecto/débil"]),
    ("cisco_ios", " password 7 13061E010803", ["13061E010803"], []),
    ("cisco_ios", "snmp-server community public RO", ["community public"], ["RO", "débil"]),
    ("cisco_ios", "snmp-server community Sup3rS3cr3tRW RW 10", ["Sup3rS3cr3tRW"], ["RW 10"]),
    ("cisco_ios", "snmp-server user mon grp v3 auth sha AuthKey123 priv aes 128 PrivKey456",
     ["AuthKey123", "PrivKey456"], ["auth sha", "priv aes 128"]),
    ("cisco_ios", "snmp-server host 10.1.1.9 version 2c MyTrapComm", ["MyTrapComm"], ["10.1.1.9"]),
    ("cisco_ios", "snmp-server host 10.1.1.9 MyTrapComm2", ["MyTrapComm2"], []),
    ("cisco_ios", "snmp-server host 10.1.1.9 version 3 priv monuser", [], ["version 3 priv monuser"]),
    ("cisco_ios", "tacacs-server host 10.1.1.5 key 7 104D000A0618", ["104D000A0618"], ["10.1.1.5"]),
    ("cisco_ios", "tacacs server ISE\n address ipv4 10.1.1.6\n key 7 0822455D0A16", ["0822455D0A16"], ["ISE"]),
    ("cisco_ios", "radius-server key MyRadiusKey!", ["MyRadiusKey"], []),
    ("cisco_ios", " server-private 10.1.1.7 auth-port 1645 key 7 060506324F41", ["060506324F41"], ["auth-port 1645"]),
    ("cisco_ios", "crypto isakmp key VpnPsk2024 address 203.0.113.10", ["VpnPsk2024"], ["address 203.0.113.10"]),
    ("cisco_ios", "crypto keyring KR\n pre-shared-key address 203.0.113.5 key KeyringPsk1", ["KeyringPsk1"],
     ["pre-shared-key address 203.0.113.5"]),
    ("cisco_ios", " ip ospf message-digest-key 1 md5 7 0822455D0A16", ["0822455D0A16"], ["message-digest-key 1 md5 7"]),
    ("cisco_ios", " neighbor 203.0.113.1 password BgpPass99", ["BgpPass99"], ["neighbor 203.0.113.1"]),
    ("cisco_ios", "ntp authentication-key 1 md5 NtpK3y 7", ["NtpK3y"], ["authentication-key 1 md5"]),
    ("cisco_ios", " wpa-psk ascii 0 WifiPassword1", ["WifiPassword1"], []),
    ("cisco_ios", " security wpa psk set-key ascii 0 WlanPsk2025", ["WlanPsk2025"], []),
    ("cisco_ios", "archive\n path ftp://backup:FtpPass77@10.1.1.20/R1-", ["FtpPass77"], ["ftp://backup:", "10.1.1.20"]),
    ("cisco_ios", " ppp chap password 0 ChapPw55", ["ChapPw55"], []),
    ("cisco_ios", "key config-key password-encrypt MasterKey12", ["MasterKey12"], []),
    ("cisco_ios", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----", ["MIIEpAIBAAKCAQEA"], []),
    # ---------------- Cisco ASA / NX-OS ----------------
    ("cisco_asa", "aaa-server ISE (inside) host 10.1.1.8\n key AsaRadKey9", ["AsaRadKey9"], ["aaa-server ISE"]),
    ("cisco_asa", " ikev1 pre-shared-key AsaPsk123", ["AsaPsk123"], []),
    ("cisco_asa", "passwd 2KFQnbNIdI.2KYOU encrypted", ["2KFQnbNIdI"], []),
    ("cisco_nxos", "username admin password 5 $5$KLMN$abcdefg  role network-admin", ["$5$KLMN"], ["role network-admin"]),
    # ---------------- Otras marcas ----------------
    ("aruba_aoscx", "radius-server host 10.1.1.4 key plaintext ArubaKey1", ["ArubaKey1"], ["10.1.1.4"]),
    ("juniper_junos", 'set system root-authentication encrypted-password "$6$abc$LONGHASHVALUExyz"', ["LONGHASH"], []),
    ("juniper_junos", 'set protocols ospf area 0 interface ge-0/0/0 authentication md5 1 key "$9$dkVYoZjqmTQ"',
     ["dkVYoZ"], ["ge-0/0/0", "reversible"]),
    ("juniper_junos", 'set security ike policy p1 pre-shared-key ascii-text "$9$H.fz6CuOBEc"', ["H.fz6"], []),
    ("juniper_junos", "set snmp community public authorization read-only", ["community public"], ["read-only"]),
    ("fortinet", 'config system admin\n edit "admin"\n set password ENC SH2nlSm9QL9tapcHPXIqAXvX7vBJuuqu22hpa0JX0sB=',
     ["SH2nlSm9"], ['edit "admin"']),
    ("fortinet", "set psksecret ENC 2Hxh5x3TrPZpQ8Lc", ["2Hxh5x3"], []),
    ("fortinet", 'config system snmp community\n edit 1\n set name "public"', ['"public"'], ["edit 1"]),
    ("mikrotik_routeros", "/user add name=netops group=full password=Mk2024!", ["Mk2024"], ["group=full"]),
    ("mikrotik_routeros", "/interface wireless security-profiles set default wpa2-pre-shared-key=CasaWifi123",
     ["CasaWifi123"], []),
    ("mikrotik_routeros", "/snmp community add name=public addresses=0.0.0.0/0", ["name=public"], ["addresses=0.0.0.0/0"]),
    ("mikrotik_routeros", "/ip ipsec peer add address=203.0.113.9 secret=IpsecS3cret", ["IpsecS3cret"], []),
    ("hp_comware", " password hash $h$6$abcdefg==", ["$h$6$abc"], []),
    ("hp_comware", " password simple admin", ["simple admin"], ["valor por defecto/débil"]),
    ("hp_comware", "snmp-agent community read public", ["read public"], ["community read"]),
    ("hp_comware", "snmp-agent community write cipher $c$3$ZXbc==", ["$c$3$ZX"], []),
    ("paloalto_panos", "<entry name=\"admin\"><phash>$1$abcdefgh$IJKLMNOP</phash></entry>", ["IJKLMNOP"], []),
    ("paloalto_panos", "<pre-shared-key><key>-AQ==pskvalue</key></pre-shared-key>", ["pskvalue"], []),
    # ---------------- Lo que NO se debe ocultar (objetividad) ----------------
    ("cisco_ios", "service password-encryption", [], ["service password-encryption"]),
    ("cisco_ios", "key chain OSPF-KEYS\n key 1\n  key-string 7 0822455D0A16",
     ["0822455D0A16"], ["key chain OSPF-KEYS", " key 1"]),
    ("cisco_ios", "crypto key generate rsa modulus 2048", [], ["crypto key generate rsa modulus 2048"]),
    ("cisco_ios", "password encryption aes", [], ["password encryption aes"]),
    ("cisco_ios", "Cisco IOS Software, C2900 Software (C2900-UNIVERSALK9-M), Version 15.7(3)M4b",
     [], ["C2900-UNIVERSALK9-M", "15.7(3)M4b"]),
    ("cisco_ios", "GigabitEthernet0/1     198.51.100.2    YES NVRAM  up                    up",
     [], ["GigabitEthernet0/1     198.51.100.2    YES NVRAM  up"]),
    ("cisco_ios", " description Enlace a ISP Telmex", [], ["description Enlace a ISP Telmex"]),
    ("cisco_ios", "ip route 0.0.0.0 0.0.0.0 198.51.100.1", [], ["ip route 0.0.0.0 0.0.0.0 198.51.100.1"]),
]


def test_cases():
    failures = []
    for vendor, text, secrets, visible in CASES:
        out = Redactor("secrets").redact(text, vendor)
        leaked = [s for s in secrets if s in out]
        missing = [v for v in visible if v not in out]
        if leaked or missing:
            failures.append(f"[{vendor}] {text!r}\n   -> {out!r}\n   fugas={leaked} ocultado_de_más={missing}")
    assert not failures, "\n" + "\n".join(failures)


def test_same_secret_same_number():
    r = Redactor("secrets")
    a = r.redact("username backup password 7 0822455D0A16")
    b = r.redact("tacacs server ISE\n key 7 0822455D0A16")
    assert "SECRETO#1" in a and "SECRETO#1" in b


def test_strict_pseudonyms_roundtrip():
    r = Redactor("strict")
    out = r.redact("ip route 0.0.0.0 0.0.0.0 187.141.33.1\n 1  20 ms 187.141.33.1\n 2  1 ms 192.168.1.1")
    assert "187.141.33.1" not in out and out.count("IP-PUBLICA-1") == 2 and "192.168.1.1" in out
    assert r.restore("ping IP-PUBLICA-1") == "ping 187.141.33.1"


def test_secrets_only_restored_when_allowed():
    r = Redactor("secrets")
    r.redact("snmp-server community Rw-S3cret RW")
    assert "Rw-S3cret" not in r.restore("[SECRETO#1]")
    assert r.restore("[SECRETO#1]", allow_secrets=True) == "Rw-S3cret"


def test_safe_secret_restore():
    r = Redactor("secrets")
    r.redact("snmp-server community Rw-S3cret RW")
    # Permitido: el secreto vuelve a un lugar donde el filtro lo oculta.
    assert r.restore_secrets_safely(["snmp-server community [SECRETO#1] RO 10"]) == ["snmp-server community Rw-S3cret RO 10"]
    # Bloqueado: el secreto iría a un campo visible (exfiltración vía descripción / hostname / banner).
    for bad in ["interface Gi0/1", " description [SECRETO#1]"], ["hostname [SECRETO#1]"], ["banner motd #[SECRETO#1]#"]:
        try:
            r.restore_secrets_safely(bad)
        except PermissionError:
            continue
        raise AssertionError(f"no se bloqueó: {bad}")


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
