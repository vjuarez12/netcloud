"""Snapshot of a device's operational state and before/after comparison of a change.

Measures what a network engineer checks after every change:
  - interfaces up/up
  - OSPF neighbors in FULL
  - BGP neighbors established
  - total number of routes
If something that was working stops working after the change (and isn't explained by the lines that
were changed), it counts as a REGRESSION and the change is reverted automatically.

Extraction uses deterministic expressions over each platform's standard output, so the decision
doesn't depend on the AI or on a template that might be missing.
"""

import re

_IP = r"\d{1,3}(?:\.\d{1,3}){3}"

# Per platform: metric -> (command, extractor)
_IOS_IF = re.compile(r"^(\S+)\s+\S+\s+(?:YES|NO)\s+\S+\s+up\s+up\s*$", re.M | re.I)
_OSPF_FULL = re.compile(rf"^\s*({_IP})\s+\d+\s+FULL", re.M | re.I)
_XR_IF = re.compile(r"^(\S+)\s+\S+\s+Up\s+Up\b", re.M)
_JUNOS_IF = re.compile(r"^(\S+)\s+up\s+up\b", re.M)
_JUNOS_OSPF = re.compile(rf"^({_IP})\s+\S+\s+Full\s+({_IP})", re.M)


def _set(regex: re.Pattern, group: int = 1):
    return lambda text: sorted(set(m.group(group) for m in regex.finditer(text)))


def _bgp_established(text: str) -> list[str]:
    """A neighbor is established when its line ends in a number (prefixes received) or says Establ / x/y/z/w (Junos)."""
    peers = set()
    for line in text.splitlines():
        m = re.match(rf"^\s*({_IP}|[0-9a-fA-F]*:[0-9a-fA-F:]+)\s+\d", line)
        if not m:
            continue
        last = line.split()[-1]
        if last.isdigit() or "Establ" in line or re.fullmatch(r"\d+/\d+/\d+/\d+", last):
            peers.add(m.group(1))
    return sorted(peers)


def _route_total(patterns: list[str]):
    def extract(text: str) -> int | None:
        for p in patterns:
            m = re.search(p, text, re.M | re.I)
            if m:
                return sum(int(g) for g in m.groups() if g)
        return None
    return extract


_IOS = {
    "interfaces": ("show ip interface brief", _set(_IOS_IF)),
    "ospf": ("show ip ospf neighbor", _set(_OSPF_FULL)),
    "bgp": ("show ip bgp summary", _bgp_established),
    "routes": ("show ip route summary", _route_total([r"^Total\s+(\d+)\s+(\d+)"])),
}
STATE_CHECKS = {
    "cisco_ios": _IOS,
    "cisco_xe": _IOS,
    "cisco_asa": {"interfaces": ("show interface ip brief", _set(_IOS_IF))},
    "cisco_nxos": {
        "interfaces": ("show ip interface brief", _set(re.compile(rf"^(\S+)\s+{_IP}\s+protocol-up/link-up/admin-up", re.M))),
        "ospf": ("show ip ospf neighbors", _set(_OSPF_FULL)),
        "bgp": ("show ip bgp summary", _bgp_established),
        "routes": ("show ip route summary", _route_total([r"Total number of routes:\s*(\d+)"])),
    },
    "cisco_xr": {
        "interfaces": ("show ipv4 interface brief", _set(_XR_IF)),
        "ospf": ("show ospf neighbor", _set(_OSPF_FULL)),
        "bgp": ("show bgp summary", _bgp_established),
        "routes": ("show route summary", _route_total([r"^Total\s+(\d+)"])),
    },
    "juniper_junos": {
        "interfaces": ("show interfaces terse", _set(_JUNOS_IF)),
        "ospf": ("show ospf neighbor", _set(_JUNOS_OSPF, 2)),
        "bgp": ("show bgp summary", _bgp_established),
        "routes": ("show route summary", _route_total([r"^inet\.0:\s*(\d+)\s+destinations"])),
    },
}

METRIC_LABELS = {"interfaces": "interfaces up", "ospf": "OSPF neighbors (FULL)", "bgp": "BGP neighbors",
                 "routes": "routes"}


def supported(vendor: str) -> bool:
    return vendor in STATE_CHECKS


def snapshot(conn, vendor: str) -> dict:
    """Runs the read-only state commands and returns {metric: value}. A metric whose command fails is omitted."""
    state = {}
    for metric, (command, extract) in STATE_CHECKS.get(vendor, {}).items():
        try:
            out = conn.send_command(command, read_timeout=60)
        except Exception:
            continue
        if re.search(r"% ?Invalid|not enabled|not running|syntax error|unknown command", out[:300], re.I):
            # e.g. "% BGP not active": the protocol isn't in use; it's not a metric to compare
            state[metric] = [] if metric != "routes" else None
            continue
        state[metric] = extract(out)
    return state


def touched_items(config_lines: list[str]) -> tuple[set[str], set[str]]:
    """Interfaces and IPs that the change mentions explicitly: their changes are EXPECTED, not regressions."""
    interfaces, ips = set(), set()
    for line in config_lines:
        m = re.match(r"^\s*(?:interface|int)\s+(\S+)", line, re.I)
        if m:
            interfaces.add(m.group(1).lower())
        ips.update(re.findall(_IP, line))
    return interfaces, ips


def _iface_match(name: str, touched: set[str]) -> bool:
    n = name.lower()
    # "Gi0/1" in the change matches "GigabitEthernet0/1" in the output
    return any(n == t or (n.endswith(re.sub(r"^[a-z-]+", "", t)) and n[:2] == t[:2]) for t in touched)


def compare(before: dict, after: dict, config_lines: list[str]) -> dict:
    """Compares the state before/after. Returns regressions (unexpected) and expected changes."""
    touched_if, touched_ip = touched_items(config_lines)
    regressions, expected, summary = [], [], []
    for metric in ("interfaces", "ospf", "bgp"):
        if metric not in before or metric not in after:
            continue
        lost = sorted(set(before[metric]) - set(after[metric]))
        gained = sorted(set(after[metric]) - set(before[metric]))
        summary.append(f"{METRIC_LABELS[metric]}: {len(before[metric])} → {len(after[metric])}")
        for item in lost:
            explained = _iface_match(item, touched_if) if metric == "interfaces" else item in touched_ip
            (expected if explained else regressions).append(f"{METRIC_LABELS[metric]}: lost {item}")
        for item in gained:
            expected.append(f"{METRIC_LABELS[metric]}: new {item}")
    b, a = before.get("routes"), after.get("routes")
    if isinstance(b, int) and isinstance(a, int):
        summary.append(f"routes: {b} → {a}")
        if b - a >= 5 and a < b * 0.8:
            regressions.append(f"routes: dropped from {b} to {a} (more than 20%)")
    return {"regressions": regressions, "expected": expected, "summary": summary,
            "checked": [m for m in ("interfaces", "ospf", "bgp", "routes") if m in before and m in after]}
