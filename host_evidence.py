"""Read local Linux listener evidence; never send traffic or change settings."""
import ipaddress
import subprocess

MAX_CAPTURE = 1024 * 1024
MAX_ROWS = 5000
PROTOCOLS = {"tcp": "LISTEN", "udp": "UNCONN"}


def binding(endpoint):
    address, separator, port = endpoint.rpartition(":")
    if not separator or not port.isascii() or not port.isdecimal() or len(port) > 5:
        raise ValueError("Expected a numeric local endpoint from ss -H -lntu")
    port = int(port)
    if not 1 <= port <= 65535:
        raise ValueError("Local port out of range")
    if address.startswith("[") and address.endswith("]"):
        address = address[1:-1]
    if address == "*":
        return port, "wildcard"
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if getattr(ip, "ipv4_mapped", None) is not None:
        ip = ip.ipv4_mapped
    return port, "wildcard" if ip.is_unspecified else "loopback" if ip.is_loopback else "interface"


def parse_policy(raw):
    if not isinstance(raw, list) or len(raw) > MAX_ROWS:
        raise ValueError("Expected a JSON array of approved non-loopback listeners")
    pairs = set()
    for row in raw:
        if not isinstance(row, dict) or set(row) != {"protocol", "port"}:
            raise ValueError("Policy rows need protocol and port")
        protocol, port = row["protocol"], row["port"]
        if protocol not in PROTOCOLS or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Invalid approved listener")
        pairs.add((protocol, port))
    return pairs


def read_listeners(path, allowed=None):
    with path.open("rb") as stream:
        data = stream.read(MAX_CAPTURE + 1)
    return parse_listeners(data, allowed)


def capture_local_listeners(allowed=None):
    """Collect only the current Linux network namespace with a fixed command."""
    try:
        sample = subprocess.run(["ss", "-H", "-lntu"], capture_output=True, timeout=10, check=False)
    except FileNotFoundError:
        raise ValueError("Local listener collection requires Linux iproute2 (ss)") from None
    except subprocess.TimeoutExpired:
        raise ValueError("Local listener collection timed out") from None
    # Some ss builds can emit partial output even after a diagnostic and exit 0.
    if sample.returncode != 0 or sample.stderr.strip():
        raise ValueError("ss reported an error or warning; local listener evidence is incomplete")
    return parse_listeners(sample.stdout, allowed)


def parse_listeners(data, allowed=None):
    if len(data) > MAX_CAPTURE:
        raise ValueError("Listener capture exceeds 1 MiB")
    lines = data.decode("utf-8").splitlines()
    if len(lines) > MAX_ROWS:
        raise ValueError("Listener capture exceeds 5,000 lines")
    observed = set()
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) != 6 or fields[0] not in PROTOCOLS or fields[1] != PROTOCOLS[fields[0]]:
            raise ValueError(f"Unexpected ss listener format at line {n}")
        try:
            port, scope = binding(fields[4])
        except ValueError:
            raise ValueError(f"Invalid local endpoint at line {n}") from None
        observed.add((fields[0], port, scope))
    rows = []
    for protocol, port, scope in sorted(observed, key=lambda x: (x[1], x[0], x[2])):
        status = "loopback_only_binding" if scope == "loopback" else "no_policy" if allowed is None else (
            "listed" if (protocol, port) in allowed else "review")
        rows.append({"protocol": protocol, "port": port, "scope": scope, "policy_status": status})
    return {"source": "linux_ss", "internet_reachability": "not_verified",
            "policy_provided": allowed is not None, "listeners": rows}
