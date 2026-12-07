"""Endpoint isolation plan preserving explicitly verified recovery destinations."""

import hashlib
import hmac
import ipaddress
import json
import re
import socket
import ssl
import subprocess
from dataclasses import dataclass

FAMILY = "inet"
TABLE = "athenasec_endpoint_isolation"
CHAINS = ("input", "output", "forward")


@dataclass(frozen=True)
class RecoveryPeer:
    address: str
    port: int
    tls_name: str
    certificate_sha256: str


def parse_peers(values):
    if not isinstance(values, list) or not 1 <= len(values) <= 16:
        raise ValueError("At least one scoped recovery destination is required")
    peers = []
    for item in values:
        peer = RecoveryPeer(**item)
        address = ipaddress.ip_address(peer.address)
        if (str(address) != peer.address or address.version != 4
                or address.is_loopback or address.is_multicast or address.is_unspecified
                or address.is_link_local or address.is_reserved
                or type(peer.port) is not int or not 1 <= peer.port <= 65535
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", peer.tls_name)
                or not re.fullmatch(r"[a-f0-9]{64}", peer.certificate_sha256)):
            raise ValueError("Invalid enrolled IPv4 TLS recovery destination")
        if any((peer.address, peer.port) == (other.address, other.port) for other in peers):
            raise ValueError("Duplicate recovery destination")
        peers.append(peer)
    return tuple(peers)


def _run(*args, data=None):
    return subprocess.run(args, input=data, check=True, capture_output=True, text=True, timeout=10).stdout


def reachable(peers, *, ca_file):
    """Authenticate every configured peer through the current route and source."""
    tls = ssl.create_default_context(cafile=ca_file)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    for peer in peers:
        route, = json.loads(_run("/usr/sbin/ip", "-j", "-4", "route", "get", peer.address))
        source = ipaddress.IPv4Address(route["prefsrc"])
        interfaces = json.loads(_run("/usr/sbin/ip", "-j", "-4", "address", "show"))
        if [interface["ifname"] for interface in interfaces
            if any(info["local"] == str(source) for info in interface["addr_info"])] != [route["dev"]]:
            raise PermissionError("Recovery route has no unique local source binding")
        with socket.create_connection((peer.address, peer.port), timeout=4, source_address=(str(source), 0)) as stream:
            with tls.wrap_socket(stream, server_hostname=peer.tls_name) as secure:
                identity = hashlib.sha256(secure.getpeercert(binary_form=True)).hexdigest()
                if not hmac.compare_digest(identity, peer.certificate_sha256):
                    raise PermissionError("Recovery peer certificate pin mismatch")


def _match(left, right):
    return {"match": {"op": "==", "left": left, "right": right}}


def _payload(protocol, field):
    return {"payload": {"protocol": protocol, "field": field}}


def plan(action_id, peers):
    if not isinstance(action_id, str) or not re.fullmatch(r"PACT-[A-Za-z0-9-]{1,100}", action_id):
        raise ValueError("Invalid durable isolation action identity")
    if not peers:
        raise PermissionError("Isolation requires validated recovery connectivity")
    table = {"family": FAMILY, "name": TABLE}
    objects = [{"table": table}]
    for chain in CHAINS:
        objects.append({"chain": {"family": FAMILY, "table": TABLE, "name": chain, "type": "filter",
                                  "hook": chain, "prio": -15, "policy": "drop"}})
    for chain, device in (("input", "iiftype"), ("output", "oiftype")):
        expressions = [_match({"meta": {"key": device}}, "loopback"), {"accept": None}]
        objects.append({"rule": {"family": FAMILY, "table": TABLE, "chain": chain, "expr": expressions,
                                 "comment": action_id}})
    for peer in peers:
        for chain, ip_field, port_field in (("input", "saddr", "sport"), ("output", "daddr", "dport")):
            expressions = [_match(_payload("ip", ip_field), peer.address),
                           _match(_payload("tcp", port_field), peer.port)]
            if chain == "input":
                expressions.append(_match({"ct": {"key": "state"}}, "established"))
            objects.append({"rule": {"family": FAMILY, "table": TABLE, "chain": chain,
                                   "expr": [*expressions, {"accept": None}], "comment": action_id}})
    return objects


def _table_present():
    data = json.loads(_run("/usr/sbin/nft", "-j", "list", "tables"))["nftables"]
    return any(item.get("table", {}).get("family") == FAMILY and item["table"].get("name") == TABLE
               for item in data)


def verify(action_id, peers):
    """Observe the actual dedicated table and each expected kernel chain and rule."""
    if not _table_present():
        return "ABSENT"
    expected = plan(action_id, peers)
    actual = json.loads(_run("/usr/sbin/nft", "-j", "list", "table", FAMILY, TABLE))["nftables"]
    filtered = []
    for item in actual:
        kind, = item
        if kind == "metainfo":
            continue
        fields = {name: value for name, value in item[kind].items() if name != "handle"}
        filtered.append({kind: fields})
    # nft lists rules under their chain. Preserve ordering within each chain.
    bucket = lambda objects, kind, chain: [
        item[kind] for item in objects if kind in item and (chain is None or item[kind]["chain"] == chain)
    ]
    if (len(expected) != len(filtered)
            or sorted(bucket(filtered, "chain", None), key=lambda entry: entry["name"])
            != sorted(bucket(expected, "chain", None), key=lambda entry: entry["name"])
            or bucket(filtered, "table", None) != bucket(expected, "table", None)
            or any(bucket(filtered, "rule", chain) != bucket(expected, "rule", chain) for chain in CHAINS)):
        raise PermissionError("Kernel isolation table no longer matches the exact recorded action")
    return "ISOLATED"


def isolate(action_id, peers, *, ca_file, reserve, recover_armed):
    if recover_armed() is not True:
        raise PermissionError("Independent recovery watchdog is unavailable")
    if _table_present():
        raise PermissionError("Existing isolation table requires reconciliation")
    reachable(peers, ca_file=ca_file)
    objects = plan(action_id, peers)
    if reserve(objects) is not True:
        raise PermissionError("Durable isolation recovery obligation is required")
    commands = [{"add": item} if "table" not in item else {"create": item} for item in objects]
    _run("/usr/sbin/nft", "-j", "-f", "-", data=json.dumps({"nftables": commands}))
    try:
        # Check the authenticated recovery path under the newly applied isolation.
        reachable(peers, ca_file=ca_file)
    except (OSError, ValueError, KeyError, PermissionError, subprocess.SubprocessError):
        restore(action_id, peers)
        raise
    return "ISOLATION_UNVERIFIED"


def restore(action_id, peers):
    if verify(action_id, peers) == "ISOLATED":
        _run("/usr/sbin/nft", "delete", "table", FAMILY, TABLE)
    return "RESTORATION_UNVERIFIED"
