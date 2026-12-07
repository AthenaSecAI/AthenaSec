"""Bind Manager-originated host IP blocks to native local observations."""

from ipaddress import ip_address, ip_network
import json
import os
import subprocess
from pathlib import Path
import re
import stat


def native_manager_host(metadata, hostname):
    """Use the local Journald collector's observed host, independently of the agent name."""
    observed = metadata.get("event_hostname")
    if (
        metadata.get("agent_id") != "000"
        or metadata.get("location") != "journald"
        or metadata.get("normalization_conflicts")
        or not isinstance(observed, str)
        or not observed
        or observed.casefold() != hostname.casefold()
    ):
        return None
    return observed


def native_kernel_host(metadata, hostname):
    observed = metadata.get("event_hostname")
    if (
        metadata.get("agent_id") == "000"
        and metadata.get("location") == "/var/log/kern.log"
        and "athenasec_network" in (metadata.get("rule_groups") or [])
        and metadata.get("network_observation")
        and not metadata.get("normalization_conflicts")
        and isinstance(observed, str)
        and observed.casefold() == hostname.casefold()
    ):
        return observed
    return None


def manager_input_binding(alert, target, hostname, *, local_executor=False):
    """Require the containment subject to be the observed source on the enforcement path."""
    if alert is None or getattr(alert, "source", None) != "wazuh":
        if local_executor:
            return None, "The local INPUT responder requires a trusted Wazuh origin."
        return None, None
    metadata = alert.metadata
    agent = metadata.get("agent_id")
    if agent != "000":
        if local_executor:
            return None, "The local INPUT responder is not an enforcement binding for this monitored endpoint."
        return None, None
    host = native_manager_host(metadata, hostname)
    if host is None:
        return None, "Manager 000 evidence does not identify a native observation on the local firewall host."
    try:
        source = ip_address(metadata.get("source_ip"))
        address = ip_address(target)
    except (ValueError, TypeError):
        return None, "Manager 000 evidence does not establish an exact source address."
    if source != address:
        return None, "The proposed address differs from the observed native source."
    return {
        "observed_host": host,
        "reporting_agent_id": "000",
        "enforcement_location": "local_host_input",
        "observation_id": alert.alert_id,
    }, None


def native_public_block(alert, action, hostname):
    """Identify a deployment-scoped unicast source on the authenticated native INPUT path."""
    if (
        action.action_type != "block_ip" or action.target_type != "ip"
        or "enforcement_binding" in action.parameters
    ):
        return False
    binding, _ = manager_input_binding(alert, action.target, hostname)
    if binding is None:
        return False
    return native_unicast(ip_address(action.target))


_PRIVATE_V4 = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


ULA = ip_network("fd00::/8")
TAILNET_V6 = ip_network("fd7a:115c:a1e0::/48")
TAILNET = ip_network("100.64.0.0/10")
MANAGEMENT_PEERS = Path("/etc/athenasec/tailscale-management-peers.json")


def verified_management_nodes(config, status):
    """Resolve explicitly authorized stable IDs using the local daemon's network map."""
    fields = {"version", "authorize_narrowing", "local_node_id", "management_peer_ids"}
    if (not isinstance(config, dict) or set(config) != fields
            or type(config["version"]) is not int or config["version"] != 1
            or config["authorize_narrowing"] is not True):
        raise ValueError("Explicit management authorization is required")
    peer_ids = config["management_peer_ids"]
    local_id = config["local_node_id"]
    if not isinstance(peer_ids, list) or not 1 <= len(peer_ids) <= 128 or not all(
        isinstance(node_id, str) and re.fullmatch(r"n[A-Za-z0-9]{3,64}", node_id)
        for node_id in [local_id, *peer_ids]
    ) or len(set(peer_ids)) != len(peer_ids) or local_id in peer_ids:
        raise ValueError("Invalid management peer set")
    if status["BackendState"] != "Running" or status["HaveNodeKey"] is not True:
        raise ValueError("Tailscale daemon is not authenticated")
    if status["Self"]["ID"] != local_id:
        raise ValueError("Management authorization belongs to another node")
    nodes = {}
    addresses = {}
    for node in [status["Self"], *status["Peer"].values()]:
        node_id = node["ID"]
        if not node_id or node_id in nodes:
            raise ValueError("Ambiguous Tailscale node identity")
        node_addresses = frozenset(ip_address(value) for value in node["TailscaleIPs"] or ())
        if node_addresses.intersection(addresses):
            raise ValueError("Ambiguous Tailscale address ownership")
        nodes[node_id] = node_addresses
        addresses.update(dict.fromkeys(node_addresses, node_id))
    if not all(any(address in TAILNET for address in nodes.get(node_id, ()))
               for node_id in (local_id, *peer_ids)):
        raise ValueError("A management identity has no current IPv4 assignment")
    return frozenset((local_id, *peer_ids)), addresses


def management_snapshot(path=None):
    """Read only a root-owned authorization, then check current local control-plane data."""
    if path is None:
        path = MANAGEMENT_PEERS
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 16384:
            raise ValueError("Untrusted Tailscale management configuration")
        config = json.loads(stream.read(16385))
    status = json.loads(management_status())
    return verified_management_nodes(config, status)


def management_status():
    result = subprocess.run(
        ["/usr/bin/tailscale", "status", "--json"], capture_output=True, text=True,
        check=True, timeout=4,
    )
    return result.stdout


def protected_peer_ids():
    try:
        protected, _ = management_snapshot()
        return protected
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        return frozenset()


def native_unicast(address):
    return (
        (address.is_global or any(address in network for network in _PRIVATE_V4)
         or (address in ULA and address not in TAILNET_V6)
         or (address in TAILNET and bool(protected_peer_ids())))
        and not address.is_loopback and not address.is_link_local and not address.is_multicast and not address.is_reserved
        and not getattr(address, "ipv4_mapped", None)
        and not getattr(address, "scope_id", None)
    )
