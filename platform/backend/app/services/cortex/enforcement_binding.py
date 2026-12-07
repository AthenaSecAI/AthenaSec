"""Trusted Cortex responder enrollment and exact containment target parsing."""

from dataclasses import dataclass
from hashlib import sha256
from ipaddress import ip_address, ip_network
import json
from pathlib import Path
import re
import stat

from app.services.cortex.host_input_binding import native_manager_host


CONFIG = Path("/etc/athenasec/cortex-enforcement.json")
RANGE_DURATION_LIMIT = 5


def containment_target(value, kind):
    if not isinstance(value, str) or value != value.strip() or "%" in value:
        raise ValueError("Invalid containment target")
    if kind == "network":
        network = ip_network(value, strict=True)
        if "/" not in value or network.num_addresses != 16 or not all(
            address.is_global and not address.is_multicast and not getattr(address, "ipv4_mapped", None)
            for address in network
        ):
            raise ValueError("Range requires an aligned global unicast /28 or /124")
        return network
    if kind != "ip":
        raise ValueError("Unsupported containment target type")
    address = ip_address(value)
    if getattr(address, "ipv4_mapped", None):
        raise ValueError("Mapped addresses require the native IPv4 representation")
    return address


def canonical_containment(value, kind):
    target = containment_target(value, kind)
    if kind == "network" and str(target) != value:
        raise ValueError("Use the canonical CIDR form")
    return target


@dataclass(frozen=True)
class EnforcementBinding:
    pin: str
    agent: str
    host: str
    enforcement_id: str
    kind: str
    responders: tuple[str, str, str]
    addresses: frozenset[str]
    ranges: frozenset[str]
    source_scopes: tuple = ()

    def matches(self, metadata, target, target_type, local_hostname):
        if metadata.get("agent_id") != self.agent or metadata.get("normalization_conflicts"):
            return False
        if self.kind == "local_input":
            host = native_manager_host(metadata, local_hostname)
        else:
            host = metadata.get("agent_name")
            observed = metadata.get("event_hostname")
            if observed and observed != host:
                return False
        if not isinstance(host, str) or host.casefold() != self.host.casefold():
            return False
        try:
            candidate = canonical_containment(target, target_type)
            source = containment_target(metadata.get("source_ip"), "ip")
        except ValueError:
            return False
        if target_type == "network":
            return str(candidate) in self.ranges and source in candidate
        return source == candidate and (str(candidate) in self.addresses or any(
            candidate in scope for scope in self.source_scopes
        ))


def parse_source_scopes(values):
    """An enrollment may permit exact observed addresses in configured scopes."""
    if not isinstance(values, list) or len(values) > 64:
        raise ValueError("Invalid enrolled source scopes")
    scopes = []
    for value in values:
        if not isinstance(value, str) or "/" not in value or "%" in value:
            raise ValueError("Enrolled source scopes must be canonical network prefixes")
        scope = ip_network(value, strict=True)
        if (str(scope) != value or scope.prefixlen == 0
                or scope.version == 6 and scope.overlaps(ip_network("::ffff:0:0/96"))):
            raise ValueError("Unsupported enrolled source scope")
        if scope in scopes:
            raise ValueError("Duplicate enrolled source scope")
        scopes.append(scope)
    return tuple(scopes)


def parse_enforcement_bindings(document):
    if not isinstance(document, list) or len(document) > 32:
        raise ValueError("Cortex enrollment requires an array of up to 32 routes")
    bindings = {}
    responders_seen = set()
    identities = set()
    subjects = set()
    for raw in document:
        required = {"agent_id", "observed_host", "enforcement_id", "kind", "responders", "ips", "cidrs"}
        if not isinstance(raw, dict) or not required <= set(raw) <= required | {"source_scopes", "policy_authority_url"}:
            raise ValueError("Cortex enrollment has unexpected fields")
        agent, host, identity, kind = (raw[key] for key in ("agent_id", "observed_host", "enforcement_id", "kind"))
        if not all(isinstance(item, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", item)
                   for item in (agent, host, identity)) or not agent.isdecimal():
            raise ValueError("Invalid enrolled agent, host or enforcement identity")
        if kind not in {"local_input", "endpoint_firewall", "network_firewall"} or (kind == "local_input") != (agent == "000"):
            raise ValueError("Enforcement kind does not match the reporting agent")
        if (agent, host.casefold()) in subjects:
            raise ValueError("Each authenticated agent and host may have only one binding")
        subjects.add((agent, host.casefold()))
        if identity.casefold() in identities:
            raise ValueError("Enforcement identities must be unique across enrolled assets")
        identities.add(identity.casefold())
        responders = raw["responders"]
        if not isinstance(responders, dict) or set(responders) != {"block", "verify", "unblock"}:
            raise ValueError("Dispatch, verification and restoration responder identities are required")
        triplet = tuple(responders[key] for key in ("block", "verify", "unblock"))
        if (not all(isinstance(item, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", item) for item in triplet)
                or len(set(triplet)) != 3 or responders_seen.intersection(triplet)):
            raise ValueError("Enrolled responder roles and bindings must use distinct identities")
        responders_seen.update(triplet)
        if any(not isinstance(raw[key], list) or len(raw[key]) > 64 for key in ("ips", "cidrs")):
            raise ValueError("Invalid enrollment target list")
        ips = frozenset(str(containment_target(item, "ip")) for item in raw["ips"])
        ranges = frozenset(str(canonical_containment(item, "network")) for item in raw["cidrs"])
        scopes = parse_source_scopes(raw.get("source_scopes", []))
        if not ips and not ranges and not scopes:
            raise ValueError("An enrollment needs explicit targets")
        # Scope may be narrowed without changing the identity used to restore old jobs.
        pin = sha256(json.dumps([agent, host.casefold(), identity, kind, triplet]).encode()).hexdigest()
        bindings[pin] = EnforcementBinding(pin, agent, host, identity, kind, triplet, ips, ranges, scopes)
    return bindings


def load_enforcement_bindings():
    try:
        with CONFIG.open("rb") as handle:
            import os
            info = os.fstat(handle.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                    or info.st_size > 64 * 1024):
                raise ValueError("Untrusted Cortex enrollment file")
            return parse_enforcement_bindings(json.load(handle))
    except FileNotFoundError:
        return {}


def action_binding_pin(proposed):
    return proposed.parameters.get("enforcement_binding")


def client_for_proposal(proposed, default, enrolled):
    pin = action_binding_pin(proposed)
    if pin is None and proposed.target_type == "ip":
        return default
    client = enrolled.get(pin) if isinstance(pin, str) else None
    if client is None:
        raise ValueError("The saved Cortex enforcement binding is unavailable")
    return client


def verify_bound_restoration(verifier, proposed):
    if action_binding_pin(proposed) or proposed.target_type == "network":
        return verifier.verify_restored(proposed)
    return verifier.verify_unblocked(proposed.target)
