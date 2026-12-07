import json
import re
from ipaddress import ip_address
from typing import Any

from app.schemas import SecurityAlertInput


PRIVILEGED_USERS = {
    "root",
    "administrator",
    "admin",
}


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value

    return {}


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value

    if value is None:
        return []

    return [value]


def _as_int(value: Any) -> int | None:
    if value is None:
        return None

    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _derive_failed_attempts(
    rule: dict[str, Any],
    full_log: Any,
) -> int | None:
    rule_id = str(
        rule.get("id") or ""
    )

    groups = {
        str(group)
        for group in _as_list(
            rule.get("groups")
        )
    }

    frequency = _as_int(
        rule.get("frequency")
    )

    authentication_failure_groups = {
        "authentication_failed",
        "authentication_failures",
    }

    is_authentication_failure = bool(
        groups
        & authentication_failure_groups
    )

    known_brute_force_rules = {
        "5712",
        "5720",
    }

    if (
        frequency is not None
        and (
            is_authentication_failure
            or rule_id in known_brute_force_rules
        )
    ):
        return frequency

    if isinstance(
        full_log,
        str,
    ):
        match = re.search(
            (
                r"\b(\d+)\s+"
                r"incorrect password "
                r"attempts?\b"
            ),
            full_log,
            flags=re.IGNORECASE,
        )

        if match is not None:
            return int(
                match.group(1)
            )

    if (
        str(rule.get("id")) == "5710"
        and isinstance(full_log, str)
        and re.search(
            r"Failed password for invalid user\s+\S+\s+from\s+",
            full_log,
            re.IGNORECASE,
        )
    ):
        return 1

    return None


def _derive_privileged_target(
    target_user: Any,
) -> bool:
    if not isinstance(target_user, str):
        return False

    return (
        target_user.strip().lower()
        in PRIVILEGED_USERS
    )


def _decoder_names(
    decoder: dict[str, Any],
) -> set[str]:
    return {
        str(value).strip().lower()
        for value in (
            decoder.get("name"),
            decoder.get("parent"),
        )
        if value
    }


def _derive_target_user(
    data: dict[str, Any],
    decoder: dict[str, Any],
) -> Any:
    decoder_names = (
        _decoder_names(
            decoder
        )
    )

    if decoder_names & {
        "groupadd",
        "groupdel",
    }:
        return None

    target_user = (
        data.get("dstuser")
        or data.get("user")
    )

    if target_user is not None:
        return target_user

    if decoder_names & {
        "open-userdel",
        "userdel",
    }:
        return data.get(
            "srcuser"
        )

    return None


def _derive_target_group(
    data: dict[str, Any],
    decoder: dict[str, Any],
) -> Any:
    target_group = data.get(
        "group"
    )

    if target_group is not None:
        return target_group

    decoder_names = (
        _decoder_names(
            decoder
        )
    )

    if "groupadd" in decoder_names:
        return (
            data.get("dstuser")
            or data.get("user")
        )

    if "groupdel" in decoder_names:
        return data.get(
            "extra_data"
        )

    return None



_PACKET = re.compile(r"(?:^|\s)ATHENASEC_NET (?P<fields>[^\r\n]+)$")
_SSH_ACCOUNT = re.compile(
    r"\bsshd(?:\[\d+\])?: "
    r"(?:Invalid user |Failed \S+ for (?:invalid user )?|Accepted \S+ for )"
    r"(?P<user>\S+) from (?P<peer>\S+) port (?P<port>[0-9]{1,5})"
    r"(?: ssh2(?:: [^\r\n]+)?)?(?: \[preauth\])?$"
)


def _address(value):
    return str(ip_address(value))


def _port(value):
    if not re.fullmatch(r"[0-9]{1,5}", str(value)) or not 1 <= int(value) <= 65535:
        raise ValueError("Invalid transport port")
    return str(int(value))


def _protocol(value):
    name = str(value).lower()
    if name not in {"tcp", "udp"}:
        raise ValueError("Unsupported transport protocol")
    return name


def _network_observation(full_log, data):
    if not isinstance(full_log, str) or len(full_log) > 8192:
        return None, []
    match = _PACKET.search(full_log.strip())
    if not match:
        return None, []
    fields = match["fields"].split()
    tokens = {}
    for field in fields:
        key, separator, value = field.partition("=")
        if separator and key in {"SRC", "DST", "SPT", "DPT", "PROTO", "ID", "LEN"}:
            if key in tokens:
                return None, [f"duplicate_packet_field:{key}"]
            tokens[key] = value
    packet_fields = (
        ("source_ip", "SRC", "srcip", _address),
        ("destination_ip", "DST", "dstip", _address),
        ("source_port", "SPT", "srcport", _port),
        ("destination_port", "DPT", "dstport", _port),
        ("transport_protocol", "PROTO", "protocol", _protocol),
    )
    normalized, conflicts = {}, []
    for name, token, decoded, normalize in packet_fields:
        try:
            observed = normalize(tokens[token])
            normalized[name] = observed
        except (ValueError, KeyError, TypeError):
            return None, [f"invalid_packet_field:{token}"]
        if data.get(decoded) not in (None, ""):
            try:
                agrees = normalize(data[decoded]) == observed
            except (ValueError, TypeError):
                agrees = False
            if not agrees:
                conflicts.append(name)
    if conflicts:
        return None, conflicts
    # Limit deduplication to packet logs carrying an IP identification and size.
    if all(re.fullmatch(r"[0-9]{1,5}", tokens.get(key, "")) for key in ("ID", "LEN")):
        normalized["packet_signature"] = " ".join(
            field for field in fields if field.partition("=")[0] not in {"IN", "OUT", "MAC"}
        )
    return normalized, []


def _ssh_observation(full_log, data, decoder, target_user):
    if not isinstance(full_log, str) or len(full_log) > 8192 or "sshd" not in _decoder_names(decoder):
        return target_user, {}, []
    match = _SSH_ACCOUNT.search(full_log.strip())
    if not match:
        return target_user, {}, []
    try:
        peer = _address(match["peer"])
        port = _port(match["port"])
        if data.get("srcip") and _address(data["srcip"]) != peer:
            return target_user, {}, ["ssh_peer"]
        if data.get("srcport") and _port(data["srcport"]) != port:
            return target_user, {}, ["ssh_peer_port"]
    except (ValueError, TypeError):
        return target_user, {}, ["ssh_peer"]
    if any(value and value != match["user"] for value in (target_user, data.get("srcuser"))):
        return target_user, {}, ["ssh_account"]
    return match["user"], {"source_ip": peer, "source_port": port}, []


# Exact identity projections supplied by the protected Manager observation collector.
_ENROLLED_IDENTITY_FIELDS = {
    "process": {
        "pid": int, "uid": int, "login_uid": int, "start_ticks": int,
        "executable_device": int, "executable_inode": int, "boot_id": str,
    },
    "account": {"id": str, "name": str},
    "session": {
        "session_id": str, "uid": int, "scope": str, "control_group": str,
        "cgroup_device": int, "cgroup_inode": int, "leader_pid": int,
        "created_monotonic_usec": int, "boot_id": str,
    },
    "file": {"name": str, "sha256": str},
}


def _unique_observation_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate endpoint observation field")
        result[key] = value
    return result


def _manager_observation_fields(full_log, decoded):
    """Restore exact JSON identity types only when both Wazuh views agree."""
    if not isinstance(full_log, str) or len(full_log) > 16384:
        return {}
    try:
        event = json.loads(full_log, object_pairs_hook=_unique_observation_object)
    except (ValueError, RecursionError):
        return {}
    raw = event.get("athenasec_endpoint") if isinstance(event, dict) else None
    if not isinstance(raw, dict) or set(raw) != set(decoded) or not raw:
        return {}
    for entity, identity in raw.items():
        fields = _ENROLLED_IDENTITY_FIELDS.get(entity)
        indexed = decoded[entity]
        if (fields is None or not isinstance(identity, dict) or not isinstance(indexed, dict)
                or set(identity) != set(fields) or set(indexed) != set(fields)):
            return {}
        for key, kind in fields.items():
            value = identity[key]
            actual = indexed[key]
            if type(value) is not kind:
                return {}
            if kind is int:
                if value < 0 or not (type(actual) is int and actual == value
                                     or isinstance(actual, str) and actual == str(value)):
                    return {}
            elif not 0 < len(value) <= 1024 or not isinstance(actual, str) or actual != value:
                return {}
    return raw


def parse_wazuh_alert(
    payload: dict[str, Any],
) -> SecurityAlertInput:
    index_source = payload.get("_source")

    if isinstance(index_source, dict):
        alert_data = index_source
    else:
        alert_data = payload

    rule = _as_dict(
        alert_data.get("rule")
    )

    agent = _as_dict(
        alert_data.get("agent")
    )

    data = _as_dict(
        alert_data.get("data")
    )

    decoder = _as_dict(
        alert_data.get("decoder")
    )

    mitre = _as_dict(
        rule.get("mitre")
    )

    index_document_id = payload.get("_id")
    raw_alert_id = alert_data.get("id")

    identifier = (
        index_document_id
        or raw_alert_id
    )

    if not identifier:
        raise ValueError(
            "Wazuh alert requires an identifier."
        )

    index_name = payload.get("_index")

    if (
        index_document_id
        and index_name
    ):
        alert_id = (
            f"{index_name}:"
            f"{index_document_id}"
        )
    else:
        alert_id = (
            f"wazuh:{identifier}"
        )

    predecoder = _as_dict(alert_data.get("predecoder"))
    full_log = alert_data.get("full_log")
    description = rule.get("description")

    event_text = (
        full_log
        or description
        or "Wazuh security alert"
    )

    target_user = (
        _derive_target_user(
            data,
            decoder,
        )
    )

    target_user, ssh_observation, ssh_conflicts = _ssh_observation(full_log, data, decoder, target_user)

    if not ssh_conflicts and target_user is None and str(rule.get("id")) == "5710":
        if isinstance(full_log, str):
            match = re.search(
                r"Failed password for invalid user\s+(\S+)\s+from\s+",
                full_log,
                re.IGNORECASE,
            )
            if match:
                target_user = match.group(1)

    target_group = (
        _derive_target_group(
            data,
            decoder,
        )
    )

    failed_attempts = (
        _derive_failed_attempts(
            rule,
            full_log,
        )
    )

    privileged_target = (
        _derive_privileged_target(
            target_user
        )
    )

    metadata = {
        "wazuh_alert_id": raw_alert_id,
        "wazuh_manager_name": _as_dict(alert_data.get("manager")).get("name"),
        "wazuh_document_id": (
            index_document_id
        ),
        "wazuh_index": index_name,

        "timestamp": alert_data.get(
            "timestamp"
        ),

        "rule_id": rule.get("id"),
        "rule_level": rule.get("level"),
        "rule_description": (
            rule.get("description")
        ),
        "rule_frequency": (
            _as_int(
                rule.get("frequency")
            )
        ),
        "rule_groups": (
            _as_list(
                rule.get("groups")
            )
        ),

        "previous_output": (
            alert_data.get(
                "previous_output"
            )
        ),

        "program_name": predecoder.get("program_name"),
        "decoder_name": (
            decoder.get("name")
        ),
        "decoder_parent": (
            decoder.get("parent")
        ),

        "mitre_ids": (
            _as_list(
                mitre.get("id")
            )
        ),
        "mitre_tactics": (
            _as_list(
                mitre.get("tactic")
            )
        ),
        "mitre_techniques": (
            _as_list(
                mitre.get("technique")
            )
        ),

        "agent_id": agent.get("id"),
        "agent_name": agent.get("name"),
        "agent_ip": agent.get("ip"),

        "source_ip": data.get("srcip"),
        "source_user": data.get("srcuser"),
        "target_user": target_user,

        "source_port": data.get("srcport"),
        "destination_ip": data.get("dstip"),
        "destination_port": data.get(
            "dstport"
        ),

        "command": data.get("command"),
        "target_group": target_group,

        "failed_attempts": failed_attempts,
        "privileged_target": (
            privileged_target
        ),

        "location": alert_data.get(
            "location"
        ),
    }

    endpoint_evidence = data.get("athenasec_endpoint")
    if isinstance(endpoint_evidence, dict) and set(endpoint_evidence) <= {
        "account", "session", "process", "file", "unit"
    }:
        if agent.get("id") == "000" and set(endpoint_evidence) != {"unit"}:
            endpoint_evidence = _manager_observation_fields(full_log, endpoint_evidence)
        if endpoint_evidence:
            metadata["enrolled_endpoint_evidence"] = endpoint_evidence

    network, packet_conflicts = _network_observation(full_log, data)
    if network:
        metadata["network_observation"] = network
        for name in ("source_ip", "destination_ip", "source_port", "destination_port"):
            if metadata[name] in (None, ""):
                metadata[name] = network[name]
    for name, observed in ssh_observation.items():
        if metadata[name] in (None, ""):
            metadata[name] = observed
    if conflicts := packet_conflicts or ssh_conflicts:
        metadata["normalization_conflicts"] = conflicts
    if hostname := predecoder.get("hostname"):
        metadata["event_hostname"] = hostname

    return SecurityAlertInput(
        alert_id=alert_id,
        source="wazuh",
        event_text=str(event_text),
        metadata=metadata,
    )