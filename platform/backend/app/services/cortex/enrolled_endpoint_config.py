"""Read validated, explicitly enrolled Cortex endpoints from protected configuration."""

import hashlib
import json
import os
import re
import stat
from socket import gethostname
from dataclasses import dataclass
from pathlib import Path

from app.services.cortex.enrolled_action_authorization import COLLECTION_FOR
from app.services.cortex.enrolled_action_verification import EXECUTION
from app.services.cortex.enrolled_operation_catalogue import ROLE_BY_OPERATION, ROLE_OPERATIONS

CONFIG = Path("/etc/athenasec/cortex-endpoint-actions.json")
MANAGER_JOURNAL_PATH = "/var/lib/athenasec/endpoint/manager-local/wazuh-journal-observations.jsonl"
OBSERVATIONS = {**COLLECTION_FOR, "kill_process": "observe_process"}
ASSET = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}")


@dataclass(frozen=True)
class EnrolledEndpoint:
    agent_id: str
    agent_name: str
    asset_id: str
    roles: frozenset[str]
    observation_rules: dict[str, str] | None = None
    manager_local: bool = False

    def __post_init__(self):
        if (self.agent_id == "000") != self.manager_local:
            raise ValueError("Manager 000 requires explicit manager-local enrollment")

    def matches(self, metadata):
        return bool(
            metadata.get("agent_id") == self.agent_id
            and metadata.get("agent_name") == self.agent_name
            and metadata.get("event_hostname", self.agent_name) == self.agent_name
            and (not self.manager_local or metadata.get("wazuh_manager_name") == self.agent_name)
            and not metadata.get("normalization_conflicts")
        )


@dataclass(frozen=True)
class EnrolledConfiguration:
    endpoints: dict[str, EnrolledEndpoint]
    responders: dict[str, str]


def missing_endpoint_roles(roles):
    """Find missing dependencies of the execution roles already selected."""
    missing = set()
    for operation, observation in OBSERVATIONS.items():
        execution_role = ROLE_BY_OPERATION[operation]
        if execution_role not in roles:
            continue
        required = {ROLE_BY_OPERATION[observation]}
        for member in ROLE_OPERATIONS[execution_role]:
            if member in EXECUTION:
                required.add(ROLE_BY_OPERATION[EXECUTION[member][1]])
        if operation == "kill_process":
            required.add(ROLE_BY_OPERATION["verify_kill_process"])
        missing.update(required.difference(roles))
    return sorted(missing)


def parse_enrolled_configuration(document):
    if not isinstance(document, dict) or set(document) != {"version", "assets", "responders"} or type(
        document["version"]
    ) is not int or document["version"] != 1:
        raise ValueError("Invalid enrolled Cortex configuration version")
    assets = document["assets"]
    responders = document["responders"]
    if not isinstance(assets, list) or not 1 <= len(assets) <= 128 or not isinstance(responders, dict):
        raise ValueError("Explicit endpoint assets and distinct responder IDs are required")
    if (not responders or not responders.keys() <= ROLE_OPERATIONS.keys()
            or any(not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value)
                   for value in responders.values())
            or len(set(responders.values())) != len(responders)):
        raise ValueError("Enrollment must pin a distinct Cortex responder for every selected role")
    endpoints = {}
    names = set()
    asset_ids = set()
    for asset in assets:
        if not isinstance(asset, dict) or not {"agent_id", "agent_name", "asset_id", "roles"} <= set(asset) <= {
            "agent_id", "agent_name", "asset_id", "roles", "observation_rules", "manager_local", "machine_id_sha256"
        }:
            raise ValueError("Invalid endpoint enrollment entry")
        agent, name, asset_id = (asset[field] for field in ("agent_id", "agent_name", "asset_id"))
        roles = asset["roles"]
        if (not isinstance(agent, str) or not re.fullmatch(r"[0-9]{3,8}", agent)  
                or not all(isinstance(value, str) and ASSET.fullmatch(value) for value in (name, asset_id))
                or agent in endpoints or name.casefold() in names or asset_id.casefold() in asset_ids
                or not isinstance(roles, list) or not all(isinstance(role, str) for role in roles)
                or not roles or len(set(roles)) != len(roles) or not set(roles) <= responders.keys()):
            raise ValueError("Endpoint identities and authorized responder roles must be unique and valid")
        missing_roles = missing_endpoint_roles(roles)
        if missing_roles:
            raise ValueError(
                f"Enrolled agent {agent} is missing observation or verification roles: "
                + ", ".join(missing_roles)
            )
        rules = asset.get("observation_rules", {})
        if not isinstance(rules, dict) or len(rules) > 64 or not all(
            isinstance(rule, str) and re.fullmatch(r"[0-9]{3,10}", rule)
            and isinstance(location, str) and location.startswith("/") and len(location) <= 240
            for rule, location in rules.items()
        ):
            raise ValueError("Invalid endpoint evidence rule or collector path")
        local = asset.get("manager_local", False)
        if agent == "000":
            if (local is not True or name != gethostname()
                    or str(asset.get("machine_id_sha256", "")) != hashlib.sha256(
                        Path("/etc/machine-id").read_bytes().strip()
                    ).hexdigest()
                    or any("HostIsolation" in role for role in roles)):
                raise ValueError("The manager must match this machine and may not enroll for host isolation")
            execution_roles = {ROLE_BY_OPERATION[operation] for operation in OBSERVATIONS}
            if execution_roles.intersection(roles) and not any(
                location != MANAGER_JOURNAL_PATH for location in rules.values()
            ):
                raise ValueError("Manager execution roles require an explicit target observation binding")
        elif local is not False or "machine_id_sha256" in asset:
            raise ValueError("Remote endpoint cannot select the manager-local transport")
        endpoints[agent] = EnrolledEndpoint(agent, name, asset_id, frozenset(roles), dict(rules), local)
        names.add(name.casefold())
        asset_ids.add(asset_id.casefold())
    return EnrolledConfiguration(endpoints, dict(responders))


def load_enrolled_configuration(path=CONFIG):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise PermissionError("Untrusted enrolled Cortex configuration")
        raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError("Enrolled Cortex configuration is too large")
    return parse_enrolled_configuration(json.loads(raw))
