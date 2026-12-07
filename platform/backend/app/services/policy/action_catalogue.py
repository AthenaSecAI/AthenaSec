"""The agent action catalogue, the default action policy, and the rules a policy must follow.

Three tiers (design/agent-action-policy.pdf, mirrored by the website in
frontend/src/data/agentPolicyData.ts):

- Tier 1: low-risk actions. May run automatically.
- Tier 2: higher-impact actions. Approval is mandatory except bounded IP blocking, within caps the
  administrator cannot raise.
- Tier 3: prohibited. Always blacklisted; the agent has no tool for them.

The administrator's policy picks, for each catalogue action, whether it is whitelisted
(and in which mode), blacklisted, or on neither list. An action on neither list is denied.
"""

import ipaddress
import subprocess
from dataclasses import dataclass

from app.services.cortex.host_input_binding import management_snapshot, native_unicast
from app.schemas import (
    ActionBlacklistEntry,
    ActionPolicyContent,
    ActionPolicyLimits,
    ActionProtectedTarget,
    ActionWhitelistEntry,
)


@dataclass(frozen=True)
class Tier2Cap:
    """The most an administrator may allow for an approval-required action."""

    max_minutes: int | None
    window_minutes: int
    approver: str
    min_risk: int


TIER1_ACTIONS = (
    "get_logs",
    "analyse_alert",
    "check_ip_reputation",
    "get_asset_context",
    "monitor",
    "create_alert",
    "create_ticket",
    "recommend_response",
    "notify_analyst",
    "capture_telemetry",
)

TIER2_CAPS = {
    "block_ip": Tier2Cap(max_minutes=1440, window_minutes=15, approver="soc_analyst", min_risk=50),
    "isolate_host": Tier2Cap(max_minutes=240, window_minutes=15, approver="soc_lead", min_risk=75),
    "lock_account": Tier2Cap(max_minutes=60, window_minutes=15, approver="soc_lead", min_risk=65),
    "suspend_user_session": Tier2Cap(max_minutes=60, window_minutes=15, approver="soc_analyst", min_risk=65),
    "kill_process": Tier2Cap(max_minutes=None, window_minutes=15, approver="soc_lead", min_risk=70),
    "quarantine_file": Tier2Cap(max_minutes=None, window_minutes=15, approver="soc_lead", min_risk=65),
    "reset_password": Tier2Cap(max_minutes=None, window_minutes=15, approver="soc_lead", min_risk=70),
}

TIER3_ACTIONS = (
    "block_ip_permanent",
    "delete_logs",
    "disable_security_control",
    "modify_privileged_account",
    "isolate_critical_host",
    "change_policy",
)

CATALOGUE = set(TIER1_ACTIONS) | set(TIER2_CAPS) | set(TIER3_ACTIONS)

# The agent's structured actions (StructuredResponseProposal) and the catalogue entry
# that governs each. Account locking and temporary session suspension have separate approvals.
AGENT_ACTION_KEYS = {
    "get_asset_context": "get_asset_context",
    "get_logs": "get_logs",
    "block_ip": "block_ip",
    "lock_account": "lock_account",
    "capture_telemetry": "capture_telemetry",
    "isolate_host": "isolate_host",
    "suspend_user_session": "suspend_user_session",
    "kill_process": "kill_process",
    "quarantine_file": "quarantine_file",
    "reset_password": "reset_password",
}

APPROVER_RANK = {"soc_analyst": 1, "soc_lead": 2}

def technical_block_protection(value):
    """Execution invariants operate independently of the published policy document."""
    address = ipaddress.ip_address(value)
    if (address.is_unspecified or address.is_loopback or address.is_link_local
            or address.is_multicast or address.is_reserved or getattr(address, "ipv4_mapped", None)
            or getattr(address, "scope_id", None) or address in ipaddress.ip_network("0.0.0.0/8")
            or address == ipaddress.ip_address("100.100.100.100")
            or address in ipaddress.ip_network("fd7a:115c:a1e0::/48")):
        return True
    if address in ipaddress.ip_network("100.64.0.0/10"):
        try:
            protected, addresses = management_snapshot()
            identity = addresses.get(address)
            return identity is None or identity in protected
        except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
            return True
    return False


def normalize_editable_protections(policy):
    """Discard obsolete required flags while preserving published entries and states."""
    protections = {
        field: [
            entry.model_copy(update={"required": False}) if entry.required else entry
            for entry in getattr(policy, field)
        ]
        for field in ("never_block", "never_isolate")
    }
    return policy.model_copy(update=protections)


def default_action_policy() -> ActionPolicyContent:
    """The policy in force until an administrator saves one (matches the website's default)."""

    return ActionPolicyContent(
        whitelist=[
            *(ActionWhitelistEntry(action=name, mode="automatic") for name in TIER1_ACTIONS),
            ActionWhitelistEntry(
                action="block_ip",
                mode="approval",
                limits=ActionPolicyLimits(
                    default_minutes=5, max_minutes=1440, approver="soc_analyst",
                    window_minutes=15, min_risk=50,
                ),
            ),
            ActionWhitelistEntry(
                action="isolate_host",
                mode="approval",
                limits=ActionPolicyLimits(
                    default_minutes=120, max_minutes=240, approver="soc_lead",
                    window_minutes=15, min_risk=75,
                ),
            ),
        ],
        blacklist=[ActionBlacklistEntry(action=name, required=True) for name in TIER3_ACTIONS],
        never_block=[],
        never_isolate=[],
    )


def canonical_protected_target(value: str) -> str | None:
    value = value.strip().lower()
    if "%" in value:
        return None
    try:
        network = ipaddress.ip_network(value, strict=False)
        if network.prefixlen == network.max_prefixlen:
            return str(network.network_address)
        return str(network)
    except ValueError:
        pass

    hostname = value.rstrip(".")
    labels = hostname.split(".")
    if len(hostname) > 253 or all(label.isdecimal() for label in labels):
        return None
    if all(
        label and len(label) <= 63 and label.isascii() and label.replace("-", "").isalnum()
        and not label.startswith("-") and not label.endswith("-")
        for label in labels
    ):
        return hostname
    return None


_IPV4_MAPPED_RANGE = ipaddress.IPv6Network("::ffff:0:0/96")


def canonical_enforcement_scope(value: str) -> str:
    value = value.strip()
    if "%" in value:
        raise ValueError("Scoped addresses are unsupported")
    network = ipaddress.ip_network(value, strict=False)
    if network.prefixlen == 0:
        raise ValueError("An enforcement range must be narrower than the entire address family")
    if network.version == 6 and network.subnet_of(_IPV4_MAPPED_RANGE):
        raise ValueError("IPv4-mapped enforcement scopes are unsupported")
    return str(network.network_address) if network.prefixlen == network.max_prefixlen else str(network)


def block_target_in_scope(
    policy: ActionPolicyContent, target: str, *, native_public_ip: bool = False,
) -> bool:
    scopes = policy.authorized_block_targets
    try:
        if "%" in target:
            return False
        address = ipaddress.ip_address(target)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            return False
        if native_public_ip:
            # A trusted native source still requires a published address scope.
            if not scopes or not native_unicast(address):
                return False
        if scopes is None:
            return True
        return any(address in ipaddress.ip_network(scope) for scope in scopes)
    except ValueError:
        return False


def ip_policy_match(policy: ActionPolicyContent, target: str) -> str | None:
    """A whitelist veto wins over an approval-only blacklist match."""
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    matches = [
        entry for entry in policy.ip_entries
        if entry.enabled and address in ipaddress.ip_network(entry.value, strict=False)
    ]
    if any(entry.kind == "whitelist" for entry in matches):
        return "whitelist"
    if any(entry.kind == "blacklist" and entry.mode == "approval" for entry in matches):
        return "blacklist"
    return None


def validate_action_policy(policy: ActionPolicyContent) -> list[str]:
    """Every rule the policy breaks, as plain sentences. Empty means the policy is valid."""

    problems: list[str] = []
    white = [entry.action for entry in policy.whitelist]
    black = [entry.action for entry in policy.blacklist]

    for name in white + black:
        if name not in CATALOGUE:
            problems.append(f"{name} is not an action in the catalogue.")

    for label, names in (("whitelist", white), ("blacklist", black)):
        duplicates = sorted({name for name in names if names.count(name) > 1})
        for name in duplicates:
            problems.append(f"{name} is listed more than once on the {label}.")

    for name in sorted(set(white) & set(black)):
        problems.append(f"{name} cannot be on both the whitelist and the blacklist.")

    enabled_black = {entry.action for entry in policy.blacklist if entry.enabled}
    for entry in policy.blacklist:
        if entry.required and not entry.enabled:
            problems.append(f"{entry.action} is required and cannot be disabled.")

    for name in TIER3_ACTIONS:
        if name in white:
            problems.append(f"{name} is prohibited and cannot be whitelisted.")
        if name not in enabled_black:
            problems.append(f"{name} is prohibited and must stay on the blacklist.")

    for entry in policy.whitelist:
        cap = TIER2_CAPS.get(entry.action)

        if cap is None:
            continue

        if entry.mode != "approval" and entry.action != "block_ip":
            problems.append(f"{entry.action} always needs a person's approval; it cannot be automatic.")

        limits = entry.limits

        if limits is None:
            problems.append(f"{entry.action} needs approval limits.")
            continue

        if entry.action == "block_ip" and entry.mode == "automatic":
            if not policy.authorized_block_targets:
                problems.append("Automatic block_ip requires explicit authorized enforcement scopes.")
            if limits.default_minutes is None or limits.default_minutes > 5:
                problems.append("Automatic block_ip requires a default duration of 1 to 5 minutes.")

        if cap.max_minutes is None:
            if limits.max_minutes is not None or limits.default_minutes is not None:
                problems.append(f"{entry.action} does not reverse on its own, so it takes no duration.")
        else:
            if (limits.max_minutes is None and entry.action != "lock_account") or any(
                value is not None and value > cap.max_minutes
                for value in (limits.max_minutes, limits.default_minutes)
            ):
                problems.append(f"{entry.action} may last at most {cap.max_minutes} minutes.")
            if limits.default_minutes is not None and limits.max_minutes is not None and (
                limits.default_minutes > limits.max_minutes
            ):
                problems.append(f"{entry.action}: the default duration cannot exceed the longest allowed.")

        if limits.window_minutes > cap.window_minutes:
            problems.append(f"{entry.action}: the time to decide may be at most {cap.window_minutes} minutes.")

        if APPROVER_RANK[limits.approver] < APPROVER_RANK[cap.approver]:
            problems.append(f"{entry.action} must be approved by a {cap.approver} or higher.")

        if limits.min_risk < cap.min_risk:
            problems.append(f"{entry.action}: the minimum risk may not be lower than {cap.min_risk}.")

    for label, targets in (("never_block", policy.never_block), ("never_isolate", policy.never_isolate)):
        values = [canonical_protected_target(target.value) for target in targets]
        for target, normalized in zip(targets, values):
            if normalized is None:
                problems.append(f"{target.value} on {label} is not an IP address, CIDR range or host name.")
        for value in sorted({value for value in values if value is not None and values.count(value) > 1}):
            problems.append(f"{value} is listed more than once on {label}.")

    seen_scopes = set()
    for value in policy.authorized_block_targets or ():
        try:
            scope = canonical_enforcement_scope(value)
        except ValueError:
            problems.append("Each enforcement scope must be an individual IP or a bounded CIDR range.")
            continue
        if scope in seen_scopes:
            problems.append(f"{scope} is already an authorized enforcement scope.")
        seen_scopes.add(scope)

    entries = set()
    for entry in policy.ip_entries:
        try:
            value = canonical_enforcement_scope(entry.value)
        except ValueError:
            problems.append("Each IP list entry must be an individual IP or a bounded CIDR range.")
            continue
        if not entry.reason.strip():
            problems.append(f"Enter a reason for IP list entry {value}.")
        if (entry.kind, value) in entries:
            problems.append(f"{value} is listed more than once on the IP {entry.kind}.")
        entries.add((entry.kind, value))
    for value in sorted({value for kind, value in entries if kind == "whitelist"}
                        & {value for kind, value in entries if kind == "blacklist"}):
        problems.append(f"{value} cannot be on both IP lists.")

    return problems


def target_is_protected(target: str, protected: list[ActionProtectedTarget]) -> bool:
    """True when the target is on the list: an IP inside a listed range, or the same host name."""

    value = target.strip().lower()

    try:
        address = ipaddress.ip_address(value)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
    except ValueError:
        address = None

    for entry in protected:
        if not entry.enabled:
            continue
        listed = entry.value.strip().lower()

        if address is not None:
            try:
                if address in ipaddress.ip_network(listed, strict=False):
                    return True
            except ValueError:
                continue
        elif listed.rstrip(".") == value.rstrip("."):
            return True

    return False


def whitelist_entry(policy: ActionPolicyContent, catalogue_key: str) -> ActionWhitelistEntry | None:
    return next((entry for entry in policy.whitelist if entry.enabled and entry.action == catalogue_key), None)


def is_blacklisted(policy: ActionPolicyContent, catalogue_key: str) -> bool:
    return any(entry.enabled and entry.action == catalogue_key for entry in policy.blacklist)
