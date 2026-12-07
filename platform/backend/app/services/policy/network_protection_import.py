"""Plan an additive, owner-reviewed import into the published action policy."""

import hashlib
import json
from collections.abc import Iterable

from app.schemas import ActionPolicyContent, ActionPolicyDocument, ActionProtectedTarget, IPPolicyEntry
from app.services.policy.action_catalogue import canonical_enforcement_scope, canonical_protected_target, validate_action_policy


def build_network_protection_import(
    published: ActionPolicyDocument,
    *,
    protected_networks: Iterable[str],
    allowlisted_networks: Iterable[str],
) -> ActionPolicyContent:
    """Keep containment scopes and action modes and preserve existing vetoes.

    Disabled entries and incompatible existing list semantics require an
    administrator decision. The input is the reviewed active source inventory.
    This function does not write to a store or publish the resulting document.
    """
    content = ActionPolicyContent.model_validate(
        published.model_dump(include=set(ActionPolicyContent.model_fields))
    )
    never_block = {canonical_protected_target(entry.value): entry for entry in content.never_block}
    ip_entries = {(entry.kind, canonical_enforcement_scope(entry.value)): entry for entry in content.ip_entries}
    for value in sorted({canonical_enforcement_scope(rule) for rule in protected_networks}):
        existing = never_block.get(value)
        if existing is None:
            content.never_block.append(ActionProtectedTarget(value=value, label="Imported network protection"))
        elif not existing.enabled:
            raise ValueError(f"Review the disabled Never Block entry for {value} before import")
    for value in sorted({canonical_enforcement_scope(rule) for rule in allowlisted_networks}):
        existing = ip_entries.get(("whitelist", value))
        if ("blacklist", value) in ip_entries or existing is not None and not existing.enabled:
            raise ValueError(f"Review the conflicting IP list entry for {value} before import")
        if existing is None:
            content.ip_entries.append(IPPolicyEntry(kind="whitelist", value=value, reason="Imported IP allowlist"))
    # Revalidate size and shape after appending to mutable Pydantic lists.
    content = ActionPolicyContent.model_validate(content.model_dump())
    if problems := validate_action_policy(content):
        raise ValueError(" ".join(problems))
    return content


def _inventory(snapshot, *, base_version, environment_rules):
    return {
        "base_version": base_version,
        "legacy_version": snapshot["version"],
        "protected_networks": sorted(set(snapshot["protected_ips"]) | set(environment_rules)),
        "allowlisted_networks": sorted(set(snapshot["allowlisted_ips"])),
    }


def inventory_digest(inventory):
    encoded = json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def review_network_protection_import(database_url, *, environment_rules):
    """Read the deployed registry and published state without committing any change."""
    from app.services.execution.target_protection_store import CONTROL_ID
    from app.services.policy.action_policy_store import PostgresActionPolicyStore, _COLUMNS, _record, default_document

    policies = PostgresActionPolicyStore(database_url)
    with policies.write_connection() as db:
        db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        current = db.execute(f"SELECT {_COLUMNS} FROM action_policy_versions ORDER BY version DESC LIMIT 1").fetchone()
        policy = _record(*current) if current else default_document()
        legacy = db.execute("SELECT version,payload FROM target_protection_state WHERE control_id=%s",
                            (CONTROL_ID,)).fetchone()
        if legacy is None:
            raise RuntimeError("Missing legacy protection state")
        snapshot = json.loads(legacy[1])
        if snapshot.get("version") != legacy[0]:
            raise RuntimeError("Legacy protection version and payload differ")
    common = _inventory(snapshot, base_version=policy.version, environment_rules=environment_rules)
    proposed = build_network_protection_import(
        policy, protected_networks=common["protected_networks"], allowlisted_networks=common["allowlisted_networks"],
    )
    return {"inventory": common, "review_sha256": inventory_digest(common),
            "current_policy_version": policy.version, "proposed_policy": proposed.model_dump()}


def apply_network_protection_import(database_url, *, base_version, environment_rules, expected_digest, operator):
    """Transfer the locked active legacy state and append an audited policy version.

    This is for an explicit owner-authorized release operation. The displayed
    plan digest must refer to the same deployment and active versions.
    """
    import hmac
    from datetime import datetime, timezone
    from uuid import uuid4

    from app.services.audit.operator_audit_store import PostgresOperatorAuditStore
    from app.services.execution.target_protection_store import CONTROL_ID
    from app.services.policy.action_policy_store import PostgresActionPolicyStore, current_or_default

    if not operator or not expected_digest or type(base_version) is not int:
        raise ValueError("An operator, published policy version and reviewed inventory digest are required")
    policies = PostgresActionPolicyStore(database_url)
    audit = PostgresOperatorAuditStore(database_url)
    with policies.write_connection() as db:
        row = db.execute(
            "SELECT version, payload FROM target_protection_state WHERE control_id=%s FOR UPDATE",
            (CONTROL_ID,),
        ).fetchone()
        if row is None:
            raise RuntimeError("Missing legacy protection state")
        old_version, raw = row
        snapshot = json.loads(raw)
        if snapshot.get("version") != old_version:
            raise RuntimeError("Legacy protection version and payload differ")
        document = current_or_default(policies)
        if document.version != base_version:
            raise ValueError("Published policy changed after inventory review")
        common = _inventory(snapshot, base_version=base_version, environment_rules=environment_rules)
        digest = inventory_digest(common)
        if not hmac.compare_digest(digest, expected_digest):
            raise ValueError("Legacy protection inventory changed after review")
        content = build_network_protection_import(
            document, protected_networks=common["protected_networks"],
            allowlisted_networks=common["allowlisted_networks"],
        )
        reason = "Transfer reviewed legacy network protections to the administrator action policy"
        now = datetime.now(timezone.utc)
        published = policies.append_version(base_version=base_version, content=content, reason=reason,
                                            created_by=operator, created_at=now, connection=db)
        if snapshot["protected_ips"] or snapshot["allowlisted_ips"]:
            new_version = old_version + 1
            new_state = {**snapshot, "version": new_version, "protected_ips": [], "allowlisted_ips": []}
            # Preserve the exact prior inventory in this transition as well as
            # all previously existing versions and change records.
            history = {**new_state, "retired_network_rules": common}
            db.execute("""
                INSERT INTO target_protection_changes
                  (change_id, version, changed_at, changed_by, reason, payload)
                VALUES (%s,%s,%s,%s,%s,%s)
                """, (str(uuid4()), new_version, now, operator, reason, json.dumps(history)))
            db.execute(
                "UPDATE target_protection_state SET version=%s, payload=%s WHERE control_id=%s",
                (new_version, json.dumps(new_state), CONTROL_ID),
            )
        audit.append_event(actor_id=operator, actor_role="Administrator", category="policy",
                           action=reason, target=f"action-policy-v{published.version}", result="Success",
                           event_type="network_protection_imported", occurred_at=now,
                           detail={"base_version": base_version, "version": published.version,
                                   "legacy_inventory_sha256": digest},
                           connection=db)
        return published
