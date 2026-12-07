"""Serialize IP block/unblock operations across backend processes.

PostgreSQL holds a transaction-level advisory lock on a dedicated connection
for the *whole* Cortex operation. All block/unblock paths MUST use the same
coordinator. InMemory is single-process and is only suitable for testing.
"""
import ipaddress
from app.services.cortex.enforcement_binding import canonical_containment
from contextlib import ExitStack, contextmanager
from threading import Lock, RLock
from typing import Protocol

import psycopg


def normalize_ip(value: str) -> str:
    if not isinstance(value, str) or value != value.strip():
        raise ValueError("Coordination target must be a valid IP address.")
    if "%" in value:
        raise ValueError("Scoped addresses cannot be coordinated.")
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        raise ValueError("IPv4-mapped addresses require the native IPv4 target.")
    return str(address)


def normalize_containment_target(target):
    if isinstance(target, str) and "/" in target:
        return str(canonical_containment(target, "network"))
    return normalize_ip(target)


def containment_targets_overlap(first, second):
    left = ipaddress.ip_network(normalize_containment_target(first))
    right = ipaddress.ip_network(normalize_containment_target(second))
    return left.overlaps(right)


def _coordination_keys(target):
    target = normalize_containment_target(target)
    if "/" in target:
        return tuple(str(address) for address in ipaddress.ip_network(target)) + (target,)
    return (target,)


class TargetOperationCoordinator(Protocol):
    def hold(self, target: str): ...


class InMemoryTargetOperationCoordinator:
    """Serializes operations within one Python process only."""

    def __init__(self):
        self._map_lock = Lock()
        self._locks = {}

    @contextmanager
    def hold(self, target: str):
        keys = _coordination_keys(target)
        with self._map_lock:
            locks = [self._locks.setdefault(key, RLock()) for key in keys]
        with ExitStack() as stack:
            for lock in locks:
                stack.enter_context(lock)
            yield


class PostgresTargetOperationCoordinator:
    """Database-wide serialization; do not share a session across threads."""

    def __init__(self, database_url: str, *, connect=None):
        if not database_url:
            raise ValueError("PostgreSQL URL is required for target locks.")
        self.database_url = database_url
        self._connect = connect or psycopg.connect

    @contextmanager
    def hold(self, target: str):
        keys = _coordination_keys(target)
        # Keep existing exact-IP lock identities across releases. Prefixes
        # acquire their sixteen member locks in ascending address order.
        with self._connect(self.database_url) as connection:
            with connection.transaction():
                for key in keys:
                    connection.execute(
                        "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                        ("athenasec:ip-operation:" + key,),
                    )
                yield

    @contextmanager
    def try_hold(self, target: str):
        keys = _coordination_keys(target)
        with self._connect(self.database_url, connect_timeout=3) as connection:
            acquired = all(
                connection.execute(
                    "SELECT pg_try_advisory_xact_lock(hashtextextended(%s, 0))",
                    ("athenasec:ip-operation:" + key,),
                ).fetchone()[0]
                for key in keys
            )
            yield acquired
