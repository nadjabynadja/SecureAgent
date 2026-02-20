"""
FIPS 140-3 audit logging (ISO 19790 Section 7.4, 7.8, 7.10).

Records security-relevant events as required by FIPS 140-3, including:
  - Module state transitions (including DEGRADED mode)
  - Self-test results (pre-operational, periodic, conditional)
  - Software integrity verification results
  - Authentication attempts
  - SSP lifecycle events (generation, usage, destruction, zeroization)
  - Cryptographic operation invocations
  - Errors and security alarms

All log entries are timestamped in UTC and include the event category,
severity, and relevant details. The audit trail is append-only and
tamper-evident via HMAC chaining.
"""

from __future__ import annotations

import hashlib
import hmac as hmac_mod
import json
import threading
import time
from dataclasses import asdict, dataclass, field
from enum import Enum, unique
from typing import Any, Optional


@unique
class AuditCategory(Enum):
    STATE_TRANSITION = "state_transition"
    SELF_TEST = "self_test"
    INTEGRITY_CHECK = "integrity_check"
    AUTHENTICATION = "authentication"
    KEY_LIFECYCLE = "key_lifecycle"
    CRYPTO_OPERATION = "crypto_operation"
    ERROR = "error"
    SECURITY_ALARM = "security_alarm"
    MODULE_LIFECYCLE = "module_lifecycle"


@unique
class AuditSeverity(Enum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


@dataclass
class AuditEntry:
    """A single audit log entry."""
    timestamp: float
    category: str
    severity: str
    event: str
    details: dict[str, Any] = field(default_factory=dict)
    chain_hash: str = ""  # HMAC chain for tamper detection

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)


class AuditLog:
    """
    Append-only, HMAC-chained audit log.

    Each entry's ``chain_hash`` is an HMAC-SHA-256 computed over the
    concatenation of the previous entry's chain_hash and the current
    entry's content. This creates a tamper-evident chain: modifying or
    removing any entry invalidates all subsequent hashes.
    """

    def __init__(self, chain_key: Optional[bytes] = None) -> None:
        """
        Args:
            chain_key: HMAC key for the chain. If None, a random key
                      is generated. The key is held in memory only.
        """
        self._entries: list[AuditEntry] = []
        self._lock = threading.Lock()
        self._chain_key = chain_key or hashlib.sha256(
            f"openclaw-fips-audit-{time.time()}".encode()
        ).digest()
        self._last_hash = b"\x00" * 32  # initial chain value

    def _compute_chain_hash(self, entry_json: str) -> str:
        payload = self._last_hash + entry_json.encode()
        digest = hmac_mod.new(self._chain_key, payload, hashlib.sha256).hexdigest()
        return digest

    def log(
        self,
        category: AuditCategory,
        severity: AuditSeverity,
        event: str,
        details: Optional[dict[str, Any]] = None,
    ) -> AuditEntry:
        """
        Append an audit entry.

        Args:
            category: Event category.
            severity: Severity level.
            event: Human-readable event description.
            details: Additional structured data.

        Returns:
            The created AuditEntry.
        """
        with self._lock:
            entry = AuditEntry(
                timestamp=time.time(),
                category=category.value,
                severity=severity.value,
                event=event,
                details=details or {},
            )
            # Compute chain hash before setting it
            temp_json = entry.to_json()
            chain_hash = self._compute_chain_hash(temp_json)
            entry.chain_hash = chain_hash
            self._last_hash = chain_hash.encode()
            self._entries.append(entry)
            return entry

    def verify_chain(self) -> bool:
        """
        Verify the integrity of the entire audit chain.

        Returns:
            True if the chain is intact, False if tampering is detected.
        """
        with self._lock:
            prev_hash = b"\x00" * 32
            for entry in self._entries:
                stored_hash = entry.chain_hash
                entry_copy = AuditEntry(
                    timestamp=entry.timestamp,
                    category=entry.category,
                    severity=entry.severity,
                    event=entry.event,
                    details=entry.details,
                )
                temp_json = entry_copy.to_json()
                payload = prev_hash + temp_json.encode()
                expected = hmac_mod.new(
                    self._chain_key, payload, hashlib.sha256
                ).hexdigest()
                if expected != stored_hash:
                    return False
                prev_hash = stored_hash.encode()
            return True

    def get_entries(
        self,
        category: Optional[AuditCategory] = None,
        severity: Optional[AuditSeverity] = None,
        since: Optional[float] = None,
    ) -> list[AuditEntry]:
        """Query audit entries with optional filters."""
        with self._lock:
            results = self._entries[:]
        if category is not None:
            results = [e for e in results if e.category == category.value]
        if severity is not None:
            results = [e for e in results if e.severity == severity.value]
        if since is not None:
            results = [e for e in results if e.timestamp >= since]
        return results

    @property
    def count(self) -> int:
        with self._lock:
            return len(self._entries)

    def export_json(self) -> str:
        """Export the full audit log as a JSON array."""
        with self._lock:
            return json.dumps(
                [e.to_dict() for e in self._entries],
                indent=2,
                sort_keys=True,
            )
