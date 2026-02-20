"""Tests for the FIPS 140-3 audit logging system."""

import json

import pytest

from openclaw_fips.audit import AuditCategory, AuditLog, AuditSeverity


class TestAuditLog:
    @pytest.fixture
    def log(self):
        return AuditLog()

    def test_log_entry(self, log):
        entry = log.log(
            AuditCategory.MODULE_LIFECYCLE,
            AuditSeverity.INFO,
            "Test event",
        )
        assert entry.event == "Test event"
        assert entry.category == "module_lifecycle"
        assert entry.severity == "info"
        assert entry.chain_hash != ""

    def test_chain_integrity(self, log):
        for i in range(10):
            log.log(
                AuditCategory.CRYPTO_OPERATION,
                AuditSeverity.INFO,
                f"Operation {i}",
            )
        assert log.verify_chain()

    def test_count(self, log):
        assert log.count == 0
        log.log(AuditCategory.MODULE_LIFECYCLE, AuditSeverity.INFO, "event")
        assert log.count == 1

    def test_filter_by_category(self, log):
        log.log(AuditCategory.MODULE_LIFECYCLE, AuditSeverity.INFO, "lifecycle")
        log.log(AuditCategory.CRYPTO_OPERATION, AuditSeverity.INFO, "crypto")
        log.log(AuditCategory.KEY_LIFECYCLE, AuditSeverity.INFO, "key")

        crypto_entries = log.get_entries(category=AuditCategory.CRYPTO_OPERATION)
        assert len(crypto_entries) == 1
        assert crypto_entries[0].event == "crypto"

    def test_filter_by_severity(self, log):
        log.log(AuditCategory.ERROR, AuditSeverity.CRITICAL, "critical error")
        log.log(AuditCategory.MODULE_LIFECYCLE, AuditSeverity.INFO, "info")

        critical = log.get_entries(severity=AuditSeverity.CRITICAL)
        assert len(critical) == 1

    def test_export_json(self, log):
        log.log(AuditCategory.MODULE_LIFECYCLE, AuditSeverity.INFO, "test")
        exported = log.export_json()
        data = json.loads(exported)
        assert isinstance(data, list)
        assert len(data) == 1
        assert data[0]["event"] == "test"

    def test_entry_serialization(self, log):
        entry = log.log(
            AuditCategory.KEY_LIFECYCLE,
            AuditSeverity.WARNING,
            "key rotated",
            {"key_id": "key-1"},
        )
        d = entry.to_dict()
        assert d["details"]["key_id"] == "key-1"
        j = entry.to_json()
        assert "key-1" in j

    def test_integrity_check_category(self, log):
        """FIPS 140-3 INTEGRITY_CHECK audit category."""
        entry = log.log(
            AuditCategory.INTEGRITY_CHECK,
            AuditSeverity.INFO,
            "Software integrity verified",
        )
        assert entry.category == "integrity_check"
        entries = log.get_entries(category=AuditCategory.INTEGRITY_CHECK)
        assert len(entries) == 1
