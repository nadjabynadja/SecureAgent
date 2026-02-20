"""Tests for FIPS 140-3 pre-operational and conditional self-tests."""

import pytest

from openclaw_fips.self_tests import (
    KATResult,
    conditional_key_pair_test,
    conditional_rng_test,
    run_power_up_self_tests,
    run_periodic_self_tests,
    verify_software_integrity,
    initialize_integrity_baseline,
    PRE_OPERATIONAL_KATS,
)
from openclaw_fips.errors import SelfTestFailure


class TestPreOperationalSelfTests:
    """Verify that all Known Answer Tests pass with correct implementations."""

    def test_all_kats_pass(self):
        results = run_power_up_self_tests()
        assert len(results) >= 10  # Now 10 KATs including SHA3 and EdDSA
        for r in results:
            assert r.passed, f"KAT failed: {r.name} — {r.details}"

    def test_kat_returns_results(self):
        results = run_power_up_self_tests()
        assert all(isinstance(r, KATResult) for r in results)

    def test_kat_names_are_unique(self):
        results = run_power_up_self_tests()
        names = [r.name for r in results]
        assert len(names) == len(set(names))

    def test_includes_sha3_kat(self):
        """FIPS 202 SHA3-256 KAT is included."""
        results = run_power_up_self_tests()
        names = [r.name for r in results]
        assert "SHA3-256" in names

    def test_includes_eddsa_kat(self):
        """FIPS 186-5 EdDSA KAT is included."""
        results = run_power_up_self_tests()
        names = [r.name for r in results]
        assert "EdDSA-Ed25519-Sign/Verify" in names

    def test_pre_operational_kats_alias(self):
        """PRE_OPERATIONAL_KATS is the FIPS 140-3 terminology."""
        assert len(PRE_OPERATIONAL_KATS) >= 10


class TestPeriodicSelfTests:
    """FIPS 140-3 periodic self-test support."""

    def test_periodic_self_tests_pass(self):
        results = run_periodic_self_tests()
        assert len(results) >= 10
        for r in results:
            assert r.passed


class TestSoftwareIntegrity:
    """FIPS 140-3 / ISO 19790 Section 7.10.3.3 software integrity test."""

    def test_integrity_check_passes(self):
        initialize_integrity_baseline()
        result = verify_software_integrity()
        assert result.passed
        assert result.name == "Software-Integrity"

    def test_integrity_baseline_established(self):
        digest = initialize_integrity_baseline()
        assert isinstance(digest, str)
        assert len(digest) == 64  # SHA-256 hex digest


class TestConditionalRNGTest:
    """FIPS 140-3 / ISO 19790 Section 7.10.3.1 — continuous RNG test."""

    def test_different_outputs_pass(self):
        # Should not raise
        conditional_rng_test(b"output_a", b"output_b")

    def test_identical_outputs_fail(self):
        with pytest.raises(SelfTestFailure, match="Continuous-RNG"):
            conditional_rng_test(b"same", b"same")


class TestConditionalKeyPairTest:
    """FIPS 140-3 / ISO 19790 Section 7.10.3.2 — pairwise consistency test."""

    def test_rsa_key_pair_consistency(self):
        from cryptography.hazmat.primitives.asymmetric import rsa

        private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        # Should not raise
        conditional_key_pair_test(private_key)

    def test_ecdsa_key_pair_consistency(self):
        from cryptography.hazmat.primitives.asymmetric import ec

        private_key = ec.generate_private_key(ec.SECP256R1())
        # Should not raise
        conditional_key_pair_test(private_key)

    def test_eddsa_ed25519_key_pair_consistency(self):
        """EdDSA pairwise consistency test (FIPS 186-5)."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        private_key = Ed25519PrivateKey.generate()
        # Should not raise
        conditional_key_pair_test(private_key)

    def test_eddsa_ed448_key_pair_consistency(self):
        """EdDSA Ed448 pairwise consistency test (FIPS 186-5)."""
        from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey

        private_key = Ed448PrivateKey.generate()
        # Should not raise
        conditional_key_pair_test(private_key)
