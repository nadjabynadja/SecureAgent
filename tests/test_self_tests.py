"""Tests for FIPS 140-2 power-up and conditional self-tests."""

import pytest

from openclaw_fips.self_tests import (
    KATResult,
    conditional_key_pair_test,
    conditional_rng_test,
    run_power_up_self_tests,
)
from openclaw_fips.errors import SelfTestFailure


class TestPowerUpSelfTests:
    """Verify that all Known Answer Tests pass with correct implementations."""

    def test_all_kats_pass(self):
        results = run_power_up_self_tests()
        assert len(results) >= 8
        for r in results:
            assert r.passed, f"KAT failed: {r.name} — {r.details}"

    def test_kat_returns_results(self):
        results = run_power_up_self_tests()
        assert all(isinstance(r, KATResult) for r in results)

    def test_kat_names_are_unique(self):
        results = run_power_up_self_tests()
        names = [r.name for r in results]
        assert len(names) == len(set(names))


class TestConditionalRNGTest:
    """FIPS 140-2 Section 4.9.2 — continuous RNG test."""

    def test_different_outputs_pass(self):
        # Should not raise
        conditional_rng_test(b"output_a", b"output_b")

    def test_identical_outputs_fail(self):
        with pytest.raises(SelfTestFailure, match="Continuous-RNG"):
            conditional_rng_test(b"same", b"same")


class TestConditionalKeyPairTest:
    """FIPS 140-2 Section 4.9.2 — pairwise consistency test."""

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
