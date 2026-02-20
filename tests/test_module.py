"""Tests for the FIPS 140-3 cryptographic module lifecycle and operations."""

import pytest

from openclaw_fips.constants import HashAlgorithm, ModuleState
from openclaw_fips.errors import ModuleNotOperational
from openclaw_fips.module import FIPSCryptoModule


class TestModuleLifecycle:
    def test_initial_state_is_power_off(self):
        module = FIPSCryptoModule()
        assert module.state is ModuleState.POWER_OFF

    def test_initialize_transitions_to_operational(self):
        module = FIPSCryptoModule()
        module.initialize()
        assert module.state is ModuleState.OPERATIONAL
        assert module.is_operational

    def test_shutdown_transitions_to_zeroized(self):
        module = FIPSCryptoModule()
        module.initialize()
        module.shutdown()
        assert module.state is ModuleState.ZEROIZED
        assert not module.is_operational

    def test_crypto_blocked_before_init(self):
        module = FIPSCryptoModule()
        with pytest.raises(ModuleNotOperational):
            module.generate_aes_key()

    def test_crypto_blocked_after_shutdown(self):
        module = FIPSCryptoModule()
        module.initialize()
        module.shutdown()
        with pytest.raises(Exception):
            module.generate_aes_key()

    def test_module_info(self):
        module = FIPSCryptoModule()
        info = module.module_info
        assert info["name"] == "OpenClaw FIPS Cryptographic Module"
        assert info["fips_standard"] == "FIPS 140-3"
        assert info["iso_standard"] == "ISO/IEC 19790:2012"
        assert info["security_level"] == 1

    def test_is_usable_property(self):
        module = FIPSCryptoModule()
        assert not module.is_usable
        module.initialize()
        assert module.is_usable
        module.shutdown()
        assert not module.is_usable


class TestModuleIntegrity:
    def test_integrity_check_runs_on_init(self):
        """Software integrity verification runs during initialization (FIPS 140-3)."""
        from openclaw_fips.audit import AuditCategory

        module = FIPSCryptoModule()
        module.initialize()
        integrity_entries = module.audit_log.get_entries(
            category=AuditCategory.INTEGRITY_CHECK
        )
        assert len(integrity_entries) >= 1
        assert "PASSED" in integrity_entries[0].event
        module.shutdown()


class TestModulePeriodicSelfTests:
    def test_periodic_self_tests(self):
        """FIPS 140-3 requires periodic re-execution of self-tests."""
        module = FIPSCryptoModule()
        module.initialize()
        # Should not raise
        module.run_periodic_self_tests()
        assert module.is_operational
        module.shutdown()


class TestModuleAESOperations:
    @pytest.fixture
    def module(self):
        m = FIPSCryptoModule()
        m.initialize()
        yield m
        if m.state is ModuleState.OPERATIONAL:
            m.shutdown()

    def test_aes_gcm_roundtrip(self, module):
        key = module.generate_aes_key(256)
        plaintext = b"FIPS module test data"
        iv, ct = module.aes_gcm_encrypt(key, plaintext)
        result = module.aes_gcm_decrypt(key, iv, ct)
        assert result == plaintext

    def test_aes_cbc_roundtrip(self, module):
        key = module.generate_aes_key(256)
        plaintext = b"CBC mode test data"
        iv, ct = module.aes_cbc_encrypt(key, plaintext)
        result = module.aes_cbc_decrypt(key, iv, ct)
        assert result == plaintext


class TestModuleHashOperations:
    @pytest.fixture
    def module(self):
        m = FIPSCryptoModule()
        m.initialize()
        yield m
        if m.state is ModuleState.OPERATIONAL:
            m.shutdown()

    def test_sha256(self, module):
        digest = module.hash(HashAlgorithm.SHA_256, b"test")
        assert len(digest) == 32

    def test_sha3_256(self, module):
        """FIPS 202 SHA-3 hash support."""
        digest = module.hash(HashAlgorithm.SHA3_256, b"test")
        assert len(digest) == 32

    def test_sha3_384(self, module):
        digest = module.hash(HashAlgorithm.SHA3_384, b"test")
        assert len(digest) == 48

    def test_sha3_512(self, module):
        digest = module.hash(HashAlgorithm.SHA3_512, b"test")
        assert len(digest) == 64

    def test_hmac_roundtrip(self, module):
        key = module.generate_hmac_key()
        data = b"message"
        tag = module.hmac_sign(HashAlgorithm.SHA_256, key, data)
        module.hmac_verify(HashAlgorithm.SHA_256, key, data, tag)


class TestModuleAsymmetricOperations:
    @pytest.fixture
    def module(self):
        m = FIPSCryptoModule()
        m.initialize()
        yield m
        if m.state is ModuleState.OPERATIONAL:
            m.shutdown()

    def test_rsa_sign_verify(self, module):
        key = module.generate_rsa_key(2048)
        data = b"RSA test"
        sig = module.rsa_sign(key, data)
        module.rsa_verify(key.public_key(), sig, data)

    def test_rsa_encrypt_decrypt(self, module):
        key = module.generate_rsa_key(2048)
        plaintext = b"RSA encryption test"
        ct = module.rsa_encrypt(key.public_key(), plaintext)
        result = module.rsa_decrypt(key, ct)
        assert result == plaintext

    def test_ecdsa_sign_verify(self, module):
        key = module.generate_ecdsa_key("P-256")
        data = b"ECDSA test"
        sig = module.ecdsa_sign(key, data)
        module.ecdsa_verify(key.public_key(), sig, data)

    def test_ecdsa_p521(self, module):
        """FIPS 186-5 P-521 curve support."""
        key = module.generate_ecdsa_key("P-521")
        data = b"P-521 ECDSA test"
        sig = module.ecdsa_sign(key, data)
        module.ecdsa_verify(key.public_key(), sig, data)

    def test_eddsa_ed25519_sign_verify(self, module):
        """FIPS 186-5 EdDSA Ed25519 support."""
        key = module.generate_eddsa_key("Ed25519")
        data = b"EdDSA test data"
        sig = module.eddsa_sign(key, data)
        module.eddsa_verify(key.public_key(), sig, data)

    def test_eddsa_ed448_sign_verify(self, module):
        """FIPS 186-5 EdDSA Ed448 support."""
        key = module.generate_eddsa_key("Ed448")
        data = b"EdDSA Ed448 test data"
        sig = module.eddsa_sign(key, data)
        module.eddsa_verify(key.public_key(), sig, data)

    def test_ecdh_key_agreement(self, module):
        alice = module.generate_ecdh_key("P-256")
        bob = module.generate_ecdh_key("P-256")
        key_a = module.ecdh_derive_shared_key(alice, bob.public_key())
        key_b = module.ecdh_derive_shared_key(bob, alice.public_key())
        assert key_a == key_b


class TestModuleKDFOperations:
    @pytest.fixture
    def module(self):
        m = FIPSCryptoModule()
        m.initialize()
        yield m
        if m.state is ModuleState.OPERATIONAL:
            m.shutdown()

    def test_pbkdf2(self, module):
        salt, key = module.pbkdf2_derive(b"password")
        assert len(key) == 32
        assert len(salt) == 16

    def test_hkdf(self, module):
        import os
        ikm = os.urandom(32)
        key = module.hkdf_derive(ikm)
        assert len(key) == 32

    def test_kbkdf(self, module):
        """SP 800-108 KBKDF support."""
        import os
        key_material = os.urandom(32)
        derived = module.kbkdf_derive(
            key_material=key_material,
            label=b"test-label",
            context=b"test-context",
        )
        assert len(derived) == 32


class TestModuleAuditLog:
    def test_audit_log_populated_on_init(self):
        module = FIPSCryptoModule()
        module.initialize()
        assert module.audit_log.count > 0

    def test_audit_chain_integrity(self):
        module = FIPSCryptoModule()
        module.initialize()
        key = module.generate_aes_key()
        module.aes_gcm_encrypt(key, b"data")
        assert module.audit_log.verify_chain()
        module.shutdown()

    def test_audit_captures_operations(self):
        from openclaw_fips.audit import AuditCategory

        module = FIPSCryptoModule()
        module.initialize()
        key = module.generate_aes_key()
        module.aes_gcm_encrypt(key, b"test")
        entries = module.audit_log.get_entries(category=AuditCategory.CRYPTO_OPERATION)
        assert len(entries) >= 1
        module.shutdown()
