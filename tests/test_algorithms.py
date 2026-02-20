"""Tests for FIPS 140-3 approved cryptographic algorithms."""

import os

import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag

from openclaw_fips.algorithms import (
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    ecdh_derive_shared_key,
    ecdh_generate_key,
    ecdsa_generate_key,
    ecdsa_sign,
    ecdsa_verify,
    eddsa_generate_key,
    eddsa_sign,
    eddsa_verify,
    hash_digest,
    hkdf_derive,
    hmac_sign,
    hmac_verify,
    kbkdf_derive,
    pbkdf2_derive,
    rsa_decrypt,
    rsa_encrypt,
    rsa_generate_key,
    rsa_sign,
    rsa_verify,
)
from openclaw_fips.constants import HashAlgorithm
from openclaw_fips.errors import DisallowedAlgorithm, InvalidKeySize


# ===================================================================
# AES-GCM
# ===================================================================

class TestAESGCM:
    def test_encrypt_decrypt_256(self):
        key = os.urandom(32)
        plaintext = b"Hello, OpenClaw FIPS module!"
        iv, ct = aes_gcm_encrypt(key, plaintext)
        assert len(iv) == 12
        result = aes_gcm_decrypt(key, iv, ct)
        assert result == plaintext

    def test_encrypt_decrypt_128(self):
        key = os.urandom(16)
        plaintext = b"AES-128-GCM test"
        iv, ct = aes_gcm_encrypt(key, plaintext)
        result = aes_gcm_decrypt(key, iv, ct)
        assert result == plaintext

    def test_aad_binding(self):
        key = os.urandom(32)
        plaintext = b"with AAD"
        aad = b"additional data"
        iv, ct = aes_gcm_encrypt(key, plaintext, aad)
        # Decrypt with correct AAD
        result = aes_gcm_decrypt(key, iv, ct, aad)
        assert result == plaintext
        # Decrypt with wrong AAD must fail
        with pytest.raises(InvalidTag):
            aes_gcm_decrypt(key, iv, ct, b"wrong aad")

    def test_tampered_ciphertext_fails(self):
        key = os.urandom(32)
        iv, ct = aes_gcm_encrypt(key, b"data")
        tampered = bytearray(ct)
        tampered[0] ^= 0xFF
        with pytest.raises(InvalidTag):
            aes_gcm_decrypt(key, iv, bytes(tampered))

    def test_invalid_key_size(self):
        with pytest.raises(InvalidKeySize):
            aes_gcm_encrypt(os.urandom(24), b"data")  # 192 bits not approved

    def test_invalid_iv_length(self):
        key = os.urandom(32)
        with pytest.raises(ValueError, match="GCM IV must be"):
            aes_gcm_decrypt(key, b"short", b"ct")


# ===================================================================
# AES-CBC
# ===================================================================

class TestAESCBC:
    def test_encrypt_decrypt_256(self):
        key = os.urandom(32)
        plaintext = b"AES-CBC test data that is longer than one block!"
        iv, ct = aes_cbc_encrypt(key, plaintext)
        assert len(iv) == 16
        result = aes_cbc_decrypt(key, iv, ct)
        assert result == plaintext

    def test_encrypt_decrypt_128(self):
        key = os.urandom(16)
        plaintext = b"short"
        iv, ct = aes_cbc_encrypt(key, plaintext)
        result = aes_cbc_decrypt(key, iv, ct)
        assert result == plaintext

    def test_invalid_key_size(self):
        with pytest.raises(InvalidKeySize):
            aes_cbc_encrypt(os.urandom(24), b"data")


# ===================================================================
# Hash functions (FIPS 180-4 + FIPS 202)
# ===================================================================

class TestHash:
    def test_sha256(self):
        digest = hash_digest(HashAlgorithm.SHA_256, b"abc")
        assert len(digest) == 32
        assert digest.hex().startswith("ba7816bf")

    def test_sha384(self):
        digest = hash_digest(HashAlgorithm.SHA_384, b"abc")
        assert len(digest) == 48

    def test_sha512(self):
        digest = hash_digest(HashAlgorithm.SHA_512, b"abc")
        assert len(digest) == 64

    def test_sha3_256(self):
        """FIPS 202 SHA3-256."""
        digest = hash_digest(HashAlgorithm.SHA3_256, b"abc")
        assert len(digest) == 32
        assert digest.hex().startswith("3a985da7")

    def test_sha3_384(self):
        """FIPS 202 SHA3-384."""
        digest = hash_digest(HashAlgorithm.SHA3_384, b"abc")
        assert len(digest) == 48

    def test_sha3_512(self):
        """FIPS 202 SHA3-512."""
        digest = hash_digest(HashAlgorithm.SHA3_512, b"abc")
        assert len(digest) == 64

    def test_deterministic(self):
        a = hash_digest(HashAlgorithm.SHA_256, b"test")
        b = hash_digest(HashAlgorithm.SHA_256, b"test")
        assert a == b

    def test_different_input_different_output(self):
        a = hash_digest(HashAlgorithm.SHA_256, b"a")
        b = hash_digest(HashAlgorithm.SHA_256, b"b")
        assert a != b


# ===================================================================
# HMAC
# ===================================================================

class TestHMAC:
    def test_sign_verify(self):
        key = os.urandom(32)
        data = b"message to authenticate"
        tag = hmac_sign(HashAlgorithm.SHA_256, key, data)
        # Should not raise
        hmac_verify(HashAlgorithm.SHA_256, key, data, tag)

    def test_wrong_data_fails_verify(self):
        key = os.urandom(32)
        tag = hmac_sign(HashAlgorithm.SHA_256, key, b"original")
        with pytest.raises(Exception):  # InvalidSignature
            hmac_verify(HashAlgorithm.SHA_256, key, b"tampered", tag)

    def test_minimum_key_length_enforced(self):
        short_key = os.urandom(13)  # Below 14-byte minimum
        with pytest.raises(InvalidKeySize):
            hmac_sign(HashAlgorithm.SHA_256, short_key, b"data")

    def test_sha384(self):
        key = os.urandom(32)
        tag = hmac_sign(HashAlgorithm.SHA_384, key, b"data")
        assert len(tag) == 48

    def test_sha512(self):
        key = os.urandom(32)
        tag = hmac_sign(HashAlgorithm.SHA_512, key, b"data")
        assert len(tag) == 64

    def test_sha3_256(self):
        """HMAC-SHA3-256 support."""
        key = os.urandom(32)
        tag = hmac_sign(HashAlgorithm.SHA3_256, key, b"data")
        assert len(tag) == 32


# ===================================================================
# RSA (FIPS 186-5)
# ===================================================================

class TestRSA:
    @pytest.fixture
    def rsa_key_2048(self):
        return rsa_generate_key(2048)

    def test_generate_approved_sizes(self):
        for size in (2048, 3072, 4096):
            key = rsa_generate_key(size)
            assert key.key_size == size

    def test_generate_unapproved_size(self):
        with pytest.raises(InvalidKeySize):
            rsa_generate_key(1024)  # Not FIPS-approved

    def test_sign_verify(self, rsa_key_2048):
        data = b"sign this message"
        sig = rsa_sign(rsa_key_2048, data)
        # Should not raise
        rsa_verify(rsa_key_2048.public_key(), sig, data)

    def test_sign_verify_sha384(self, rsa_key_2048):
        data = b"sha384 message"
        sig = rsa_sign(rsa_key_2048, data, HashAlgorithm.SHA_384)
        rsa_verify(rsa_key_2048.public_key(), sig, data, HashAlgorithm.SHA_384)

    def test_wrong_data_fails_verify(self, rsa_key_2048):
        sig = rsa_sign(rsa_key_2048, b"original")
        with pytest.raises(InvalidSignature):
            rsa_verify(rsa_key_2048.public_key(), sig, b"tampered")

    def test_encrypt_decrypt(self, rsa_key_2048):
        plaintext = b"secret data"
        ct = rsa_encrypt(rsa_key_2048.public_key(), plaintext)
        result = rsa_decrypt(rsa_key_2048, ct)
        assert result == plaintext


# ===================================================================
# ECDSA (FIPS 186-5)
# ===================================================================

class TestECDSA:
    def test_generate_p256(self):
        key = ecdsa_generate_key("P-256")
        assert key.curve.name == "secp256r1"

    def test_generate_p384(self):
        key = ecdsa_generate_key("P-384")
        assert key.curve.name == "secp384r1"

    def test_generate_p521(self):
        """FIPS 186-5 P-521 support."""
        key = ecdsa_generate_key("P-521")
        assert key.curve.name == "secp521r1"

    def test_unapproved_curve(self):
        with pytest.raises(DisallowedAlgorithm):
            ecdsa_generate_key("P-192")

    def test_sign_verify(self):
        key = ecdsa_generate_key("P-256")
        data = b"ECDSA test message"
        sig = ecdsa_sign(key, data)
        ecdsa_verify(key.public_key(), sig, data)

    def test_wrong_data_fails_verify(self):
        key = ecdsa_generate_key("P-256")
        sig = ecdsa_sign(key, b"original")
        with pytest.raises(InvalidSignature):
            ecdsa_verify(key.public_key(), sig, b"tampered")


# ===================================================================
# EdDSA (FIPS 186-5)
# ===================================================================

class TestEdDSA:
    def test_generate_ed25519(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = eddsa_generate_key("Ed25519")
        assert isinstance(key, Ed25519PrivateKey)

    def test_generate_ed448(self):
        from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
        key = eddsa_generate_key("Ed448")
        assert isinstance(key, Ed448PrivateKey)

    def test_unapproved_curve(self):
        with pytest.raises(DisallowedAlgorithm):
            eddsa_generate_key("Ed521")

    def test_ed25519_sign_verify(self):
        key = eddsa_generate_key("Ed25519")
        data = b"EdDSA Ed25519 test"
        sig = eddsa_sign(key, data)
        eddsa_verify(key.public_key(), sig, data)

    def test_ed448_sign_verify(self):
        key = eddsa_generate_key("Ed448")
        data = b"EdDSA Ed448 test"
        sig = eddsa_sign(key, data)
        eddsa_verify(key.public_key(), sig, data)

    def test_wrong_data_fails_verify(self):
        key = eddsa_generate_key("Ed25519")
        sig = eddsa_sign(key, b"original")
        with pytest.raises(Exception):
            eddsa_verify(key.public_key(), sig, b"tampered")


# ===================================================================
# ECDH
# ===================================================================

class TestECDH:
    def test_key_agreement(self):
        alice = ecdh_generate_key("P-256")
        bob = ecdh_generate_key("P-256")
        key_a = ecdh_derive_shared_key(alice, bob.public_key())
        key_b = ecdh_derive_shared_key(bob, alice.public_key())
        assert key_a == key_b
        assert len(key_a) == 32

    def test_different_peers_different_keys(self):
        alice = ecdh_generate_key("P-256")
        bob = ecdh_generate_key("P-256")
        charlie = ecdh_generate_key("P-256")
        key_ab = ecdh_derive_shared_key(alice, bob.public_key())
        key_ac = ecdh_derive_shared_key(alice, charlie.public_key())
        assert key_ab != key_ac

    def test_p521_key_agreement(self):
        """FIPS 186-5 P-521 ECDH support."""
        alice = ecdh_generate_key("P-521")
        bob = ecdh_generate_key("P-521")
        key_a = ecdh_derive_shared_key(alice, bob.public_key())
        key_b = ecdh_derive_shared_key(bob, alice.public_key())
        assert key_a == key_b


# ===================================================================
# KDFs (SP 800-132, SP 800-56C, SP 800-108)
# ===================================================================

class TestKDFs:
    def test_pbkdf2_derive(self):
        salt, key = pbkdf2_derive(b"password123")
        assert len(salt) == 16
        assert len(key) == 32

    def test_pbkdf2_deterministic_with_same_salt(self):
        salt = os.urandom(16)
        _, key_a = pbkdf2_derive(b"password", salt=salt)
        _, key_b = pbkdf2_derive(b"password", salt=salt)
        assert key_a == key_b

    def test_pbkdf2_different_passwords(self):
        salt = os.urandom(16)
        _, key_a = pbkdf2_derive(b"password1", salt=salt)
        _, key_b = pbkdf2_derive(b"password2", salt=salt)
        assert key_a != key_b

    def test_pbkdf2_minimum_iterations(self):
        with pytest.raises(ValueError, match="iterations"):
            pbkdf2_derive(b"password", iterations=1000)

    def test_hkdf_derive(self):
        ikm = os.urandom(32)
        key = hkdf_derive(ikm)
        assert len(key) == 32

    def test_hkdf_different_info(self):
        ikm = os.urandom(32)
        key_a = hkdf_derive(ikm, info=b"context-a")
        key_b = hkdf_derive(ikm, info=b"context-b")
        assert key_a != key_b

    def test_hkdf_minimum_length(self):
        with pytest.raises(ValueError, match="key length"):
            hkdf_derive(os.urandom(32), key_length=8)

    def test_kbkdf_derive(self):
        """SP 800-108 KBKDF-HMAC-SHA-256 support."""
        key_material = os.urandom(32)
        derived = kbkdf_derive(key_material, label=b"test", context=b"ctx")
        assert len(derived) == 32

    def test_kbkdf_different_labels(self):
        key_material = os.urandom(32)
        key_a = kbkdf_derive(key_material, label=b"label-a", context=b"ctx")
        key_b = kbkdf_derive(key_material, label=b"label-b", context=b"ctx")
        assert key_a != key_b

    def test_kbkdf_minimum_length(self):
        with pytest.raises(ValueError, match="key length"):
            kbkdf_derive(os.urandom(32), label=b"test", context=b"ctx", key_length=8)
