"""Tests for FIPS 140-3 key management (SSP lifecycle)."""

import pytest

from openclaw_fips.key_management import (
    KeyState,
    KeyStore,
    KeyType,
    _zeroize_bytes,
    generate_hmac_key,
    generate_symmetric_key,
)
from openclaw_fips.errors import KeyManagementError, ZeroizationError


class TestKeyGeneration:
    def test_generate_aes_128(self):
        key = generate_symmetric_key(128)
        assert len(key) == 16

    def test_generate_aes_256(self):
        key = generate_symmetric_key(256)
        assert len(key) == 32

    def test_unapproved_key_size(self):
        with pytest.raises(KeyManagementError):
            generate_symmetric_key(192)

    def test_generate_hmac_key(self):
        key = generate_hmac_key(32)
        assert len(key) == 32

    def test_hmac_key_minimum_length(self):
        with pytest.raises(KeyManagementError):
            generate_hmac_key(10)  # Below 14-byte minimum

    def test_keys_are_random(self):
        key_a = generate_symmetric_key(256)
        key_b = generate_symmetric_key(256)
        assert key_a != key_b


class TestZeroization:
    """SSP zeroization tests per FIPS 140-3 / ISO 19790 Section 7.8."""

    def test_zeroize_bytearray(self):
        data = bytearray(b"\xff" * 32)
        _zeroize_bytes(data)
        assert all(b == 0 for b in data)

    def test_zeroize_empty(self):
        data = bytearray()
        _zeroize_bytes(data)  # Should not raise

    def test_zeroize_rejects_bytes(self):
        with pytest.raises(ZeroizationError):
            _zeroize_bytes(b"immutable")  # type: ignore


class TestKeyStore:
    """SSP store tests per FIPS 140-3 / SP 800-140E."""

    @pytest.fixture
    def store(self):
        return KeyStore()

    def test_store_and_retrieve(self, store):
        key_material = generate_symmetric_key(256)
        store.store("key-1", key_material, KeyType.AES, "AES-256-GCM")
        retrieved = store.retrieve("key-1")
        assert retrieved == key_material

    def test_duplicate_key_id(self, store):
        store.store("key-1", b"\x00" * 32, KeyType.AES, "AES-256")
        with pytest.raises(KeyManagementError, match="already exists"):
            store.store("key-1", b"\x01" * 32, KeyType.AES, "AES-256")

    def test_retrieve_nonexistent(self, store):
        with pytest.raises(KeyManagementError, match="not found"):
            store.retrieve("nonexistent")

    def test_metadata(self, store):
        store.store("key-1", b"\x00" * 32, KeyType.AES, "AES-256-GCM")
        meta = store.get_metadata("key-1")
        assert meta.key_id == "key-1"
        assert meta.key_type is KeyType.AES
        assert meta.algorithm == "AES-256-GCM"
        assert meta.size_bits == 256
        assert meta.state is KeyState.ACTIVE

    def test_usage_tracking(self, store):
        store.store("key-1", b"\x00" * 32, KeyType.AES, "AES-256")
        store.retrieve("key-1")
        store.retrieve("key-1")
        meta = store.get_metadata("key-1")
        assert meta.usage_count == 2
        assert meta.last_used_at is not None

    def test_suspend_key(self, store):
        store.store("key-1", b"\x00" * 32, KeyType.AES, "AES-256")
        store.suspend("key-1")
        with pytest.raises(KeyManagementError, match="not active"):
            store.retrieve("key-1")

    def test_destroy_key(self, store):
        store.store("key-1", b"\x00" * 32, KeyType.AES, "AES-256")
        store.destroy("key-1")
        meta = store.get_metadata("key-1")
        assert meta.state is KeyState.DESTROYED
        with pytest.raises(KeyManagementError, match="not found"):
            store.retrieve("key-1")

    def test_destroy_all(self, store):
        for i in range(5):
            store.store(f"key-{i}", b"\x00" * 32, KeyType.AES, "AES-256")
        assert store.count == 5
        store.destroy_all()
        assert store.count == 0

    def test_list_keys(self, store):
        store.store("k1", b"\x00" * 16, KeyType.AES, "AES-128")
        store.store("k2", b"\x00" * 32, KeyType.HMAC, "HMAC-SHA-256")
        keys = store.list_keys()
        assert len(keys) == 2
        assert {k.key_id for k in keys} == {"k1", "k2"}

    def test_eddsa_key_type(self, store):
        """EdDSA key type support."""
        store.store("ed-1", b"\x00" * 32, KeyType.EDDSA, "EdDSA-Ed25519")
        meta = store.get_metadata("ed-1")
        assert meta.key_type is KeyType.EDDSA
