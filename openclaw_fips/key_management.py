"""
FIPS 140-2 key management (Section 4.7).

Handles the full lifecycle of Critical Security Parameters (CSPs):
  - Generation using approved RBG (random bit generator)
  - Secure in-memory storage with access control
  - Zeroization on destruction or error

Per FIPS 140-2, all CSPs must be generated within the module boundary
using an approved RBG, stored in protected form, and zeroized when
no longer needed.
"""

from __future__ import annotations

import ctypes
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from enum import Enum, unique
from typing import Optional

from openclaw_fips.constants import (
    APPROVED_AES_KEY_SIZES,
    MINIMUM_HMAC_KEY_LENGTH,
)
from openclaw_fips.errors import KeyManagementError, ZeroizationError


@unique
class KeyType(Enum):
    AES = "AES"
    HMAC = "HMAC"
    RSA = "RSA"
    ECDSA = "ECDSA"
    ECDH = "ECDH"
    DERIVED = "DERIVED"


@unique
class KeyState(Enum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    DEACTIVATED = "deactivated"
    DESTROYED = "destroyed"


@dataclass
class KeyMetadata:
    """Metadata for a managed cryptographic key."""
    key_id: str
    key_type: KeyType
    algorithm: str
    size_bits: int
    state: KeyState = KeyState.ACTIVE
    created_at: float = field(default_factory=time.time)
    last_used_at: Optional[float] = None
    usage_count: int = 0


def _zeroize_bytes(data: bytearray) -> None:
    """
    Overwrite a bytearray with zeros to destroy key material.

    Uses ctypes.memset for a non-optimizable write to ensure the compiler
    does not elide the zeroization.

    Raises:
        ZeroizationError: If the buffer cannot be verified as zeroed.
    """
    if not isinstance(data, bytearray):
        raise ZeroizationError("Can only zeroize mutable bytearray objects")
    length = len(data)
    if length == 0:
        return
    # Use ctypes for a write that cannot be optimized away
    ctypes.memset(
        (ctypes.c_char * length).from_buffer(data),
        0,
        length,
    )
    # Verify zeroization
    if any(b != 0 for b in data):
        raise ZeroizationError("Zeroization verification failed")


def generate_symmetric_key(size_bits: int = 256) -> bytes:
    """
    Generate a symmetric key using the approved RBG.

    Args:
        size_bits: Key size in bits (128 or 256 for AES).

    Returns:
        Random key bytes.

    Raises:
        KeyManagementError: If the size is not approved.
    """
    if size_bits not in APPROVED_AES_KEY_SIZES:
        raise KeyManagementError(
            f"Key size {size_bits} bits is not approved. "
            f"Approved sizes: {sorted(APPROVED_AES_KEY_SIZES)}"
        )
    return secrets.token_bytes(size_bits // 8)


def generate_hmac_key(size_bytes: int = 32) -> bytes:
    """
    Generate an HMAC key using the approved RBG.

    Args:
        size_bytes: Key size in bytes (minimum 14 bytes / 112 bits).

    Returns:
        Random key bytes.
    """
    if size_bytes < MINIMUM_HMAC_KEY_LENGTH:
        raise KeyManagementError(
            f"HMAC key must be >= {MINIMUM_HMAC_KEY_LENGTH} bytes (112 bits), "
            f"got {size_bytes} bytes"
        )
    return secrets.token_bytes(size_bytes)


class KeyStore:
    """
    Secure in-memory key store for Critical Security Parameters.

    Keys are stored as mutable ``bytearray`` objects so they can be
    reliably zeroized on destruction. Access is serialized with a lock.
    """

    def __init__(self) -> None:
        self._keys: dict[str, bytearray] = {}
        self._metadata: dict[str, KeyMetadata] = {}
        self._lock = threading.Lock()

    def store(
        self,
        key_id: str,
        key_material: bytes,
        key_type: KeyType,
        algorithm: str,
    ) -> KeyMetadata:
        """
        Store key material in the key store.

        The raw bytes are copied into a mutable bytearray for later
        zeroization. The original ``bytes`` object should be discarded
        by the caller.
        """
        with self._lock:
            if key_id in self._keys:
                raise KeyManagementError(f"Key ID '{key_id}' already exists")
            buf = bytearray(key_material)
            meta = KeyMetadata(
                key_id=key_id,
                key_type=key_type,
                algorithm=algorithm,
                size_bits=len(key_material) * 8,
            )
            self._keys[key_id] = buf
            self._metadata[key_id] = meta
            return meta

    def retrieve(self, key_id: str) -> bytes:
        """
        Retrieve key material by ID.

        Returns an immutable copy. The internal bytearray remains under
        the store's control for zeroization.

        Raises:
            KeyManagementError: If the key does not exist or is not active.
        """
        with self._lock:
            if key_id not in self._keys:
                raise KeyManagementError(f"Key ID '{key_id}' not found")
            meta = self._metadata[key_id]
            if meta.state is not KeyState.ACTIVE:
                raise KeyManagementError(
                    f"Key '{key_id}' is in state '{meta.state.value}', not active"
                )
            meta.last_used_at = time.time()
            meta.usage_count += 1
            return bytes(self._keys[key_id])

    def get_metadata(self, key_id: str) -> KeyMetadata:
        """Get key metadata without accessing key material."""
        with self._lock:
            if key_id not in self._metadata:
                raise KeyManagementError(f"Key ID '{key_id}' not found")
            return self._metadata[key_id]

    def suspend(self, key_id: str) -> None:
        """Suspend a key (prevent further use without destroying it)."""
        with self._lock:
            if key_id not in self._metadata:
                raise KeyManagementError(f"Key ID '{key_id}' not found")
            self._metadata[key_id].state = KeyState.SUSPENDED

    def destroy(self, key_id: str) -> None:
        """
        Zeroize and remove a key from the store.

        Per FIPS 140-2 Section 4.7.6, all plaintext CSPs must be zeroized
        when they are no longer needed.
        """
        with self._lock:
            if key_id not in self._keys:
                raise KeyManagementError(f"Key ID '{key_id}' not found")
            buf = self._keys.pop(key_id)
            _zeroize_bytes(buf)
            self._metadata[key_id].state = KeyState.DESTROYED

    def destroy_all(self) -> None:
        """Zeroize and remove all keys. Called during module zeroization."""
        with self._lock:
            for key_id in list(self._keys.keys()):
                buf = self._keys.pop(key_id)
                _zeroize_bytes(buf)
                self._metadata[key_id].state = KeyState.DESTROYED

    def list_keys(self) -> list[KeyMetadata]:
        """List metadata for all keys (does not expose key material)."""
        with self._lock:
            return list(self._metadata.values())

    @property
    def count(self) -> int:
        with self._lock:
            return len(self._keys)
