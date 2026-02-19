"""
OpenClaw FIPS 140-2 Cryptographic Module — main entry point.

This is the primary interface for all cryptographic operations. It enforces
the FIPS 140-2 lifecycle:

    1. Power-on: Module starts in POWER_OFF state
    2. Self-test: Power-up KATs are executed automatically
    3. Operational: All crypto services become available
    4. Error: Any self-test failure or critical error inhibits all output
    5. Zeroization: All CSPs are destroyed on shutdown

Usage::

    module = FIPSCryptoModule()
    module.initialize()   # runs self-tests, transitions to OPERATIONAL

    # Symmetric encryption
    key = module.generate_aes_key(256)
    iv, ct = module.aes_gcm_encrypt(key, b"plaintext")
    pt = module.aes_gcm_decrypt(key, iv, ct)

    # Digital signatures
    private_key = module.generate_ecdsa_key("P-256")
    sig = module.ecdsa_sign(private_key, b"data")
    module.ecdsa_verify(private_key.public_key(), sig, b"data")

    module.shutdown()     # zeroizes all CSPs
"""

from __future__ import annotations

from typing import Optional

from cryptography.hazmat.primitives.asymmetric import ec, rsa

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
    hash_digest,
    hkdf_derive,
    hmac_sign,
    hmac_verify,
    pbkdf2_derive,
    rsa_decrypt,
    rsa_encrypt,
    rsa_generate_key,
    rsa_sign,
    rsa_verify,
    serialize_private_key,
    serialize_public_key,
)
from openclaw_fips.audit import AuditCategory, AuditLog, AuditSeverity
from openclaw_fips.constants import (
    FIPS_STANDARD,
    MODULE_NAME,
    MODULE_VERSION,
    SECURITY_LEVEL,
    HashAlgorithm,
    ModuleState,
)
from openclaw_fips.errors import FIPSError, ModuleNotOperational, SelfTestFailure
from openclaw_fips.key_management import (
    KeyStore,
    KeyType,
    generate_hmac_key,
    generate_symmetric_key,
)
from openclaw_fips.self_tests import (
    conditional_key_pair_test,
    run_power_up_self_tests,
)
from openclaw_fips.state import ModuleStateMachine


class FIPSCryptoModule:
    """
    FIPS 140-2 Level 1 cryptographic module for OpenClaw.

    This class constitutes the logical cryptographic boundary. All
    cryptographic operations must go through this interface, which
    enforces state checks, audit logging, and FIPS compliance.
    """

    def __init__(self) -> None:
        self._state_machine = ModuleStateMachine()
        self._audit = AuditLog()
        self._key_store = KeyStore()
        self._initialized = False
        self._audit.log(
            AuditCategory.MODULE_LIFECYCLE,
            AuditSeverity.INFO,
            "Module instantiated",
            {"module": MODULE_NAME, "version": MODULE_VERSION},
        )

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def state(self) -> ModuleState:
        """Current module state."""
        return self._state_machine.state

    @property
    def is_operational(self) -> bool:
        """Whether the module is ready to perform cryptographic operations."""
        return self._state_machine.is_operational

    @property
    def module_info(self) -> dict:
        """Module identification information."""
        return {
            "name": MODULE_NAME,
            "version": MODULE_VERSION,
            "fips_standard": FIPS_STANDARD,
            "security_level": SECURITY_LEVEL,
            "state": self._state_machine.state.value,
        }

    @property
    def audit_log(self) -> AuditLog:
        """Access to the audit log (read-only queries)."""
        return self._audit

    @property
    def key_store(self) -> KeyStore:
        """Access to the key store."""
        return self._key_store

    # ------------------------------------------------------------------
    # Lifecycle management
    # ------------------------------------------------------------------

    def initialize(self) -> None:
        """
        Initialize the module: run power-up self-tests and transition
        to the OPERATIONAL state.

        Raises:
            SelfTestFailure: If any KAT fails (module enters ERROR state).
            ValueError: If already initialized or in an invalid state.
        """
        self._state_machine.transition(ModuleState.SELF_TEST, "power-up self-tests")
        self._audit.log(
            AuditCategory.STATE_TRANSITION,
            AuditSeverity.INFO,
            f"State transition: POWER_OFF -> SELF_TEST",
        )

        try:
            results = run_power_up_self_tests()
            for r in results:
                self._audit.log(
                    AuditCategory.SELF_TEST,
                    AuditSeverity.INFO,
                    f"KAT passed: {r.name}",
                )
        except SelfTestFailure as exc:
            self._state_machine.transition(
                ModuleState.ERROR, f"Self-test failed: {exc.test_name}"
            )
            self._audit.log(
                AuditCategory.SELF_TEST,
                AuditSeverity.CRITICAL,
                f"KAT FAILED: {exc.test_name}",
                {"details": exc.details},
            )
            self._audit.log(
                AuditCategory.STATE_TRANSITION,
                AuditSeverity.CRITICAL,
                f"State transition: SELF_TEST -> ERROR",
                {"reason": str(exc)},
            )
            raise

        self._state_machine.transition(ModuleState.OPERATIONAL, "self-tests passed")
        self._initialized = True
        self._audit.log(
            AuditCategory.STATE_TRANSITION,
            AuditSeverity.INFO,
            "State transition: SELF_TEST -> OPERATIONAL",
        )
        self._audit.log(
            AuditCategory.MODULE_LIFECYCLE,
            AuditSeverity.INFO,
            "Module initialized and operational",
        )

    def shutdown(self) -> None:
        """
        Shut down the module: zeroize all CSPs and transition to ZEROIZED state.
        """
        self._audit.log(
            AuditCategory.MODULE_LIFECYCLE,
            AuditSeverity.INFO,
            "Module shutdown initiated",
        )
        self._key_store.destroy_all()
        self._audit.log(
            AuditCategory.KEY_LIFECYCLE,
            AuditSeverity.INFO,
            "All keys zeroized",
        )
        self._state_machine.transition(ModuleState.ZEROIZED, "shutdown")
        self._audit.log(
            AuditCategory.STATE_TRANSITION,
            AuditSeverity.INFO,
            f"State transition: * -> ZEROIZED",
        )
        self._initialized = False

    def reinitialize(self) -> None:
        """
        Re-run self-tests from the ERROR state to attempt recovery.
        """
        self._state_machine.transition(ModuleState.SELF_TEST, "re-initialization")
        self._audit.log(
            AuditCategory.STATE_TRANSITION,
            AuditSeverity.WARNING,
            "State transition: ERROR -> SELF_TEST (re-initialization)",
        )
        try:
            run_power_up_self_tests()
        except SelfTestFailure as exc:
            self._state_machine.transition(
                ModuleState.ERROR, f"Re-initialization failed: {exc.test_name}"
            )
            raise

        self._state_machine.transition(ModuleState.OPERATIONAL, "re-initialization passed")
        self._initialized = True
        self._audit.log(
            AuditCategory.STATE_TRANSITION,
            AuditSeverity.INFO,
            "State transition: SELF_TEST -> OPERATIONAL (re-initialized)",
        )

    def _require_operational(self) -> None:
        """Guard: raise if the module is not in OPERATIONAL state."""
        self._state_machine.require_operational()

    # ------------------------------------------------------------------
    # Symmetric key generation
    # ------------------------------------------------------------------

    def generate_aes_key(self, size_bits: int = 256) -> bytes:
        """Generate an AES key of the specified size (128 or 256 bits)."""
        self._require_operational()
        key = generate_symmetric_key(size_bits)
        self._audit.log(
            AuditCategory.KEY_LIFECYCLE,
            AuditSeverity.INFO,
            "AES key generated",
            {"size_bits": size_bits},
        )
        return key

    def generate_hmac_key(self, size_bytes: int = 32) -> bytes:
        """Generate an HMAC key of the specified size."""
        self._require_operational()
        key = generate_hmac_key(size_bytes)
        self._audit.log(
            AuditCategory.KEY_LIFECYCLE,
            AuditSeverity.INFO,
            "HMAC key generated",
            {"size_bytes": size_bytes},
        )
        return key

    # ------------------------------------------------------------------
    # AES-GCM
    # ------------------------------------------------------------------

    def aes_gcm_encrypt(
        self,
        key: bytes,
        plaintext: bytes,
        associated_data: Optional[bytes] = None,
    ) -> tuple[bytes, bytes]:
        """Encrypt with AES-GCM. Returns (iv, ciphertext_with_tag)."""
        self._require_operational()
        iv, ct = aes_gcm_encrypt(key, plaintext, associated_data)
        self._audit.log(
            AuditCategory.CRYPTO_OPERATION,
            AuditSeverity.INFO,
            "AES-GCM encrypt",
            {"plaintext_len": len(plaintext)},
        )
        return iv, ct

    def aes_gcm_decrypt(
        self,
        key: bytes,
        iv: bytes,
        ciphertext_with_tag: bytes,
        associated_data: Optional[bytes] = None,
    ) -> bytes:
        """Decrypt AES-GCM ciphertext."""
        self._require_operational()
        pt = aes_gcm_decrypt(key, iv, ciphertext_with_tag, associated_data)
        self._audit.log(
            AuditCategory.CRYPTO_OPERATION,
            AuditSeverity.INFO,
            "AES-GCM decrypt",
            {"ciphertext_len": len(ciphertext_with_tag)},
        )
        return pt

    # ------------------------------------------------------------------
    # AES-CBC
    # ------------------------------------------------------------------

    def aes_cbc_encrypt(self, key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
        """Encrypt with AES-CBC + PKCS7. Returns (iv, ciphertext)."""
        self._require_operational()
        iv, ct = aes_cbc_encrypt(key, plaintext)
        self._audit.log(
            AuditCategory.CRYPTO_OPERATION,
            AuditSeverity.INFO,
            "AES-CBC encrypt",
            {"plaintext_len": len(plaintext)},
        )
        return iv, ct

    def aes_cbc_decrypt(self, key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
        """Decrypt AES-CBC ciphertext."""
        self._require_operational()
        pt = aes_cbc_decrypt(key, iv, ciphertext)
        self._audit.log(
            AuditCategory.CRYPTO_OPERATION,
            AuditSeverity.INFO,
            "AES-CBC decrypt",
            {"ciphertext_len": len(ciphertext)},
        )
        return pt

    # ------------------------------------------------------------------
    # Hashing
    # ------------------------------------------------------------------

    def hash(self, algo: HashAlgorithm, data: bytes) -> bytes:
        """Compute a FIPS-approved hash digest."""
        self._require_operational()
        digest = hash_digest(algo, data)
        self._audit.log(
            AuditCategory.CRYPTO_OPERATION,
            AuditSeverity.INFO,
            f"Hash {algo.value}",
            {"input_len": len(data)},
        )
        return digest

    # ------------------------------------------------------------------
    # HMAC
    # ------------------------------------------------------------------

    def hmac_sign(self, algo: HashAlgorithm, key: bytes, data: bytes) -> bytes:
        """Compute an HMAC tag."""
        self._require_operational()
        tag = hmac_sign(algo, key, data)
        self._audit.log(
            AuditCategory.CRYPTO_OPERATION,
            AuditSeverity.INFO,
            f"HMAC-{algo.value} sign",
            {"data_len": len(data)},
        )
        return tag

    def hmac_verify(self, algo: HashAlgorithm, key: bytes, data: bytes, tag: bytes) -> None:
        """Verify an HMAC tag. Raises on mismatch."""
        self._require_operational()
        hmac_verify(algo, key, data, tag)
        self._audit.log(
            AuditCategory.CRYPTO_OPERATION,
            AuditSeverity.INFO,
            f"HMAC-{algo.value} verify (success)",
        )

    # ------------------------------------------------------------------
    # RSA
    # ------------------------------------------------------------------

    def generate_rsa_key(self, key_size: int = 3072) -> rsa.RSAPrivateKey:
        """Generate an RSA key pair with pairwise consistency test."""
        self._require_operational()
        private_key = rsa_generate_key(key_size)
        # FIPS 140-2 Section 4.9.2: pairwise consistency test
        conditional_key_pair_test(private_key)
        self._audit.log(
            AuditCategory.KEY_LIFECYCLE,
            AuditSeverity.INFO,
            "RSA key pair generated (pairwise test passed)",
            {"key_size": key_size},
        )
        return private_key

    def rsa_sign(self, private_key: rsa.RSAPrivateKey, data: bytes, algo: HashAlgorithm = HashAlgorithm.SHA_256) -> bytes:
        """Sign data with RSA-PSS."""
        self._require_operational()
        sig = rsa_sign(private_key, data, algo)
        self._audit.log(
            AuditCategory.CRYPTO_OPERATION,
            AuditSeverity.INFO,
            "RSA-PSS sign",
            {"data_len": len(data), "hash": algo.value},
        )
        return sig

    def rsa_verify(
        self,
        public_key: rsa.RSAPublicKey,
        signature: bytes,
        data: bytes,
        algo: HashAlgorithm = HashAlgorithm.SHA_256,
    ) -> None:
        """Verify an RSA-PSS signature. Raises on failure."""
        self._require_operational()
        rsa_verify(public_key, signature, data, algo)
        self._audit.log(
            AuditCategory.CRYPTO_OPERATION,
            AuditSeverity.INFO,
            "RSA-PSS verify (success)",
        )

    def rsa_encrypt(self, public_key: rsa.RSAPublicKey, plaintext: bytes, algo: HashAlgorithm = HashAlgorithm.SHA_256) -> bytes:
        """Encrypt with RSA-OAEP."""
        self._require_operational()
        ct = rsa_encrypt(public_key, plaintext, algo)
        self._audit.log(
            AuditCategory.CRYPTO_OPERATION,
            AuditSeverity.INFO,
            "RSA-OAEP encrypt",
            {"plaintext_len": len(plaintext)},
        )
        return ct

    def rsa_decrypt(self, private_key: rsa.RSAPrivateKey, ciphertext: bytes, algo: HashAlgorithm = HashAlgorithm.SHA_256) -> bytes:
        """Decrypt RSA-OAEP ciphertext."""
        self._require_operational()
        pt = rsa_decrypt(private_key, ciphertext, algo)
        self._audit.log(
            AuditCategory.CRYPTO_OPERATION,
            AuditSeverity.INFO,
            "RSA-OAEP decrypt",
            {"ciphertext_len": len(ciphertext)},
        )
        return pt

    # ------------------------------------------------------------------
    # ECDSA
    # ------------------------------------------------------------------

    def generate_ecdsa_key(self, curve_name: str = "P-256") -> ec.EllipticCurvePrivateKey:
        """Generate an ECDSA key pair with pairwise consistency test."""
        self._require_operational()
        private_key = ecdsa_generate_key(curve_name)
        conditional_key_pair_test(private_key)
        self._audit.log(
            AuditCategory.KEY_LIFECYCLE,
            AuditSeverity.INFO,
            "ECDSA key pair generated (pairwise test passed)",
            {"curve": curve_name},
        )
        return private_key

    def ecdsa_sign(self, private_key: ec.EllipticCurvePrivateKey, data: bytes, algo: HashAlgorithm = HashAlgorithm.SHA_256) -> bytes:
        """Sign data with ECDSA."""
        self._require_operational()
        sig = ecdsa_sign(private_key, data, algo)
        self._audit.log(
            AuditCategory.CRYPTO_OPERATION,
            AuditSeverity.INFO,
            "ECDSA sign",
            {"data_len": len(data), "hash": algo.value},
        )
        return sig

    def ecdsa_verify(
        self,
        public_key: ec.EllipticCurvePublicKey,
        signature: bytes,
        data: bytes,
        algo: HashAlgorithm = HashAlgorithm.SHA_256,
    ) -> None:
        """Verify an ECDSA signature. Raises on failure."""
        self._require_operational()
        ecdsa_verify(public_key, signature, data, algo)
        self._audit.log(
            AuditCategory.CRYPTO_OPERATION,
            AuditSeverity.INFO,
            "ECDSA verify (success)",
        )

    # ------------------------------------------------------------------
    # ECDH key agreement
    # ------------------------------------------------------------------

    def generate_ecdh_key(self, curve_name: str = "P-256") -> ec.EllipticCurvePrivateKey:
        """Generate an ECDH key pair."""
        self._require_operational()
        key = ecdh_generate_key(curve_name)
        self._audit.log(
            AuditCategory.KEY_LIFECYCLE,
            AuditSeverity.INFO,
            "ECDH key pair generated",
            {"curve": curve_name},
        )
        return key

    def ecdh_derive_shared_key(
        self,
        private_key: ec.EllipticCurvePrivateKey,
        peer_public_key: ec.EllipticCurvePublicKey,
        key_length: int = 32,
        info: bytes = b"openclaw-fips-ecdh",
    ) -> bytes:
        """Perform ECDH key agreement and derive a symmetric key via HKDF."""
        self._require_operational()
        derived = ecdh_derive_shared_key(private_key, peer_public_key, key_length, info)
        self._audit.log(
            AuditCategory.CRYPTO_OPERATION,
            AuditSeverity.INFO,
            "ECDH key agreement + HKDF derivation",
            {"key_length": key_length},
        )
        return derived

    # ------------------------------------------------------------------
    # Key derivation
    # ------------------------------------------------------------------

    def pbkdf2_derive(
        self,
        password: bytes,
        salt: Optional[bytes] = None,
        iterations: int = 600_000,
        key_length: int = 32,
    ) -> tuple[bytes, bytes]:
        """Derive a key from a password using PBKDF2-HMAC-SHA-256."""
        self._require_operational()
        salt_out, key = pbkdf2_derive(password, salt, iterations, key_length)
        self._audit.log(
            AuditCategory.CRYPTO_OPERATION,
            AuditSeverity.INFO,
            "PBKDF2 key derivation",
            {"iterations": iterations, "key_length": key_length},
        )
        return salt_out, key

    def hkdf_derive(
        self,
        input_key_material: bytes,
        key_length: int = 32,
        salt: Optional[bytes] = None,
        info: bytes = b"openclaw-fips",
    ) -> bytes:
        """Derive a key using HKDF-SHA-256."""
        self._require_operational()
        key = hkdf_derive(input_key_material, key_length, salt, info)
        self._audit.log(
            AuditCategory.CRYPTO_OPERATION,
            AuditSeverity.INFO,
            "HKDF key derivation",
            {"key_length": key_length},
        )
        return key

    # ------------------------------------------------------------------
    # Key serialization
    # ------------------------------------------------------------------

    def export_public_key(self, key) -> bytes:
        """Serialize a public key to PEM format."""
        self._require_operational()
        return serialize_public_key(key)

    def export_private_key(self, key, passphrase: Optional[bytes] = None) -> bytes:
        """Serialize a private key to PEM format (optionally encrypted)."""
        self._require_operational()
        pem = serialize_private_key(key, passphrase)
        self._audit.log(
            AuditCategory.KEY_LIFECYCLE,
            AuditSeverity.INFO,
            "Private key exported",
            {"encrypted": passphrase is not None},
        )
        return pem
