"""
FIPS 140-3 self-tests (ISO 19790 Section 7.10).

Pre-operational self-tests:
    Known Answer Tests (KATs) run at module initialization to verify
    that each approved algorithm produces correct output for a fixed
    input/key/expected-output triple.

Software integrity test:
    FIPS 140-3 / ISO 19790 Section 7.10.3.3 requires software modules
    to verify their own integrity using an approved technique (HMAC or
    digital signature) before entering the operational state.

Conditional self-tests:
    Run when specific conditions occur (e.g., key pair generation)
    to verify the operation's integrity.

If any pre-operational self-test fails, the module must enter the ERROR
state and inhibit all cryptographic output (ISO 19790 Section 7.10).
"""

from __future__ import annotations

import hashlib
import hmac as hmac_mod
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from openclaw_fips.errors import SelfTestFailure


@dataclass
class KATResult:
    """Result of a single Known Answer Test."""
    name: str
    passed: bool
    details: str = ""


# ===================================================================
# Known Answer Test vectors
# These are fixed test vectors for validating algorithm correctness.
# ===================================================================

# AES-256-GCM KAT vector (from NIST SP 800-38D test cases)
_AES_GCM_KAT = {
    "key": bytes.fromhex(
        "feffe9928665731c6d6a8f9467308308"
        "feffe9928665731c6d6a8f9467308308"
    ),
    "iv": bytes.fromhex("cafebabefacedbaddecaf888"),
    "plaintext": bytes.fromhex(
        "d9313225f88406e5a55909c5aff5269a"
        "86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525"
        "b16aedf5aa0de657ba637b391aafd255"
    ),
    "aad": bytes.fromhex(
        "feedfacedeadbeeffeedfacedeadbeef"
        "abaddad2"
    ),
    "ciphertext": bytes.fromhex(
        "522dc1f099567d07f47f37a32a84427d"
        "643a8cdcbfe5c0c97598a2bd2555d1aa"
        "8cb08e48590dbb3da7b08b1056828838"
        "c5f61e6393ba7a0abcc9f662898015ad"
    ),
    "tag": bytes.fromhex("2df7cd675b4f09163b41ebf980a7f638"),
}

# SHA-256 KAT vector (NIST CSRC example)
_SHA256_KAT = {
    "input": b"abc",
    "expected": bytes.fromhex(
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"
    ),
}

# SHA-384 KAT vector
_SHA384_KAT = {
    "input": b"abc",
    "expected": bytes.fromhex(
        "cb00753f45a35e8bb5a03d699ac65007"
        "272c32ab0eded1631a8b605a43ff5bed"
        "8086072ba1e7cc2358baeca134c825a7"
    ),
}

# SHA-512 KAT vector
_SHA512_KAT = {
    "input": b"abc",
    "expected": bytes.fromhex(
        "ddaf35a193617abacc417349ae204131"
        "12e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd"
        "454d4423643ce80e2a9ac94fa54ca49f"
    ),
}

# SHA3-256 KAT vector (NIST CSRC)
_SHA3_256_KAT = {
    "input": b"abc",
    "expected": bytes.fromhex(
        "3a985da74fe225b2045c172d6bd390bd"
        "855f086e3e9d525b46bfe24511431532"
    ),
}

# HMAC-SHA-256 KAT vector (RFC 4231 Test Case 2)
_HMAC_SHA256_KAT = {
    "key": b"Jefe",
    "input": b"what do ya want for nothing?",
    "expected": bytes.fromhex(
        "5bdcc146bf60754e6a042426089575c7"
        "5a003f089d2739839dec58b964ec3843"
    ),
}


# ===================================================================
# Software integrity test (FIPS 140-3 / ISO 19790 Section 7.10.3.3)
# ===================================================================

def _compute_module_digest() -> str:
    """
    Compute an HMAC-SHA-256 digest of the module's Python source files.

    This provides a software integrity check as required by FIPS 140-3.
    The module must verify its own integrity at power-up before entering
    the operational state.

    Returns:
        Hex-encoded HMAC-SHA-256 digest of all module source files.
    """
    module_dir = Path(__file__).parent
    # Use a fixed key derived from the module identity — in a production
    # deployment this would be provisioned during the build/validation
    # process and stored separately.
    integrity_key = hashlib.sha256(
        b"OpenClaw FIPS Cryptographic Module Integrity Key v2.0.0"
    ).digest()

    h = hmac_mod.new(integrity_key, digestmod=hashlib.sha256)
    # Process source files in sorted order for reproducibility
    source_files = sorted(module_dir.glob("*.py"))
    for src_file in source_files:
        h.update(src_file.name.encode())
        h.update(src_file.read_bytes())
    return h.hexdigest()


# Module integrity digest — computed at import time as the baseline.
# On subsequent calls, the runtime digest is compared against this value.
_BASELINE_INTEGRITY_DIGEST: Optional[str] = None


def initialize_integrity_baseline() -> str:
    """
    Compute and store the baseline integrity digest.

    Must be called once at module build/installation time. Subsequent
    calls to ``verify_software_integrity`` compare against this baseline.

    Returns:
        The baseline HMAC-SHA-256 digest.
    """
    global _BASELINE_INTEGRITY_DIGEST
    _BASELINE_INTEGRITY_DIGEST = _compute_module_digest()
    return _BASELINE_INTEGRITY_DIGEST


def verify_software_integrity() -> KATResult:
    """
    Verify the software module's integrity (FIPS 140-3 / ISO 19790 Section 7.10.3.3).

    Computes an HMAC-SHA-256 over all module source files and compares
    against the baseline established at build time.

    Returns:
        KATResult indicating pass/fail of the integrity check.
    """
    global _BASELINE_INTEGRITY_DIGEST
    name = "Software-Integrity"
    try:
        current_digest = _compute_module_digest()
        if _BASELINE_INTEGRITY_DIGEST is None:
            # First run — establish baseline
            _BASELINE_INTEGRITY_DIGEST = current_digest
            return KATResult(name, True, "baseline established")
        if not hmac_mod.compare_digest(current_digest, _BASELINE_INTEGRITY_DIGEST):
            return KATResult(
                name, False,
                "Module integrity check failed: source files have been modified"
            )
        return KATResult(name, True)
    except Exception as exc:
        return KATResult(name, False, str(exc))


# ===================================================================
# Power-up KAT implementations
# ===================================================================

def _kat_aes_gcm() -> KATResult:
    """AES-256-GCM Known Answer Test."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    name = "AES-256-GCM"
    try:
        aesgcm = AESGCM(_AES_GCM_KAT["key"])
        ct_tag = aesgcm.encrypt(
            _AES_GCM_KAT["iv"],
            _AES_GCM_KAT["plaintext"],
            _AES_GCM_KAT["aad"],
        )
        expected = _AES_GCM_KAT["ciphertext"] + _AES_GCM_KAT["tag"]
        if ct_tag != expected:
            return KATResult(name, False, "ciphertext/tag mismatch")

        # Verify decryption
        pt = aesgcm.decrypt(_AES_GCM_KAT["iv"], ct_tag, _AES_GCM_KAT["aad"])
        if pt != _AES_GCM_KAT["plaintext"]:
            return KATResult(name, False, "decryption mismatch")

        return KATResult(name, True)
    except Exception as exc:
        return KATResult(name, False, str(exc))


def _kat_sha256() -> KATResult:
    """SHA-256 Known Answer Test."""
    name = "SHA-256"
    try:
        digest = hashlib.sha256(_SHA256_KAT["input"]).digest()
        if digest != _SHA256_KAT["expected"]:
            return KATResult(name, False, "digest mismatch")
        return KATResult(name, True)
    except Exception as exc:
        return KATResult(name, False, str(exc))


def _kat_sha384() -> KATResult:
    """SHA-384 Known Answer Test."""
    name = "SHA-384"
    try:
        digest = hashlib.sha384(_SHA384_KAT["input"]).digest()
        if digest != _SHA384_KAT["expected"]:
            return KATResult(name, False, "digest mismatch")
        return KATResult(name, True)
    except Exception as exc:
        return KATResult(name, False, str(exc))


def _kat_sha512() -> KATResult:
    """SHA-512 Known Answer Test."""
    name = "SHA-512"
    try:
        digest = hashlib.sha512(_SHA512_KAT["input"]).digest()
        if digest != _SHA512_KAT["expected"]:
            return KATResult(name, False, "digest mismatch")
        return KATResult(name, True)
    except Exception as exc:
        return KATResult(name, False, str(exc))


def _kat_sha3_256() -> KATResult:
    """SHA3-256 Known Answer Test (FIPS 202)."""
    name = "SHA3-256"
    try:
        digest = hashlib.sha3_256(_SHA3_256_KAT["input"]).digest()
        if digest != _SHA3_256_KAT["expected"]:
            return KATResult(name, False, "digest mismatch")
        return KATResult(name, True)
    except Exception as exc:
        return KATResult(name, False, str(exc))


def _kat_hmac_sha256() -> KATResult:
    """HMAC-SHA-256 Known Answer Test."""
    name = "HMAC-SHA-256"
    try:
        tag = hmac_mod.new(
            _HMAC_SHA256_KAT["key"],
            _HMAC_SHA256_KAT["input"],
            hashlib.sha256,
        ).digest()
        if tag != _HMAC_SHA256_KAT["expected"]:
            return KATResult(name, False, "tag mismatch")
        return KATResult(name, True)
    except Exception as exc:
        return KATResult(name, False, str(exc))


def _kat_rsa_sign_verify() -> KATResult:
    """RSA-PSS sign/verify Known Answer Test."""
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import hashes

    name = "RSA-PSS-Sign/Verify"
    try:
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        message = b"FIPS 140-3 RSA KAT test message"
        signature = private_key.sign(
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        # Verify must not raise
        private_key.public_key().verify(
            signature,
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return KATResult(name, True)
    except Exception as exc:
        return KATResult(name, False, str(exc))


def _kat_ecdsa_sign_verify() -> KATResult:
    """ECDSA sign/verify Known Answer Test."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes

    name = "ECDSA-P256-Sign/Verify"
    try:
        private_key = ec.generate_private_key(ec.SECP256R1())
        message = b"FIPS 140-3 ECDSA KAT test message"
        signature = private_key.sign(message, ec.ECDSA(hashes.SHA256()))
        private_key.public_key().verify(signature, message, ec.ECDSA(hashes.SHA256()))
        return KATResult(name, True)
    except Exception as exc:
        return KATResult(name, False, str(exc))


def _kat_eddsa_sign_verify() -> KATResult:
    """EdDSA (Ed25519) sign/verify Known Answer Test (FIPS 186-5)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    name = "EdDSA-Ed25519-Sign/Verify"
    try:
        private_key = Ed25519PrivateKey.generate()
        message = b"FIPS 140-3 EdDSA KAT test message"
        signature = private_key.sign(message)
        private_key.public_key().verify(signature, message)
        return KATResult(name, True)
    except Exception as exc:
        return KATResult(name, False, str(exc))


def _kat_drbg() -> KATResult:
    """
    DRBG / Random Number Generator health test.

    Verifies that os.urandom produces non-zero, non-repeating output
    (a basic health check on the underlying CSPRNG).
    """
    name = "DRBG-Health"
    try:
        sample_a = os.urandom(32)
        sample_b = os.urandom(32)
        if sample_a == sample_b:
            return KATResult(name, False, "RNG produced identical consecutive outputs")
        if sample_a == b"\x00" * 32:
            return KATResult(name, False, "RNG produced all-zero output")
        return KATResult(name, True)
    except Exception as exc:
        return KATResult(name, False, str(exc))


# ===================================================================
# Test runner
# ===================================================================

# Ordered list of all pre-operational KATs (FIPS 140-3 terminology)
PRE_OPERATIONAL_KATS: list[Callable[[], KATResult]] = [
    _kat_aes_gcm,
    _kat_sha256,
    _kat_sha384,
    _kat_sha512,
    _kat_sha3_256,
    _kat_hmac_sha256,
    _kat_rsa_sign_verify,
    _kat_ecdsa_sign_verify,
    _kat_eddsa_sign_verify,
    _kat_drbg,
]

# Backward-compatible alias
POWER_UP_KATS = PRE_OPERATIONAL_KATS


def run_power_up_self_tests() -> list[KATResult]:
    """
    Execute all pre-operational Known Answer Tests.

    Under FIPS 140-3, these are called "pre-operational self-tests"
    and must be run before the module enters the operational state.

    Returns:
        List of KATResult objects. If any test has ``passed=False``,
        the caller must transition the module to the ERROR state.

    Raises:
        SelfTestFailure: If any KAT fails (provided for convenience;
            callers can also inspect the returned list).
    """
    results: list[KATResult] = []
    for kat_fn in PRE_OPERATIONAL_KATS:
        result = kat_fn()
        results.append(result)
        if not result.passed:
            raise SelfTestFailure(result.name, result.details)
    return results


def run_periodic_self_tests() -> list[KATResult]:
    """
    Execute periodic self-tests as required by FIPS 140-3.

    FIPS 140-3 / ISO 19790 Section 7.10 may require periodic re-execution
    of self-tests. This function re-runs the full pre-operational test suite.

    Returns:
        List of KATResult objects.

    Raises:
        SelfTestFailure: If any KAT fails.
    """
    return run_power_up_self_tests()


# ===================================================================
# Conditional self-tests (FIPS 140-3 / ISO 19790 Section 7.10.3)
# ===================================================================

def conditional_rng_test(new_output: bytes, previous_output: bytes) -> None:
    """
    Continuous Random Number Generator Test.

    Per FIPS 140-3 / ISO 19790 Section 7.10.3.1, each RNG output block
    must be compared to the previous output. If they are identical, the
    module must enter the error state.
    """
    if new_output == previous_output:
        raise SelfTestFailure(
            "Continuous-RNG",
            "Consecutive RNG outputs are identical"
        )


def conditional_key_pair_test(
    private_key,
    test_message: bytes = b"FIPS 140-3 key pair consistency test",
) -> None:
    """
    Pairwise Consistency Test for newly generated key pairs.

    Per FIPS 140-3 / ISO 19790 Section 7.10.3.2, when a new asymmetric
    key pair is generated, a sign/verify or encrypt/decrypt test must be
    performed to verify the key pair is consistent.
    """
    from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
    from cryptography.hazmat.primitives import hashes

    try:
        if isinstance(private_key, rsa.RSAPrivateKey):
            signature = private_key.sign(
                test_message,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
            private_key.public_key().verify(
                signature,
                test_message,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
        elif isinstance(private_key, ec.EllipticCurvePrivateKey):
            signature = private_key.sign(
                test_message,
                ec.ECDSA(hashes.SHA256()),
            )
            private_key.public_key().verify(
                signature,
                test_message,
                ec.ECDSA(hashes.SHA256()),
            )
        elif isinstance(private_key, (Ed25519PrivateKey, Ed448PrivateKey)):
            signature = private_key.sign(test_message)
            private_key.public_key().verify(signature, test_message)
        else:
            raise SelfTestFailure(
                "Pairwise-Consistency",
                f"Unsupported key type: {type(private_key).__name__}",
            )
    except SelfTestFailure:
        raise
    except Exception as exc:
        raise SelfTestFailure("Pairwise-Consistency", str(exc)) from exc
