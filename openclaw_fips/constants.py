"""
FIPS 140-2 approved algorithm constants and module configuration.

Defines the set of NIST-approved cryptographic algorithms, key sizes,
and operational parameters permitted under FIPS 140-2.
"""

from enum import Enum, unique


# ---------------------------------------------------------------------------
# Module identification
# ---------------------------------------------------------------------------

MODULE_NAME = "OpenClaw FIPS Cryptographic Module"
MODULE_VERSION = "1.0.0"
FIPS_STANDARD = "FIPS 140-2"
SECURITY_LEVEL = 1  # Software-only module


# ---------------------------------------------------------------------------
# Approved symmetric algorithms (FIPS 197 / SP 800-38A/D)
# ---------------------------------------------------------------------------

@unique
class SymmetricAlgorithm(Enum):
    AES_128_GCM = "AES-128-GCM"
    AES_256_GCM = "AES-256-GCM"
    AES_128_CBC = "AES-128-CBC"
    AES_256_CBC = "AES-256-CBC"


APPROVED_AES_KEY_SIZES = frozenset({128, 256})  # bits
AES_GCM_IV_LENGTH = 12       # bytes (96 bits, per SP 800-38D)
AES_GCM_TAG_LENGTH = 16      # bytes (128 bits)
AES_CBC_BLOCK_SIZE = 16       # bytes (128 bits)


# ---------------------------------------------------------------------------
# Approved hash algorithms (FIPS 180-4)
# ---------------------------------------------------------------------------

@unique
class HashAlgorithm(Enum):
    SHA_256 = "SHA-256"
    SHA_384 = "SHA-384"
    SHA_512 = "SHA-512"


# ---------------------------------------------------------------------------
# Approved MAC algorithms (FIPS 198-1)
# ---------------------------------------------------------------------------

@unique
class MACAlgorithm(Enum):
    HMAC_SHA_256 = "HMAC-SHA-256"
    HMAC_SHA_384 = "HMAC-SHA-384"
    HMAC_SHA_512 = "HMAC-SHA-512"

MINIMUM_HMAC_KEY_LENGTH = 14  # bytes (112 bits, per SP 800-107)


# ---------------------------------------------------------------------------
# Approved asymmetric algorithms
# ---------------------------------------------------------------------------

@unique
class AsymmetricAlgorithm(Enum):
    # RSA (FIPS 186-4)
    RSA_2048 = "RSA-2048"
    RSA_3072 = "RSA-3072"
    RSA_4096 = "RSA-4096"
    # ECDSA (FIPS 186-4)
    ECDSA_P256 = "ECDSA-P-256"
    ECDSA_P384 = "ECDSA-P-384"


APPROVED_RSA_KEY_SIZES = frozenset({2048, 3072, 4096})  # bits
APPROVED_EC_CURVES = frozenset({"P-256", "P-384"})       # NIST curves
RSA_PUBLIC_EXPONENT = 65537


# ---------------------------------------------------------------------------
# Approved key derivation functions (SP 800-132, SP 800-56C)
# ---------------------------------------------------------------------------

@unique
class KDFAlgorithm(Enum):
    PBKDF2_HMAC_SHA256 = "PBKDF2-HMAC-SHA-256"
    HKDF_SHA256 = "HKDF-SHA-256"


PBKDF2_MINIMUM_ITERATIONS = 600_000  # per OWASP 2023 guidance
PBKDF2_SALT_LENGTH = 16              # bytes (128 bits)
HKDF_MINIMUM_KEY_LENGTH = 16         # bytes (128 bits)


# ---------------------------------------------------------------------------
# Approved key agreement (SP 800-56A)
# ---------------------------------------------------------------------------

@unique
class KeyAgreementAlgorithm(Enum):
    ECDH_P256 = "ECDH-P-256"
    ECDH_P384 = "ECDH-P-384"


# ---------------------------------------------------------------------------
# Module states (FIPS 140-2 Section 4.4)
# ---------------------------------------------------------------------------

@unique
class ModuleState(Enum):
    POWER_OFF = "power-off"
    SELF_TEST = "self-test"
    OPERATIONAL = "operational"
    ERROR = "error"
    ZEROIZED = "zeroized"


# ---------------------------------------------------------------------------
# Roles (FIPS 140-2 Section 4.3.1)
# ---------------------------------------------------------------------------

@unique
class ModuleRole(Enum):
    CRYPTO_OFFICER = "Crypto-Officer"
    USER = "User"


# ---------------------------------------------------------------------------
# Disallowed algorithms — explicitly rejected to prevent accidental use
# ---------------------------------------------------------------------------

DISALLOWED_ALGORITHMS = frozenset({
    "DES", "3DES", "RC4", "MD5", "SHA-1",
    "RSA-1024", "DSA-1024",
    "Blowfish", "Twofish", "CAST5",
})
