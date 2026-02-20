"""
OpenClaw FIPS 140-3 Compliant Cryptographic Module.

A FIPS 140-3 Level 1 compliant cryptographic module designed for integration
with the OpenClaw AI agent framework. Provides approved cryptographic
algorithms, key management, self-tests, and audit logging per NIST standards
and ISO/IEC 19790:2012.

Module Boundary:
    This software module constitutes the cryptographic boundary as defined by
    FIPS 140-3 / ISO 19790 Section 7.1. All cryptographic operations, key
    management, and security functions are contained within this package.

Approved Algorithms:
    - AES (128/256-bit) in GCM and CBC modes
    - SHA-256, SHA-384, SHA-512 (FIPS 180-4)
    - SHA3-256, SHA3-384, SHA3-512 (FIPS 202)
    - HMAC-SHA-256, HMAC-SHA-384, HMAC-SHA-512, HMAC-SHA3-256
    - RSA (2048/3072/4096-bit) with PSS and OAEP padding (FIPS 186-5)
    - ECDSA with P-256, P-384, P-521 curves (FIPS 186-5)
    - EdDSA with Ed25519, Ed448 (FIPS 186-5)
    - ECDH with P-256, P-384, P-521 curves
    - PBKDF2-HMAC-SHA-256
    - HKDF-SHA-256
    - KBKDF-HMAC-SHA-256 (SP 800-108)

FIPS 140-3 Security Level: 1 (Software Module)
"""

from openclaw_fips.module import FIPSCryptoModule

__version__ = "2.0.0"
__fips_module_name__ = "OpenClaw FIPS Cryptographic Module"
__fips_module_version__ = "2.0.0"
__fips_standard__ = "FIPS 140-3"
__fips_security_level__ = 1

__all__ = ["FIPSCryptoModule"]
