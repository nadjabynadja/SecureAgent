"""
OpenClaw FIPS 140-2 Compliant Cryptographic Module.

A FIPS 140-2 Level 1 compliant cryptographic module designed for integration
with the OpenClaw AI agent framework. Provides approved cryptographic
algorithms, key management, self-tests, and audit logging per NIST standards.

Module Boundary:
    This software module constitutes the cryptographic boundary as defined by
    FIPS 140-2 Section 4.1. All cryptographic operations, key management, and
    security functions are contained within this package.

Approved Algorithms:
    - AES (128/256-bit) in GCM and CBC modes
    - SHA-256, SHA-384, SHA-512
    - HMAC-SHA-256, HMAC-SHA-384, HMAC-SHA-512
    - RSA (2048/3072/4096-bit) with PSS and OAEP padding
    - ECDSA with P-256 and P-384 curves
    - ECDH with P-256 and P-384 curves
    - PBKDF2-HMAC-SHA-256
    - HKDF-SHA-256

FIPS 140-2 Security Level: 1 (Software Module)
"""

from openclaw_fips.module import FIPSCryptoModule

__version__ = "1.0.0"
__fips_module_name__ = "OpenClaw FIPS Cryptographic Module"
__fips_module_version__ = "1.0.0"
__fips_security_level__ = 1

__all__ = ["FIPSCryptoModule"]
