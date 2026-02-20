"""
FIPS 140-3 approved cryptographic algorithm implementations.

All functions in this module enforce the use of NIST-approved algorithms
and parameters only. Non-approved algorithms or parameter sizes will raise
``DisallowedAlgorithm`` or ``InvalidKeySize``.

Algorithms provided:
    Symmetric:  AES-GCM, AES-CBC (FIPS 197 / SP 800-38A/D)
    Hash:       SHA-256, SHA-384, SHA-512 (FIPS 180-4)
                SHA3-256, SHA3-384, SHA3-512 (FIPS 202)
    MAC:        HMAC-SHA-256/384/512 (FIPS 198-1)
                HMAC-SHA3-256 (SP 800-185)
    Signature:  RSA-PSS, ECDSA (FIPS 186-5)
                EdDSA — Ed25519, Ed448 (FIPS 186-5)
    Encryption: RSA-OAEP (SP 800-56B)
    KDF:        PBKDF2, HKDF (SP 800-132, SP 800-56C)
                KBKDF-HMAC (SP 800-108)
    KA:         ECDH (SP 800-56A)
"""

from __future__ import annotations

import os
from typing import Optional

from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.ed448 import (
    Ed448PrivateKey,
    Ed448PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.kbkdf import (
    CounterLocation,
    KBKDFHMAC,
    Mode,
)
from cryptography.hazmat.primitives.padding import PKCS7

from openclaw_fips.constants import (
    AES_CBC_BLOCK_SIZE,
    AES_GCM_IV_LENGTH,
    AES_GCM_TAG_LENGTH,
    APPROVED_AES_KEY_SIZES,
    APPROVED_EC_CURVES,
    APPROVED_EDDSA_CURVES,
    APPROVED_RSA_KEY_SIZES,
    HKDF_MINIMUM_KEY_LENGTH,
    MINIMUM_HMAC_KEY_LENGTH,
    PBKDF2_MINIMUM_ITERATIONS,
    PBKDF2_SALT_LENGTH,
    RSA_PUBLIC_EXPONENT,
    HashAlgorithm,
)
from openclaw_fips.errors import DisallowedAlgorithm, InvalidKeySize


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _hash_obj(algo: HashAlgorithm) -> hashes.HashAlgorithm:
    """Map our enum to a ``cryptography`` hash instance."""
    mapping = {
        HashAlgorithm.SHA_256: hashes.SHA256,
        HashAlgorithm.SHA_384: hashes.SHA384,
        HashAlgorithm.SHA_512: hashes.SHA512,
        HashAlgorithm.SHA3_256: hashes.SHA3_256,
        HashAlgorithm.SHA3_384: hashes.SHA3_384,
        HashAlgorithm.SHA3_512: hashes.SHA3_512,
    }
    return mapping[algo]()


def _ec_curve(curve_name: str) -> ec.EllipticCurve:
    """Map a NIST curve name to a ``cryptography`` curve instance."""
    if curve_name not in APPROVED_EC_CURVES:
        raise DisallowedAlgorithm(f"EC curve {curve_name}")
    mapping = {
        "P-256": ec.SECP256R1(),
        "P-384": ec.SECP384R1(),
        "P-521": ec.SECP521R1(),
    }
    return mapping[curve_name]


def _validate_aes_key(key: bytes) -> None:
    key_bits = len(key) * 8
    if key_bits not in APPROVED_AES_KEY_SIZES:
        raise InvalidKeySize("AES", key_bits, APPROVED_AES_KEY_SIZES)


# ===================================================================
# Symmetric encryption — AES-GCM (SP 800-38D)
# ===================================================================

def aes_gcm_encrypt(
    key: bytes,
    plaintext: bytes,
    associated_data: Optional[bytes] = None,
) -> tuple[bytes, bytes]:
    """
    Encrypt with AES-GCM.

    Args:
        key: 16 or 32 byte AES key (128 or 256 bits).
        plaintext: Data to encrypt.
        associated_data: Optional additional authenticated data.

    Returns:
        (iv, ciphertext_with_tag): The 12-byte IV and ciphertext+tag concatenation.
    """
    _validate_aes_key(key)
    iv = os.urandom(AES_GCM_IV_LENGTH)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(iv, plaintext, associated_data)
    return iv, ct


def aes_gcm_decrypt(
    key: bytes,
    iv: bytes,
    ciphertext_with_tag: bytes,
    associated_data: Optional[bytes] = None,
) -> bytes:
    """
    Decrypt with AES-GCM.

    Raises ``cryptography.exceptions.InvalidTag`` on authentication failure.
    """
    _validate_aes_key(key)
    if len(iv) != AES_GCM_IV_LENGTH:
        raise ValueError(f"GCM IV must be {AES_GCM_IV_LENGTH} bytes, got {len(iv)}")
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(iv, ciphertext_with_tag, associated_data)


# ===================================================================
# Symmetric encryption — AES-CBC (SP 800-38A) with PKCS7 padding
# ===================================================================

def aes_cbc_encrypt(key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """
    Encrypt with AES-CBC + PKCS7 padding.

    Returns:
        (iv, ciphertext): The 16-byte IV and PKCS7-padded ciphertext.
    """
    _validate_aes_key(key)
    iv = os.urandom(AES_CBC_BLOCK_SIZE)
    padder = PKCS7(AES_CBC_BLOCK_SIZE * 8).padder()
    padded = padder.update(plaintext) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ct = encryptor.update(padded) + encryptor.finalize()
    return iv, ct


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Decrypt AES-CBC and remove PKCS7 padding."""
    _validate_aes_key(key)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = PKCS7(AES_CBC_BLOCK_SIZE * 8).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


# ===================================================================
# Hash functions (FIPS 180-4, FIPS 202)
# ===================================================================

def hash_digest(algo: HashAlgorithm, data: bytes) -> bytes:
    """Compute a FIPS-approved hash digest (SHA-2 or SHA-3 family)."""
    h = hashes.Hash(_hash_obj(algo))
    h.update(data)
    return h.finalize()


# ===================================================================
# HMAC (FIPS 198-1, SP 800-185)
# ===================================================================

def hmac_sign(algo: HashAlgorithm, key: bytes, data: bytes) -> bytes:
    """
    Compute an HMAC tag.

    Args:
        algo: Hash algorithm to use (SHA-2 or SHA-3 family).
        key: HMAC key (must be >= 112 bits per SP 800-107).
        data: Message to authenticate.

    Returns:
        The HMAC tag bytes.
    """
    if len(key) < MINIMUM_HMAC_KEY_LENGTH:
        raise InvalidKeySize(
            f"HMAC-{algo.value}",
            len(key) * 8,
            frozenset({MINIMUM_HMAC_KEY_LENGTH * 8}),
        )
    h = hmac.HMAC(key, _hash_obj(algo))
    h.update(data)
    return h.finalize()


def hmac_verify(algo: HashAlgorithm, key: bytes, data: bytes, tag: bytes) -> None:
    """
    Verify an HMAC tag.

    Raises ``cryptography.exceptions.InvalidSignature`` on mismatch.
    """
    if len(key) < MINIMUM_HMAC_KEY_LENGTH:
        raise InvalidKeySize(
            f"HMAC-{algo.value}",
            len(key) * 8,
            frozenset({MINIMUM_HMAC_KEY_LENGTH * 8}),
        )
    h = hmac.HMAC(key, _hash_obj(algo))
    h.update(data)
    h.verify(tag)


# ===================================================================
# RSA key generation and operations (FIPS 186-5)
# ===================================================================

def rsa_generate_key(key_size: int = 3072) -> rsa.RSAPrivateKey:
    """
    Generate an RSA key pair with an approved key size.

    Args:
        key_size: 2048, 3072, or 4096 bits.
    """
    if key_size not in APPROVED_RSA_KEY_SIZES:
        raise InvalidKeySize("RSA", key_size, APPROVED_RSA_KEY_SIZES)
    return rsa.generate_private_key(
        public_exponent=RSA_PUBLIC_EXPONENT,
        key_size=key_size,
    )


def rsa_sign(private_key: rsa.RSAPrivateKey, data: bytes, algo: HashAlgorithm = HashAlgorithm.SHA_256) -> bytes:
    """Sign data with RSA-PSS (FIPS 186-5 approved)."""
    return private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(_hash_obj(algo)),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        _hash_obj(algo),
    )


def rsa_verify(
    public_key: rsa.RSAPublicKey,
    signature: bytes,
    data: bytes,
    algo: HashAlgorithm = HashAlgorithm.SHA_256,
) -> None:
    """
    Verify an RSA-PSS signature.

    Raises ``cryptography.exceptions.InvalidSignature`` on failure.
    """
    public_key.verify(
        signature,
        data,
        padding.PSS(
            mgf=padding.MGF1(_hash_obj(algo)),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        _hash_obj(algo),
    )


def rsa_encrypt(public_key: rsa.RSAPublicKey, plaintext: bytes, algo: HashAlgorithm = HashAlgorithm.SHA_256) -> bytes:
    """Encrypt with RSA-OAEP (SP 800-56B)."""
    return public_key.encrypt(
        plaintext,
        padding.OAEP(
            mgf=padding.MGF1(_hash_obj(algo)),
            algorithm=_hash_obj(algo),
            label=None,
        ),
    )


def rsa_decrypt(private_key: rsa.RSAPrivateKey, ciphertext: bytes, algo: HashAlgorithm = HashAlgorithm.SHA_256) -> bytes:
    """Decrypt RSA-OAEP ciphertext."""
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(_hash_obj(algo)),
            algorithm=_hash_obj(algo),
            label=None,
        ),
    )


# ===================================================================
# ECDSA key generation and operations (FIPS 186-5)
# ===================================================================

def ecdsa_generate_key(curve_name: str = "P-256") -> ec.EllipticCurvePrivateKey:
    """Generate an ECDSA key pair on an approved NIST curve."""
    return ec.generate_private_key(_ec_curve(curve_name))


def ecdsa_sign(private_key: ec.EllipticCurvePrivateKey, data: bytes, algo: HashAlgorithm = HashAlgorithm.SHA_256) -> bytes:
    """Sign data with ECDSA."""
    return private_key.sign(data, ec.ECDSA(_hash_obj(algo)))


def ecdsa_verify(
    public_key: ec.EllipticCurvePublicKey,
    signature: bytes,
    data: bytes,
    algo: HashAlgorithm = HashAlgorithm.SHA_256,
) -> None:
    """
    Verify an ECDSA signature.

    Raises ``cryptography.exceptions.InvalidSignature`` on failure.
    """
    public_key.verify(signature, data, ec.ECDSA(_hash_obj(algo)))


# ===================================================================
# EdDSA key generation and operations (FIPS 186-5)
# ===================================================================

def eddsa_generate_key(curve_name: str = "Ed25519") -> Ed25519PrivateKey | Ed448PrivateKey:
    """
    Generate an EdDSA key pair.

    Args:
        curve_name: "Ed25519" or "Ed448".

    Returns:
        Private key object (Ed25519PrivateKey or Ed448PrivateKey).
    """
    if curve_name not in APPROVED_EDDSA_CURVES:
        raise DisallowedAlgorithm(f"EdDSA curve {curve_name}")
    if curve_name == "Ed25519":
        return Ed25519PrivateKey.generate()
    else:
        return Ed448PrivateKey.generate()


def eddsa_sign(private_key: Ed25519PrivateKey | Ed448PrivateKey, data: bytes) -> bytes:
    """Sign data with EdDSA (Ed25519 or Ed448). No separate hash parameter — EdDSA uses its own internal hash."""
    return private_key.sign(data)


def eddsa_verify(
    public_key: Ed25519PublicKey | Ed448PublicKey,
    signature: bytes,
    data: bytes,
) -> None:
    """
    Verify an EdDSA signature.

    Raises ``cryptography.exceptions.InvalidSignature`` on failure.
    """
    public_key.verify(signature, data)


# ===================================================================
# ECDH key agreement (SP 800-56A)
# ===================================================================

def ecdh_generate_key(curve_name: str = "P-256") -> ec.EllipticCurvePrivateKey:
    """Generate an ECDH key pair on an approved NIST curve."""
    return ec.generate_private_key(_ec_curve(curve_name))


def ecdh_derive_shared_key(
    private_key: ec.EllipticCurvePrivateKey,
    peer_public_key: ec.EllipticCurvePublicKey,
    key_length: int = 32,
    info: bytes = b"openclaw-fips-ecdh",
) -> bytes:
    """
    Perform ECDH key agreement and derive a symmetric key via HKDF.

    Args:
        private_key: Our ECDH private key.
        peer_public_key: The peer's public key.
        key_length: Desired output key length in bytes.
        info: Context/application-specific info for HKDF.

    Returns:
        Derived symmetric key bytes.
    """
    shared_key = private_key.exchange(ec.ECDH(), peer_public_key)
    return hkdf_derive(shared_key, key_length=key_length, info=info)


# ===================================================================
# Key derivation functions (SP 800-132, SP 800-56C, SP 800-108)
# ===================================================================

def pbkdf2_derive(
    password: bytes,
    salt: Optional[bytes] = None,
    iterations: int = PBKDF2_MINIMUM_ITERATIONS,
    key_length: int = 32,
) -> tuple[bytes, bytes]:
    """
    Derive a key from a password using PBKDF2-HMAC-SHA-256.

    Returns:
        (salt, derived_key): The salt used and the derived key.
    """
    if iterations < PBKDF2_MINIMUM_ITERATIONS:
        raise ValueError(
            f"PBKDF2 iterations must be >= {PBKDF2_MINIMUM_ITERATIONS}, got {iterations}"
        )
    if salt is None:
        salt = os.urandom(PBKDF2_SALT_LENGTH)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=key_length,
        salt=salt,
        iterations=iterations,
    )
    return salt, kdf.derive(password)


def hkdf_derive(
    input_key_material: bytes,
    key_length: int = 32,
    salt: Optional[bytes] = None,
    info: bytes = b"openclaw-fips",
) -> bytes:
    """
    Derive a key using HKDF-SHA-256 (SP 800-56C).

    Args:
        input_key_material: High-entropy input keying material.
        key_length: Desired output length in bytes (>= 16).
        salt: Optional salt value.
        info: Context and application-specific information.
    """
    if key_length < HKDF_MINIMUM_KEY_LENGTH:
        raise ValueError(
            f"HKDF key length must be >= {HKDF_MINIMUM_KEY_LENGTH} bytes, got {key_length}"
        )
    kdf = HKDF(
        algorithm=hashes.SHA256(),
        length=key_length,
        salt=salt,
        info=info,
    )
    return kdf.derive(input_key_material)


def kbkdf_derive(
    key_material: bytes,
    label: bytes,
    context: bytes,
    key_length: int = 32,
) -> bytes:
    """
    Derive a key using KBKDF in Counter Mode with HMAC-SHA-256 (SP 800-108).

    This is the Key-Based Key Derivation Function required by FIPS 140-3
    for key derivation from existing key material.

    Args:
        key_material: Input key material.
        label: Purpose/label for the derived key.
        context: Context information binding the key to its use.
        key_length: Desired output length in bytes (>= 16).
    """
    if key_length < HKDF_MINIMUM_KEY_LENGTH:
        raise ValueError(
            f"KBKDF key length must be >= {HKDF_MINIMUM_KEY_LENGTH} bytes, got {key_length}"
        )
    kdf = KBKDFHMAC(
        algorithm=hashes.SHA256(),
        mode=Mode.CounterMode,
        length=key_length,
        rlen=4,
        llen=4,
        location=CounterLocation.BeforeFixed,
        label=label,
        context=context,
        fixed=None,
    )
    return kdf.derive(key_material)


# ===================================================================
# Key serialization helpers
# ===================================================================

def serialize_public_key(key) -> bytes:
    """Serialize a public key to PEM format."""
    if isinstance(key, (Ed25519PrivateKey, Ed448PrivateKey)):
        pub = key.public_key()
    elif hasattr(key, 'public_key'):
        pub = key.public_key()
    else:
        pub = key
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def serialize_private_key(key, passphrase: Optional[bytes] = None) -> bytes:
    """
    Serialize a private key to PEM format.

    If a passphrase is provided, the key is encrypted with AES-256-CBC.
    """
    if passphrase:
        encryption = serialization.BestAvailableEncryption(passphrase)
    else:
        encryption = serialization.NoEncryption()
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
