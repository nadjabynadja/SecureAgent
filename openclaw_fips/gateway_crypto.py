"""
OpenClaw Gateway cryptographic integration layer.

Provides FIPS 140-2 compliant cryptographic services tailored for
OpenClaw's gateway architecture:

  - **Message encryption**: End-to-end encryption for messages flowing
    through channels (WhatsApp, Telegram, Slack, etc.)
  - **Token management**: Secure generation and validation of
    authentication tokens for gateway WebSocket connections
  - **Session keys**: Per-channel session key derivation and rotation
  - **TLS certificate operations**: Key generation and CSR creation
    for gateway TLS endpoints
  - **Agent credential protection**: Encrypting stored API keys and
    credentials under ``~/.openclaw/``

All operations are routed through the ``FIPSCryptoModule`` to ensure
state enforcement, self-test gating, and audit logging.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import time
from dataclasses import dataclass
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from openclaw_fips.constants import HashAlgorithm
from openclaw_fips.module import FIPSCryptoModule


# ------------------------------------------------------------------
# Message encryption for OpenClaw channels
# ------------------------------------------------------------------

@dataclass
class EncryptedMessage:
    """An encrypted message envelope for channel transport."""
    iv: str           # base64-encoded IV
    ciphertext: str   # base64-encoded ciphertext + GCM tag
    channel: str      # channel identifier (e.g., "telegram", "slack")
    timestamp: float  # UTC timestamp
    key_id: str       # reference to the encryption key

    def to_dict(self) -> dict:
        return {
            "iv": self.iv,
            "ciphertext": self.ciphertext,
            "channel": self.channel,
            "timestamp": self.timestamp,
            "key_id": self.key_id,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @classmethod
    def from_json(cls, data: str) -> EncryptedMessage:
        d = json.loads(data)
        return cls(**d)


class GatewayCrypto:
    """
    FIPS-compliant cryptographic services for the OpenClaw gateway.

    Wraps the ``FIPSCryptoModule`` with gateway-specific operations
    for message encryption, token management, and credential protection.
    """

    def __init__(self, module: Optional[FIPSCryptoModule] = None) -> None:
        """
        Args:
            module: An initialized FIPSCryptoModule. If None, a new one
                   is created and initialized.
        """
        if module is None:
            module = FIPSCryptoModule()
            module.initialize()
        self._module = module
        self._channel_keys: dict[str, bytes] = {}

    @property
    def module(self) -> FIPSCryptoModule:
        return self._module

    # ------------------------------------------------------------------
    # Channel message encryption
    # ------------------------------------------------------------------

    def derive_channel_key(
        self,
        channel_id: str,
        master_key: bytes,
    ) -> bytes:
        """
        Derive a per-channel encryption key from the master key.

        Uses HKDF with the channel ID as context info, producing a
        unique AES-256 key for each channel.
        """
        key = self._module.hkdf_derive(
            input_key_material=master_key,
            key_length=32,
            info=f"openclaw-channel-{channel_id}".encode(),
        )
        self._channel_keys[channel_id] = key
        return key

    def encrypt_message(
        self,
        channel_id: str,
        plaintext: bytes,
        key: Optional[bytes] = None,
        key_id: str = "",
    ) -> EncryptedMessage:
        """
        Encrypt a message for transmission through an OpenClaw channel.

        Uses AES-256-GCM with the channel ID as additional authenticated
        data to bind the ciphertext to the intended channel.
        """
        if key is None:
            key = self._channel_keys.get(channel_id)
            if key is None:
                raise ValueError(
                    f"No key available for channel '{channel_id}'. "
                    "Call derive_channel_key() first or provide a key."
                )

        iv, ct = self._module.aes_gcm_encrypt(
            key=key,
            plaintext=plaintext,
            associated_data=channel_id.encode(),
        )

        return EncryptedMessage(
            iv=base64.b64encode(iv).decode(),
            ciphertext=base64.b64encode(ct).decode(),
            channel=channel_id,
            timestamp=time.time(),
            key_id=key_id,
        )

    def decrypt_message(
        self,
        envelope: EncryptedMessage,
        key: Optional[bytes] = None,
    ) -> bytes:
        """
        Decrypt a message received from an OpenClaw channel.

        Verifies the channel binding via GCM's AAD mechanism.
        """
        if key is None:
            key = self._channel_keys.get(envelope.channel)
            if key is None:
                raise ValueError(
                    f"No key available for channel '{envelope.channel}'"
                )

        iv = base64.b64decode(envelope.iv)
        ct = base64.b64decode(envelope.ciphertext)

        return self._module.aes_gcm_decrypt(
            key=key,
            iv=iv,
            ciphertext_with_tag=ct,
            associated_data=envelope.channel.encode(),
        )

    # ------------------------------------------------------------------
    # Authentication tokens
    # ------------------------------------------------------------------

    def generate_auth_token(self, token_length: int = 32) -> str:
        """
        Generate a cryptographically secure authentication token for
        gateway WebSocket connections.

        Returns a URL-safe base64-encoded token.
        """
        self._module._require_operational()
        raw = secrets.token_bytes(token_length)
        token = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        return token

    def create_signed_token(
        self,
        payload: dict,
        signing_key: ec.EllipticCurvePrivateKey,
    ) -> str:
        """
        Create a signed authentication token (lightweight JWT alternative).

        The token consists of a base64-encoded JSON payload and an ECDSA
        signature, separated by a period.
        """
        payload_bytes = json.dumps(payload, sort_keys=True).encode()
        payload_b64 = base64.urlsafe_b64encode(payload_bytes).decode()

        signature = self._module.ecdsa_sign(signing_key, payload_bytes)
        sig_b64 = base64.urlsafe_b64encode(signature).decode()

        return f"{payload_b64}.{sig_b64}"

    def verify_signed_token(
        self,
        token: str,
        verification_key: ec.EllipticCurvePublicKey,
    ) -> dict:
        """
        Verify and decode a signed token.

        Returns the decoded payload dict.
        Raises ``InvalidSignature`` if the token has been tampered with.
        """
        parts = token.split(".", 1)
        if len(parts) != 2:
            raise ValueError("Invalid token format")

        payload_b64, sig_b64 = parts
        payload_bytes = base64.urlsafe_b64decode(payload_b64 + "==")
        signature = base64.urlsafe_b64decode(sig_b64 + "==")

        self._module.ecdsa_verify(verification_key, signature, payload_bytes)
        return json.loads(payload_bytes)

    # ------------------------------------------------------------------
    # Credential protection
    # ------------------------------------------------------------------

    def encrypt_credential(
        self,
        credential: str,
        master_key: bytes,
    ) -> dict:
        """
        Encrypt an API key or credential for storage under ``~/.openclaw/``.

        Returns a dict suitable for JSON serialization containing the
        encrypted credential and the IV needed for decryption.
        """
        iv, ct = self._module.aes_gcm_encrypt(
            key=master_key,
            plaintext=credential.encode(),
            associated_data=b"openclaw-credential",
        )
        return {
            "iv": base64.b64encode(iv).decode(),
            "ciphertext": base64.b64encode(ct).decode(),
            "algorithm": "AES-256-GCM",
        }

    def decrypt_credential(
        self,
        encrypted: dict,
        master_key: bytes,
    ) -> str:
        """Decrypt a stored credential."""
        iv = base64.b64decode(encrypted["iv"])
        ct = base64.b64decode(encrypted["ciphertext"])

        plaintext = self._module.aes_gcm_decrypt(
            key=master_key,
            iv=iv,
            ciphertext_with_tag=ct,
            associated_data=b"openclaw-credential",
        )
        return plaintext.decode()

    # ------------------------------------------------------------------
    # TLS / certificate operations
    # ------------------------------------------------------------------

    def generate_gateway_tls_key(self, curve: str = "P-256") -> ec.EllipticCurvePrivateKey:
        """
        Generate an ECDSA key pair for the gateway TLS endpoint.

        Uses NIST P-256 by default (widely supported and FIPS-approved).
        """
        return self._module.generate_ecdsa_key(curve)

    def create_csr(
        self,
        private_key: ec.EllipticCurvePrivateKey,
        common_name: str = "openclaw-gateway",
        organization: str = "OpenClaw",
    ) -> bytes:
        """
        Create a Certificate Signing Request (CSR) for the gateway.

        Returns the CSR in PEM format.
        """
        self._module._require_operational()
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(
                x509.Name([
                    x509.NameAttribute(NameOID.COMMON_NAME, common_name),
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
                ])
            )
            .sign(private_key, hashes.SHA256())
        )
        return csr.public_bytes(serialization.Encoding.PEM)

    # ------------------------------------------------------------------
    # Session key management
    # ------------------------------------------------------------------

    def derive_session_key(
        self,
        master_key: bytes,
        session_id: str,
        peer_id: str,
    ) -> bytes:
        """
        Derive a unique session key for a specific peer interaction.

        Combines the session ID and peer ID as HKDF info to produce
        a key unique to this particular session-peer combination.
        """
        info = f"openclaw-session-{session_id}-{peer_id}".encode()
        return self._module.hkdf_derive(
            input_key_material=master_key,
            key_length=32,
            info=info,
        )

    def rotate_channel_key(
        self,
        channel_id: str,
        master_key: bytes,
        generation: int = 0,
    ) -> bytes:
        """
        Rotate the encryption key for a channel.

        Uses the generation counter in the HKDF info to derive a new
        key deterministically. The old key should be zeroized after
        re-encrypting any in-flight data.
        """
        key = self._module.hkdf_derive(
            input_key_material=master_key,
            key_length=32,
            info=f"openclaw-channel-{channel_id}-gen-{generation}".encode(),
        )
        self._channel_keys[channel_id] = key
        return key
