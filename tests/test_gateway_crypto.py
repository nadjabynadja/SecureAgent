"""Tests for the OpenClaw gateway cryptographic integration."""

import json
import os

import pytest

from openclaw_fips.constants import ModuleState
from openclaw_fips.gateway_crypto import EncryptedMessage, GatewayCrypto
from openclaw_fips.module import FIPSCryptoModule


@pytest.fixture
def gateway():
    module = FIPSCryptoModule()
    module.initialize()
    gw = GatewayCrypto(module)
    yield gw
    if module.state is ModuleState.OPERATIONAL:
        module.shutdown()


@pytest.fixture
def master_key():
    return os.urandom(32)


class TestChannelEncryption:
    def test_encrypt_decrypt_message(self, gateway, master_key):
        channel = "telegram"
        gateway.derive_channel_key(channel, master_key)

        plaintext = b"Hello from OpenClaw agent!"
        envelope = gateway.encrypt_message(channel, plaintext)
        assert isinstance(envelope, EncryptedMessage)
        assert envelope.channel == channel

        result = gateway.decrypt_message(envelope)
        assert result == plaintext

    def test_different_channels_different_keys(self, gateway, master_key):
        gateway.derive_channel_key("telegram", master_key)
        gateway.derive_channel_key("slack", master_key)

        msg = b"test message"
        env_telegram = gateway.encrypt_message("telegram", msg)
        env_slack = gateway.encrypt_message("slack", msg)

        # Cross-channel decryption should fail (different keys + AAD)
        from cryptography.exceptions import InvalidTag
        with pytest.raises(InvalidTag):
            gateway.decrypt_message(
                EncryptedMessage(
                    iv=env_telegram.iv,
                    ciphertext=env_telegram.ciphertext,
                    channel="slack",  # Wrong channel
                    timestamp=env_telegram.timestamp,
                    key_id="",
                )
            )

    def test_envelope_serialization(self, gateway, master_key):
        gateway.derive_channel_key("discord", master_key)
        envelope = gateway.encrypt_message("discord", b"test")
        json_str = envelope.to_json()
        restored = EncryptedMessage.from_json(json_str)
        assert restored.channel == "discord"
        result = gateway.decrypt_message(restored)
        assert result == b"test"


class TestAuthTokens:
    def test_generate_auth_token(self, gateway):
        token = gateway.generate_auth_token()
        assert isinstance(token, str)
        assert len(token) > 20

    def test_tokens_are_unique(self, gateway):
        tokens = {gateway.generate_auth_token() for _ in range(100)}
        assert len(tokens) == 100

    def test_signed_token_roundtrip(self, gateway):
        key = gateway.module.generate_ecdsa_key("P-256")
        payload = {"user": "admin", "scope": "gateway", "exp": 1700000000}
        token = gateway.create_signed_token(payload, key)
        assert "." in token

        result = gateway.verify_signed_token(token, key.public_key())
        assert result["user"] == "admin"
        assert result["scope"] == "gateway"

    def test_tampered_token_rejected(self, gateway):
        key = gateway.module.generate_ecdsa_key("P-256")
        payload = {"user": "admin"}
        token = gateway.create_signed_token(payload, key)

        # Tamper with the payload
        parts = token.split(".")
        tampered = "x" + parts[0][1:] + "." + parts[1]

        from cryptography.exceptions import InvalidSignature
        with pytest.raises((InvalidSignature, Exception)):
            gateway.verify_signed_token(tampered, key.public_key())


class TestCredentialProtection:
    def test_encrypt_decrypt_credential(self, gateway, master_key):
        api_key = "sk-live-abc123def456"
        encrypted = gateway.encrypt_credential(api_key, master_key)
        assert "iv" in encrypted
        assert "ciphertext" in encrypted
        assert "algorithm" in encrypted

        result = gateway.decrypt_credential(encrypted, master_key)
        assert result == api_key

    def test_wrong_key_fails(self, gateway, master_key):
        encrypted = gateway.encrypt_credential("secret", master_key)
        wrong_key = os.urandom(32)
        from cryptography.exceptions import InvalidTag
        with pytest.raises(InvalidTag):
            gateway.decrypt_credential(encrypted, wrong_key)


class TestTLSOperations:
    def test_generate_tls_key(self, gateway):
        key = gateway.generate_gateway_tls_key()
        assert key.curve.name == "secp256r1"

    def test_create_csr(self, gateway):
        key = gateway.generate_gateway_tls_key()
        csr_pem = gateway.create_csr(key, common_name="test-gateway")
        assert b"BEGIN CERTIFICATE REQUEST" in csr_pem


class TestSessionKeys:
    def test_derive_session_key(self, gateway, master_key):
        key = gateway.derive_session_key(master_key, "session-1", "user-42")
        assert len(key) == 32

    def test_different_sessions_different_keys(self, gateway, master_key):
        key_a = gateway.derive_session_key(master_key, "session-1", "user-42")
        key_b = gateway.derive_session_key(master_key, "session-2", "user-42")
        assert key_a != key_b

    def test_rotate_channel_key(self, gateway, master_key):
        key_gen0 = gateway.rotate_channel_key("telegram", master_key, generation=0)
        key_gen1 = gateway.rotate_channel_key("telegram", master_key, generation=1)
        assert key_gen0 != key_gen1
        assert len(key_gen0) == 32
