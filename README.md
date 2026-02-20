# OpenClaw FIPS Cryptographic Module

A FIPS 140-3 Level 1 compliant software cryptographic module for the [OpenClaw](https://github.com/openclaw/openclaw) AI agent framework.

All cryptographic operations are gated behind a finite state machine that enforces pre-operational self-tests and software integrity verification before any output is produced, logs every security-relevant event to a tamper-evident audit trail, and zeroizes all Sensitive Security Parameters (SSPs) on shutdown — matching the lifecycle mandated by FIPS 140-3 / ISO/IEC 19790:2012.

## Approved Algorithms

| Category | Algorithms | Standard |
|---|---|---|
| Symmetric encryption | AES-128-GCM, AES-256-GCM, AES-128-CBC, AES-256-CBC | FIPS 197, SP 800-38A/D |
| Hash | SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512 | FIPS 180-4, FIPS 202 |
| MAC | HMAC-SHA-256, HMAC-SHA-384, HMAC-SHA-512, HMAC-SHA3-256 | FIPS 198-1, SP 800-185 |
| Digital signature | RSA-PSS (2048/3072/4096), ECDSA (P-256, P-384, P-521), EdDSA (Ed25519, Ed448) | FIPS 186-5 |
| Asymmetric encryption | RSA-OAEP (2048/3072/4096) | SP 800-56B |
| Key agreement | ECDH (P-256, P-384, P-521) + HKDF | SP 800-56A/C |
| Key derivation | PBKDF2-HMAC-SHA-256, HKDF-SHA-256, KBKDF-HMAC-SHA-256 | SP 800-132, SP 800-56C, SP 800-108 |

Non-approved algorithms (DES, 3DES, RC4, MD5, SHA-1, RSA-1024, etc.) are explicitly rejected at the API boundary.

## Quick Start

```bash
pip install -e ".[dev]"
```

### Basic Usage

```python
from openclaw_fips import FIPSCryptoModule
from openclaw_fips.constants import HashAlgorithm

module = FIPSCryptoModule()
module.initialize()  # runs integrity test + 10 pre-operational KATs

# AES-256-GCM encryption
key = module.generate_aes_key(256)
iv, ciphertext = module.aes_gcm_encrypt(key, b"Hello, OpenClaw!")
plaintext = module.aes_gcm_decrypt(key, iv, ciphertext)

# EdDSA signing (FIPS 186-5)
ed_key = module.generate_eddsa_key("Ed25519")
signature = module.eddsa_sign(ed_key, b"data to sign")
module.eddsa_verify(ed_key.public_key(), signature, b"data to sign")

# ECDSA signing
private_key = module.generate_ecdsa_key("P-256")  # includes pairwise consistency test
signature = module.ecdsa_sign(private_key, b"data to sign")
module.ecdsa_verify(private_key.public_key(), signature, b"data to sign")

# RSA encryption
rsa_key = module.generate_rsa_key(3072)
ct = module.rsa_encrypt(rsa_key.public_key(), b"secret")
pt = module.rsa_decrypt(rsa_key, ct)

# ECDH key agreement
alice = module.generate_ecdh_key("P-256")
bob = module.generate_ecdh_key("P-256")
shared_key = module.ecdh_derive_shared_key(alice, bob.public_key())

# Password-based key derivation
salt, derived_key = module.pbkdf2_derive(b"password", iterations=600_000)

# SHA3-256 hash (FIPS 202)
digest = module.hash(HashAlgorithm.SHA3_256, b"data")

# KBKDF key derivation (SP 800-108)
derived = module.kbkdf_derive(key, label=b"purpose", context=b"app-context")

# HMAC
hmac_key = module.generate_hmac_key(32)
tag = module.hmac_sign(HashAlgorithm.SHA_256, hmac_key, b"message")
module.hmac_verify(HashAlgorithm.SHA_256, hmac_key, b"message", tag)

# Periodic self-tests (FIPS 140-3 requirement)
module.run_periodic_self_tests()

module.shutdown()  # zeroizes all SSPs
```

### OpenClaw Gateway Integration

The `GatewayCrypto` class provides higher-level operations tailored for OpenClaw's gateway architecture:

```python
from openclaw_fips.gateway_crypto import GatewayCrypto

gw = GatewayCrypto()  # auto-initializes the FIPS module
master_key = gw.module.generate_aes_key(256)

# Per-channel message encryption (AES-256-GCM with channel-bound AAD)
gw.derive_channel_key("telegram", master_key)
envelope = gw.encrypt_message("telegram", b"Agent response text")
plaintext = gw.decrypt_message(envelope)

# Signed authentication tokens (ECDSA-based)
signing_key = gw.module.generate_ecdsa_key("P-256")
token = gw.create_signed_token(
    {"user": "admin", "scope": "gateway"},
    signing_key,
)
payload = gw.verify_signed_token(token, signing_key.public_key())

# Credential protection for ~/.openclaw/ storage
encrypted = gw.encrypt_credential("sk-live-abc123", master_key)
api_key = gw.decrypt_credential(encrypted, master_key)

# TLS key + CSR generation for gateway endpoints
tls_key = gw.generate_gateway_tls_key("P-256")
csr_pem = gw.create_csr(tls_key, common_name="my-gateway.example.com")

# Session key derivation and channel key rotation
session_key = gw.derive_session_key(master_key, "session-42", "user-7")
rotated_key = gw.rotate_channel_key("telegram", master_key, generation=1)
```

## Architecture

```
openclaw_fips/
├── __init__.py          # Package entry point, exports FIPSCryptoModule
├── constants.py         # Approved algorithms, key sizes, states, roles
├── errors.py            # FIPS-specific exception hierarchy
├── state.py             # Finite state machine (ISO 19790 Section 7.2)
├── algorithms.py        # Algorithm implementations (AES, SHA-2/3, HMAC, RSA, ECDSA, EdDSA, ECDH, KDFs)
├── key_management.py    # SSP generation, KeyStore, zeroization (ISO 19790 Section 7.8)
├── self_tests.py        # Pre-operational KATs, software integrity, conditional self-tests (ISO 19790 Section 7.10)
├── audit.py             # HMAC-chained tamper-evident audit log
├── module.py            # Main module — lifecycle, state gating, audit wiring
└── gateway_crypto.py    # OpenClaw gateway integration layer
```

### Module State Machine

The module follows the finite state model required by FIPS 140-3 / ISO 19790 Section 7.2:

```
POWER_OFF ──> SELF_TEST ──> OPERATIONAL ──> ZEROIZED
                 │               │
                 ├──> DEGRADED   │
                 │       │       │
                 v       v       v
               ERROR <──────────┘
                 │
                 v
              ZEROIZED
```

- **POWER_OFF**: Initial state. No crypto services available.
- **SELF_TEST**: Software integrity check and pre-operational KATs are executing.
- **OPERATIONAL**: All crypto services available. The only state where full output is produced.
- **DEGRADED**: A subset of crypto services is available (ISO 19790 extension). Some non-critical algorithm self-tests failed.
- **ERROR**: A critical self-test or integrity failure occurred. All crypto output is inhibited. Can attempt recovery via `reinitialize()`.
- **ZEROIZED**: All Sensitive Security Parameters have been destroyed. Terminal state.

### Self-Tests (ISO 19790 Section 7.10)

**Software Integrity Test** (Section 7.10.3.3) runs first during `initialize()`:
- HMAC-SHA-256 digest of all module source files
- Compared against baseline established at build time

**Pre-operational KATs** run automatically during `initialize()`:

| Test | Algorithm | Method |
|---|---|---|
| AES-256-GCM | AES-GCM encrypt/decrypt | NIST SP 800-38D test vector |
| SHA-256 | SHA-256 | NIST CSRC test vector |
| SHA-384 | SHA-384 | NIST CSRC test vector |
| SHA-512 | SHA-512 | NIST CSRC test vector |
| SHA3-256 | SHA3-256 | NIST CSRC test vector |
| HMAC-SHA-256 | HMAC-SHA-256 | RFC 4231 Test Case 2 |
| RSA-PSS | RSA sign + verify | Pairwise consistency |
| ECDSA-P256 | ECDSA sign + verify | Pairwise consistency |
| EdDSA-Ed25519 | EdDSA sign + verify | Pairwise consistency |
| DRBG Health | OS CSPRNG | Non-repetition check |

**Periodic self-tests** can be triggered via `module.run_periodic_self_tests()` as required by FIPS 140-3.

**Conditional self-tests** run automatically when:
- **Continuous RNG test**: Each RNG output is compared against the previous to detect stuck generators.
- **Pairwise consistency test**: Every newly generated RSA, ECDSA, or EdDSA key pair is verified with a sign/verify round-trip.

### Key Management (ISO 19790 Section 7.8 / SP 800-140E)

- Keys (SSPs) are generated using the OS CSPRNG (`secrets.token_bytes`).
- The `KeyStore` holds SSP material in mutable `bytearray` objects so they can be reliably zeroized.
- Zeroization uses `ctypes.memset` with multiple overwrite passes, followed by verification (FIPS 140-3 requirement).
- Key metadata tracks state (`ACTIVE`, `SUSPENDED`, `DEACTIVATED`, `DESTROYED`), usage count, and timestamps.
- `shutdown()` calls `destroy_all()` which zeroizes every stored SSP.

### Audit Log

Every security-relevant event is recorded in an append-only, HMAC-SHA-256 chained log:

- Module state transitions (including DEGRADED mode)
- Software integrity verification results
- Self-test results (pre-operational, periodic, conditional)
- SSP lifecycle events (generation, export, destruction)
- Cryptographic operations (encrypt, decrypt, sign, verify)
- Errors and security alarms

The chain can be verified at any time with `module.audit_log.verify_chain()`.

## FIPS 140-3 Compliance Coverage

| ISO 19790 Section | Area | Implementation |
|---|---|---|
| 7.1 | Cryptographic module specification | Software module boundary in `openclaw_fips` package |
| 7.2 | Cryptographic module interfaces | `FIPSCryptoModule` class is the sole interface |
| 7.3 | Roles, services, authentication | `ModuleRole` enum (Crypto-Officer, User) |
| 7.4 | Finite state model | `ModuleStateMachine` with enforced transitions (incl. DEGRADED) |
| 7.5 | Physical security | N/A (Level 1, software-only) |
| 7.6 | Operational environment | Runs on general-purpose OS with Python >= 3.10 |
| 7.7 | Non-invasive security | N/A (Level 1) |
| 7.8 | SSP management | `KeyStore` with generation, storage, lifecycle, multi-pass zeroization |
| 7.9 | Self-tests | 10 pre-operational KATs + software integrity + continuous RNG + pairwise consistency |
| 7.10 | Lifecycle assurance | Comprehensive test suite, version control |
| 7.11 | Mitigation of other attacks | Non-approved algorithms explicitly blocked |

## Testing

```bash
# Run all tests
pytest

# With coverage
pytest --cov=openclaw_fips

# Verbose output
pytest -v
```

## Requirements

- Python >= 3.10
- `cryptography` >= 42.0.0

## License

Apache-2.0
