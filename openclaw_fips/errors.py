"""
FIPS 140-2 error types.

When a cryptographic module enters an error state per FIPS 140-2 Section 4.4,
all cryptographic services must be inhibited until the error condition is
resolved. These exception types encode the different failure modes.
"""


class FIPSError(Exception):
    """Base exception for all FIPS module errors."""


class SelfTestFailure(FIPSError):
    """
    A Known Answer Test (KAT) or conditional self-test failed.

    Per FIPS 140-2 Section 4.9, the module must enter an error state and
    inhibit all cryptographic output when any self-test fails.
    """

    def __init__(self, test_name: str, details: str = ""):
        self.test_name = test_name
        self.details = details
        msg = f"Self-test failed: {test_name}"
        if details:
            msg += f" — {details}"
        super().__init__(msg)


class ModuleNotOperational(FIPSError):
    """
    Raised when a cryptographic service is requested but the module is not
    in the OPERATIONAL state (e.g. still running self-tests or in error state).
    """

    def __init__(self, current_state: str):
        self.current_state = current_state
        super().__init__(
            f"Cryptographic services unavailable: module is in '{current_state}' state"
        )


class DisallowedAlgorithm(FIPSError):
    """
    Raised when a caller attempts to use a non-FIPS-approved algorithm.
    """

    def __init__(self, algorithm: str):
        self.algorithm = algorithm
        super().__init__(
            f"Algorithm '{algorithm}' is not approved under FIPS 140-2"
        )


class KeyManagementError(FIPSError):
    """
    Raised for key lifecycle violations: invalid key size, improper storage,
    failure to zeroize, etc.
    """


class InvalidKeySize(KeyManagementError):
    """Key size does not match an approved value."""

    def __init__(self, algorithm: str, size: int, approved_sizes: frozenset[int]):
        self.algorithm = algorithm
        self.size = size
        self.approved_sizes = approved_sizes
        super().__init__(
            f"Key size {size} bits is not approved for {algorithm}. "
            f"Approved sizes: {sorted(approved_sizes)}"
        )


class ZeroizationError(KeyManagementError):
    """Critical security parameter zeroization failed."""


class IntegrityError(FIPSError):
    """
    Software/firmware integrity check failed (FIPS 140-2 Section 4.9.1).
    """


class AuthenticationError(FIPSError):
    """
    Role-based authentication failed (FIPS 140-2 Section 4.3.1).
    """
