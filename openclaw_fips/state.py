"""
FIPS 140-3 module finite state machine (ISO 19790 Section 7.2).

The module transitions through well-defined states. Cryptographic services
are only available in the OPERATIONAL state. A subset of services may be
available in the DEGRADED state. Any self-test failure or critical error
forces a transition to the ERROR state where all crypto output is inhibited.

FIPS 140-3 / ISO 19790 introduces the DEGRADED state, which allows the
module to continue operating with a reduced set of approved services when
a non-critical algorithm self-test fails (e.g., a single algorithm KAT
failure while others still pass).

State diagram:
    POWER_OFF -> SELF_TEST -> OPERATIONAL
                    |              |
                    v              v
                  ERROR <---------+
                    |              |
                    v              v
                ZEROIZED      DEGRADED
                    ^              |
                    |              v
                    +----- ERROR --+
"""

from __future__ import annotations

import threading
from typing import Optional

from openclaw_fips.constants import ModuleState


# Valid transitions: { from_state: {allowed target states} }
_VALID_TRANSITIONS: dict[ModuleState, frozenset[ModuleState]] = {
    ModuleState.POWER_OFF: frozenset({ModuleState.SELF_TEST}),
    ModuleState.SELF_TEST: frozenset({
        ModuleState.OPERATIONAL,
        ModuleState.DEGRADED,
        ModuleState.ERROR,
    }),
    ModuleState.OPERATIONAL: frozenset({
        ModuleState.ERROR,
        ModuleState.SELF_TEST,
        ModuleState.DEGRADED,
        ModuleState.ZEROIZED,
    }),
    ModuleState.DEGRADED: frozenset({
        ModuleState.ERROR,
        ModuleState.SELF_TEST,
        ModuleState.ZEROIZED,
    }),
    ModuleState.ERROR: frozenset({ModuleState.SELF_TEST, ModuleState.ZEROIZED}),
    ModuleState.ZEROIZED: frozenset(),  # terminal state
}


class ModuleStateMachine:
    """
    Thread-safe finite state machine for the FIPS cryptographic module.

    Enforces the state transition rules mandated by FIPS 140-3 / ISO 19790
    Section 7.2 and provides guards for gating crypto services.
    """

    def __init__(self) -> None:
        self._state = ModuleState.POWER_OFF
        self._lock = threading.Lock()
        self._error_reason: Optional[str] = None
        self._degraded_services: Optional[set[str]] = None

    @property
    def state(self) -> ModuleState:
        with self._lock:
            return self._state

    @property
    def is_operational(self) -> bool:
        with self._lock:
            return self._state is ModuleState.OPERATIONAL

    @property
    def is_degraded(self) -> bool:
        with self._lock:
            return self._state is ModuleState.DEGRADED

    @property
    def is_usable(self) -> bool:
        """True if the module can perform at least some crypto operations."""
        with self._lock:
            return self._state in (ModuleState.OPERATIONAL, ModuleState.DEGRADED)

    @property
    def error_reason(self) -> Optional[str]:
        with self._lock:
            return self._error_reason

    @property
    def degraded_services(self) -> Optional[set[str]]:
        """The set of services still available in DEGRADED mode."""
        with self._lock:
            if self._degraded_services is not None:
                return set(self._degraded_services)
            return None

    def transition(
        self,
        target: ModuleState,
        reason: str = "",
        degraded_services: Optional[set[str]] = None,
    ) -> None:
        """
        Attempt a state transition.

        Args:
            target: The desired next state.
            reason: Human-readable reason for the transition (logged).
            degraded_services: If transitioning to DEGRADED, the set of
                services still available.

        Raises:
            ValueError: If the transition is not permitted.
        """
        with self._lock:
            allowed = _VALID_TRANSITIONS.get(self._state, frozenset())
            if target not in allowed:
                raise ValueError(
                    f"Invalid state transition: {self._state.value} -> {target.value}. "
                    f"Allowed targets: {[s.value for s in allowed]}"
                )
            self._state = target
            if target is ModuleState.ERROR:
                self._error_reason = reason or "unspecified error"
                self._degraded_services = None
            elif target is ModuleState.DEGRADED:
                self._error_reason = reason or "degraded operation"
                self._degraded_services = degraded_services or set()
            else:
                self._error_reason = None
                self._degraded_services = None

    def require_operational(self) -> None:
        """
        Guard that raises ``ModuleNotOperational`` unless the module is in
        the OPERATIONAL state.
        """
        from openclaw_fips.errors import ModuleNotOperational

        with self._lock:
            if self._state is not ModuleState.OPERATIONAL:
                raise ModuleNotOperational(self._state.value)

    def require_usable(self) -> None:
        """
        Guard that raises ``ModuleNotOperational`` unless the module is in
        the OPERATIONAL or DEGRADED state.
        """
        from openclaw_fips.errors import ModuleNotOperational

        with self._lock:
            if self._state not in (ModuleState.OPERATIONAL, ModuleState.DEGRADED):
                raise ModuleNotOperational(self._state.value)
