"""
FIPS 140-2 module finite state machine (Section 4.4).

The module transitions through well-defined states. Cryptographic services
are only available in the OPERATIONAL state. Any self-test failure or
critical error forces a transition to the ERROR state where all crypto
output is inhibited.

State diagram:
    POWER_OFF -> SELF_TEST -> OPERATIONAL
                    |              |
                    v              v
                  ERROR <---------+
                    |
                    v
                ZEROIZED
"""

from __future__ import annotations

import threading
from typing import Optional

from openclaw_fips.constants import ModuleState


# Valid transitions: { from_state: {allowed target states} }
_VALID_TRANSITIONS: dict[ModuleState, frozenset[ModuleState]] = {
    ModuleState.POWER_OFF: frozenset({ModuleState.SELF_TEST}),
    ModuleState.SELF_TEST: frozenset({ModuleState.OPERATIONAL, ModuleState.ERROR}),
    ModuleState.OPERATIONAL: frozenset({ModuleState.ERROR, ModuleState.SELF_TEST, ModuleState.ZEROIZED}),
    ModuleState.ERROR: frozenset({ModuleState.SELF_TEST, ModuleState.ZEROIZED}),
    ModuleState.ZEROIZED: frozenset(),  # terminal state
}


class ModuleStateMachine:
    """
    Thread-safe finite state machine for the FIPS cryptographic module.

    Enforces the state transition rules mandated by FIPS 140-2 Section 4.4
    and provides an ``operational`` guard for gating crypto services.
    """

    def __init__(self) -> None:
        self._state = ModuleState.POWER_OFF
        self._lock = threading.Lock()
        self._error_reason: Optional[str] = None

    @property
    def state(self) -> ModuleState:
        with self._lock:
            return self._state

    @property
    def is_operational(self) -> bool:
        with self._lock:
            return self._state is ModuleState.OPERATIONAL

    @property
    def error_reason(self) -> Optional[str]:
        with self._lock:
            return self._error_reason

    def transition(self, target: ModuleState, reason: str = "") -> None:
        """
        Attempt a state transition.

        Args:
            target: The desired next state.
            reason: Human-readable reason for the transition (logged).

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
            else:
                self._error_reason = None

    def require_operational(self) -> None:
        """
        Guard that raises ``ModuleNotOperational`` unless the module is in
        the OPERATIONAL state.
        """
        from openclaw_fips.errors import ModuleNotOperational

        with self._lock:
            if self._state is not ModuleState.OPERATIONAL:
                raise ModuleNotOperational(self._state.value)
