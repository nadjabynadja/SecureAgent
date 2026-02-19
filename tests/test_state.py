"""Tests for the FIPS 140-2 module state machine."""

import pytest

from openclaw_fips.constants import ModuleState
from openclaw_fips.errors import ModuleNotOperational
from openclaw_fips.state import ModuleStateMachine


class TestStateMachine:
    def test_initial_state(self):
        sm = ModuleStateMachine()
        assert sm.state is ModuleState.POWER_OFF

    def test_valid_transition_power_off_to_self_test(self):
        sm = ModuleStateMachine()
        sm.transition(ModuleState.SELF_TEST)
        assert sm.state is ModuleState.SELF_TEST

    def test_valid_transition_self_test_to_operational(self):
        sm = ModuleStateMachine()
        sm.transition(ModuleState.SELF_TEST)
        sm.transition(ModuleState.OPERATIONAL)
        assert sm.state is ModuleState.OPERATIONAL
        assert sm.is_operational

    def test_valid_transition_self_test_to_error(self):
        sm = ModuleStateMachine()
        sm.transition(ModuleState.SELF_TEST)
        sm.transition(ModuleState.ERROR, "test failure")
        assert sm.state is ModuleState.ERROR
        assert sm.error_reason == "test failure"

    def test_valid_transition_operational_to_error(self):
        sm = ModuleStateMachine()
        sm.transition(ModuleState.SELF_TEST)
        sm.transition(ModuleState.OPERATIONAL)
        sm.transition(ModuleState.ERROR, "critical error")
        assert sm.state is ModuleState.ERROR

    def test_valid_transition_operational_to_zeroized(self):
        sm = ModuleStateMachine()
        sm.transition(ModuleState.SELF_TEST)
        sm.transition(ModuleState.OPERATIONAL)
        sm.transition(ModuleState.ZEROIZED)
        assert sm.state is ModuleState.ZEROIZED

    def test_invalid_transition_power_off_to_operational(self):
        sm = ModuleStateMachine()
        with pytest.raises(ValueError, match="Invalid state transition"):
            sm.transition(ModuleState.OPERATIONAL)

    def test_zeroized_is_terminal(self):
        sm = ModuleStateMachine()
        sm.transition(ModuleState.SELF_TEST)
        sm.transition(ModuleState.OPERATIONAL)
        sm.transition(ModuleState.ZEROIZED)
        with pytest.raises(ValueError):
            sm.transition(ModuleState.SELF_TEST)

    def test_require_operational_passes(self):
        sm = ModuleStateMachine()
        sm.transition(ModuleState.SELF_TEST)
        sm.transition(ModuleState.OPERATIONAL)
        sm.require_operational()  # Should not raise

    def test_require_operational_fails(self):
        sm = ModuleStateMachine()
        with pytest.raises(ModuleNotOperational):
            sm.require_operational()

    def test_error_reason_cleared_on_recovery(self):
        sm = ModuleStateMachine()
        sm.transition(ModuleState.SELF_TEST)
        sm.transition(ModuleState.ERROR, "some error")
        assert sm.error_reason == "some error"
        sm.transition(ModuleState.SELF_TEST)
        assert sm.error_reason is None
