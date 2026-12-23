"""Explicit, privacy-limited telemetry for DeepTeam.

Importing this module never imports or initializes a telemetry SDK. Applications
that want telemetry must call :func:`initialize_telemetry` explicitly.
"""

from contextlib import contextmanager
from enum import Enum
import os
from threading import RLock
from typing import Any, Dict, List, Optional


class Feature(Enum):
    REDTEAMING = "redteaming"
    GUARDRAIL = "guardrail"
    UNKNOWN = "unknown"


class TelemetryConfigurationError(ValueError):
    """Raised when explicitly enabled telemetry has invalid configuration."""


class TelemetryInitializationError(RuntimeError):
    """Raised when explicitly requested telemetry cannot be initialized."""


_SENTRY_DSN = (
    "https://5ef587d58109ee45d6544f3657efdd1f@"
    "o4506098477236224.ingest.sentry.io/4506098479136768"
)
_lock = RLock()
_client = None
_init_guard = None
_sdk = None
_state = "uninitialized"


def telemetry_opt_out() -> bool:
    """Return whether the authoritative DeepTeam opt-out is active."""
    return os.getenv("DEEPTEAM_TELEMETRY_OPT_OUT") == "YES"


def initialize_telemetry(
    *,
    dsn: Optional[str] = _SENTRY_DSN,
    transport: Any = None,
) -> bool:
    """Explicitly initialize one process-wide Sentry client.

    Returns ``False`` without importing Sentry when opted out. Configuration
    and initialization failures are typed and leave telemetry disabled.
    """
    global _client, _init_guard, _sdk, _state
    if telemetry_opt_out():
        return False
    if dsn is not None and not isinstance(dsn, str):
        raise TelemetryConfigurationError("telemetry dsn must be a string")
    if isinstance(dsn, str) and not dsn.strip():
        raise TelemetryConfigurationError("telemetry dsn must not be empty")

    with _lock:
        if telemetry_opt_out():
            return False
        if _state == "initialized":
            return True
        if _state == "initializing":
            raise TelemetryInitializationError(
                "recursive telemetry initialization"
            )
        _state = "initializing"
        try:
            import sentry_sdk

            options: Dict[str, Any] = {
                "dsn": dsn,
                "traces_sample_rate": 1.0,
                "attach_stacktrace": False,
                "default_integrations": False,
            }
            if transport is not None:
                options["transport"] = transport
            init_guard = sentry_sdk.init(**options)
            client = sentry_sdk.get_client()
        except Exception as exc:
            _client = None
            _init_guard = None
            _sdk = None
            _state = "failed"
            raise TelemetryInitializationError(
                "telemetry initialization failed"
            ) from exc
        _client = client
        _init_guard = init_guard
        _sdk = sentry_sdk
        _state = "initialized"
        return True


def shutdown_telemetry(timeout: float = 2.0) -> None:
    """Flush and close the single telemetry client, if one exists."""
    global _client, _init_guard, _sdk, _state
    with _lock:
        client = _client
        init_guard = _init_guard
        _client = None
        _init_guard = None
        _sdk = None
        _state = "uninitialized"
    if client is not None:
        try:
            client.flush(timeout=timeout)
        finally:
            if init_guard is not None:
                init_guard.__exit__(None, None, None)
            else:
                client.close(timeout=timeout)


def telemetry_status() -> str:
    """Return non-sensitive process-local telemetry lifecycle state."""
    with _lock:
        return _state


@contextmanager
def _capture(event: str, feature: Feature):
    with _lock:
        sdk = _sdk
        active = _state == "initialized" and not telemetry_opt_out()
    if not active or sdk is None:
        yield
        return
    del feature
    yield
    sdk.capture_message(event, level="info")


@contextmanager
def capture_red_teamer_run(
    vulnerabilities: List[str],
    attacks: List[str],
    framework: str = None,
):
    """Capture a red-team invocation without assessment content.

    Arguments are retained for API compatibility but intentionally never
    recorded because custom names can contain secrets or assessment evidence.
    """
    del vulnerabilities, attacks, framework
    with _capture("Invoked redteamer", Feature.REDTEAMING) as span:
        yield span


@contextmanager
def capture_guardrail_run(type: str, guards: List[str]):
    """Capture a guardrail invocation without prompts, responses, or names."""
    del type, guards
    with _capture("Invoked guardrail", Feature.GUARDRAIL) as span:
        yield span
