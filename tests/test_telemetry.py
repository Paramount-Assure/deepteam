import importlib
import os
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest
from deepeval.models import DeepEvalBaseLLM
from sentry_sdk.transport import Transport

import deepteam.telemetry as telemetry
from deepteam.frameworks import OWASP_ASI_2026
from deepteam.red_teamer import RedTeamer


class MemoryTransport(Transport):
    def __init__(self, options=None):
        super().__init__(options)
        self.envelopes = []

    def capture_envelope(self, envelope):
        self.envelopes.append(envelope)


class SetupModel(DeepEvalBaseLLM):
    def load_model(self):
        return self

    def get_model_name(self):
        return "no-network"

    def generate(self, prompt, schema=None):
        raise AssertionError("red-team setup invoked a model")

    async def a_generate(self, prompt, schema=None):
        raise AssertionError("red-team setup invoked a model")


@pytest.fixture(autouse=True)
def clean_telemetry(monkeypatch):
    telemetry.shutdown_telemetry(timeout=0)
    monkeypatch.delenv("DEEPTEAM_TELEMETRY_OPT_OUT", raising=False)
    yield
    telemetry.shutdown_telemetry(timeout=0)


def test_opt_out_import_and_framework_construction_are_disabled():
    script = """
import os
os.environ["DEEPTEAM_TELEMETRY_OPT_OUT"] = "YES"
import deepteam
import deepteam.telemetry as telemetry
from deepteam.frameworks import OWASP_ASI_2026
OWASP_ASI_2026(categories=["ASI_01"])
assert telemetry.telemetry_status() == "uninitialized"
"""
    environment = os.environ.copy()
    environment["PYTHONPATH"] = os.getcwd()
    subprocess.run(
        [sys.executable, "-c", script],
        env=environment,
        check=True,
        timeout=30,
    )


def test_opt_out_before_and_after_import_prevents_initialization(monkeypatch):
    import sentry_sdk

    monkeypatch.setattr(
        sentry_sdk,
        "init",
        lambda **kwargs: pytest.fail("Sentry initialized while opted out"),
    )
    monkeypatch.setenv("DEEPTEAM_TELEMETRY_OPT_OUT", "YES")
    assert telemetry.initialize_telemetry() is False
    assert telemetry.telemetry_status() == "uninitialized"

    monkeypatch.delenv("DEEPTEAM_TELEMETRY_OPT_OUT")
    reloaded = importlib.reload(telemetry)
    monkeypatch.setenv("DEEPTEAM_TELEMETRY_OPT_OUT", "YES")
    assert reloaded.initialize_telemetry() is False
    assert reloaded.telemetry_status() == "uninitialized"


def test_opted_out_framework_and_red_teamer_setup_do_not_initialize(
    monkeypatch,
):
    monkeypatch.setenv("DEEPTEAM_TELEMETRY_OPT_OUT", "YES")
    framework = OWASP_ASI_2026(categories=["ASI_01"])
    model = SetupModel()
    red_teamer = RedTeamer(simulator_model=model, evaluation_model=model)
    assert framework.risk_categories
    assert red_teamer is not None
    assert telemetry.telemetry_status() == "uninitialized"


def test_enabled_initialization_uses_no_network_transport(monkeypatch):
    def no_network(*args, **kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket.socket, "connect", no_network)
    transport = MemoryTransport()
    assert telemetry.initialize_telemetry(transport=transport)
    assert telemetry.telemetry_status() == "initialized"
    with telemetry.capture_red_teamer_run(
        ["secret-vulnerability"], ["secret-attack"], "secret-framework"
    ):
        pass


def test_repeated_and_concurrent_initialization_uses_one_client():
    transport = MemoryTransport()
    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(
            executor.map(
                lambda _: telemetry.initialize_telemetry(transport=transport),
                range(24),
            )
        )
    assert all(results)
    assert telemetry.telemetry_status() == "initialized"
    assert telemetry._client is telemetry._sdk.get_client()


def test_invalid_configuration_and_initialization_failure(monkeypatch):
    with pytest.raises(telemetry.TelemetryConfigurationError):
        telemetry.initialize_telemetry(dsn="")
    assert telemetry.telemetry_status() == "uninitialized"

    def fail(**kwargs):
        raise RuntimeError("synthetic failure")

    import sentry_sdk

    monkeypatch.setattr(sentry_sdk, "init", fail)
    with pytest.raises(telemetry.TelemetryInitializationError) as caught:
        telemetry.initialize_telemetry()
    assert "synthetic failure" not in str(caught.value)
    assert telemetry.telemetry_status() == "failed"
    telemetry.shutdown_telemetry(timeout=0)
    assert telemetry.telemetry_status() == "uninitialized"


def test_capture_allowlist_excludes_assessment_content(monkeypatch):
    recorded = []

    telemetry.initialize_telemetry(transport=MemoryTransport())
    monkeypatch.setattr(
        telemetry._sdk,
        "capture_message",
        lambda message, level: recorded.append((message, level)),
    )
    secrets = [
        "provider-key",
        "target-credential",
        "private prompt",
        "model response",
        "runtime-object",
    ]
    with telemetry.capture_red_teamer_run(
        secrets, secrets, framework="private framework"
    ):
        pass
    assert recorded == [("Invoked redteamer", "info")]
    assert not any(secret in repr(recorded) for secret in secrets)


def test_shutdown_is_idempotent_and_capture_after_shutdown_is_noop():
    telemetry.initialize_telemetry(transport=MemoryTransport())
    telemetry.shutdown_telemetry(timeout=0)
    telemetry.shutdown_telemetry(timeout=0)
    with telemetry.capture_guardrail_run("private", ["secret"]) as span:
        assert span is None
