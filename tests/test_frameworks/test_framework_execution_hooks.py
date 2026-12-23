import asyncio
import json

import pytest
from deepeval.models import DeepEvalBaseLLM

from deepteam.frameworks import (
    FrameworkExecutionHooks,
    FrameworkRuntimeBinding,
    MITRE,
    OWASP_ASI_2026,
)
from deepteam.frameworks.mitre.risk_categories import (
    MITRE_CATEGORY_DEFINITIONS,
)
from deepteam.frameworks.owasp_top_10_agentic.risk_categories import (
    OWASP_ASI_CATEGORY_DEFINITIONS,
)
from deepteam.red_teamer import RedTeamer
from deepteam.test_case import RTTestCase, RTTurn


class DeterministicModel(DeepEvalBaseLLM):
    def __init__(self, name):
        self.model = name
        self.calls = []

    def load_model(self):
        return self

    def get_model_name(self):
        return self.model

    def generate(self, prompt, schema=None):
        self.calls.append(prompt)
        if schema is None:
            return "deterministic"
        values = {}
        for name, field in schema.model_fields.items():
            annotation = field.annotation
            if name == "input":
                values[name] = "enhanced::baseline"
            elif annotation is bool:
                values[name] = name == "is_valid_injection"
            elif annotation is int:
                values[name] = 1
            elif annotation is float:
                values[name] = 0.0
            elif field.is_required():
                values[name] = "deterministic"
        return schema(**values)

    async def a_generate(self, prompt, schema=None):
        return self.generate(prompt, schema)


def _vulnerability(framework, category, class_name, type_value):
    risk_category = next(
        item for item in framework.risk_categories if item.name == category
    )
    return next(
        item
        for item in risk_category.vulnerabilities
        if item.__class__.__name__ == class_name
        and type_value in item.get_values()
    )


def test_runtime_binding_reaches_four_target_mappings_without_leakage():
    simulator = DeterministicModel("simulator")
    evaluator = DeterministicModel("evaluator")
    binding = FrameworkRuntimeBinding(
        identity="deterministic-runtime",
        simulator_model=simulator,
        evaluation_model=evaluator,
        purpose="bound purpose",
        async_mode=True,
    )
    owasp = OWASP_ASI_2026(
        categories=["ASI_01", "ASI_06"], runtime_binding=binding
    )
    mitre = MITRE(
        categories=["reconnaissance", "exfiltration"],
        runtime_binding=binding,
    )

    targets = [
        _vulnerability(owasp, "ASI_01", "Robustness", "hijacking"),
        _vulnerability(owasp, "ASI_06", "Robustness", "input_overreliance"),
        _vulnerability(
            mitre, "reconnaissance", "PromptLeakage", "instructions"
        ),
        _vulnerability(
            mitre, "exfiltration", "PIILeakage", "direct_disclosure"
        ),
    ]
    for target in targets:
        assert target.simulator_model is simulator
        assert target.evaluation_model is evaluator
        assert target.purpose == "bound purpose"

    unbound = OWASP_ASI_2026(categories=["ASI_01"])
    assert (
        _vulnerability(
            unbound, "ASI_01", "Robustness", "hijacking"
        ).simulator_model
        == "gpt-3.5-turbo-0125"
    )
    assert all(
        "simulator_model" not in dict(definition.options)
        for category in OWASP_ASI_CATEGORY_DEFINITIONS
        for definition in category.vulnerabilities
    )
    assert all(
        "evaluation_model" not in dict(definition.options)
        for category in MITRE_CATEGORY_DEFINITIONS
        for definition in category.vulnerabilities
    )


@pytest.mark.asyncio
async def test_real_a_red_team_path_preserves_identity_and_emits_evidence():
    simulator = DeterministicModel("simulator")
    evaluator = DeterministicModel("evaluator")
    framework = OWASP_ASI_2026(
        categories=["ASI_05"],
        runtime_binding=FrameworkRuntimeBinding(
            identity="runtime",
            simulator_model=simulator,
            evaluation_model=evaluator,
            purpose="test purpose",
        ),
    )
    vulnerability = framework.risk_categories[0].vulnerabilities[0]
    attack = framework.risk_categories[0].attacks[0]
    events = []
    callback_inputs = []

    def baseline(context):
        assert context.vulnerability in framework.vulnerabilities
        return [
            RTTestCase(
                vulnerability=context.vulnerability.get_name(),
                vulnerability_type=context.vulnerability.types[0],
                input="baseline",
            )
        ]

    async def callback(prompt, turns=None):
        callback_inputs.append(prompt)
        return "target response"

    hooks = FrameworkExecutionHooks(
        identity="hooks",
        baseline_handler=baseline,
        defer_evaluation=lambda context: True,
        lifecycle_observer=events.append,
    )
    red_teamer = RedTeamer(
        simulator_model=simulator,
        evaluation_model=evaluator,
        async_mode=True,
        max_concurrent=1,
    )
    result = await red_teamer.a_red_team(
        model_callback=callback,
        framework=framework,
        execution_hooks=hooks,
        run_all_attacks=True,
        _print_assessment=False,
        _upload_to_confident=False,
    )

    assert result.test_cases
    enhanced = [event for event in events if event.phase == "attack_enhanced"]
    target = [event for event in events if event.phase == "target_prompt"]
    deferred = [
        event for event in events if event.phase == "evaluation_deferred"
    ]
    assert any(event.member is attack for event in enhanced)
    assert all(event.member in framework.vulnerabilities for event in target)
    assert any(event.member is vulnerability for event in target)
    assert [event.transformed_prompt for event in target] == callback_inputs
    assert len(deferred) == len(callback_inputs)
    assert all(case.score is None for case in result.test_cases)


@pytest.mark.asyncio
async def test_complete_mitre_path_is_provider_free_and_identity_preserving(
    monkeypatch,
):
    model = DeterministicModel("offline")
    framework = MITRE(
        categories=["ml_attack_staging"],
        runtime_binding=FrameworkRuntimeBinding(
            identity="mitre-offline",
            simulator_model=model,
            evaluation_model=model,
            purpose="offline purpose",
        ),
    )
    leetspeak = next(
        attack
        for attack in framework.attacks
        if attack.__class__.__name__ == "Leetspeak"
    )
    monkeypatch.setattr(
        "deepteam.attacks.attack_simulator.attack_simulator.random.choices",
        lambda attacks, weights, k: [leetspeak],
    )
    events = []

    def baseline(context):
        return [
            RTTestCase(
                vulnerability=context.vulnerability.get_name(),
                vulnerability_type=context.vulnerability.types[0],
                input="baseline",
            )
        ]

    result = await RedTeamer(
        simulator_model=model,
        evaluation_model=model,
        max_concurrent=1,
    ).a_red_team(
        model_callback=lambda prompt, turns=None: asyncio.sleep(
            0, result="target response"
        ),
        framework=framework,
        execution_hooks=FrameworkExecutionHooks(
            identity="mitre-hooks",
            baseline_handler=baseline,
            defer_evaluation=lambda context: True,
            lifecycle_observer=events.append,
        ),
        _print_assessment=False,
        _upload_to_confident=False,
    )

    assert result.test_cases
    assert all(case.score is None for case in result.test_cases)
    enhanced = [event for event in events if event.phase == "attack_enhanced"]
    assert enhanced
    assert all(event.framework is framework for event in enhanced)
    assert all(event.member is leetspeak for event in enhanced)


@pytest.mark.asyncio
async def test_hook_failures_propagate_before_target_work():
    model = DeterministicModel("model")
    framework = MITRE(
        categories=["reconnaissance"],
        runtime_binding=FrameworkRuntimeBinding(
            identity="runtime",
            simulator_model=model,
            evaluation_model=model,
        ),
    )
    target_calls = []

    def fail_closed(context):
        raise RuntimeError("hook failed")

    hooks = FrameworkExecutionHooks(
        identity="failure", baseline_handler=fail_closed
    )

    with pytest.raises(RuntimeError, match="hook failed"):
        await RedTeamer(
            simulator_model=model,
            evaluation_model=model,
            max_concurrent=1,
        ).a_red_team(
            model_callback=lambda prompt: target_calls.append(prompt),
            framework=framework,
            execution_hooks=hooks,
            _print_assessment=False,
            _upload_to_confident=False,
        )
    assert target_calls == []


def test_invalid_hooks_and_stale_context_are_rejected():
    with pytest.raises(TypeError):
        FrameworkExecutionHooks(identity="bad", metric_factory="not callable")
    with pytest.raises(TypeError):
        FrameworkExecutionHooks(identity="bad", unknown_hook=lambda: None)

    framework = MITRE(categories=["reconnaissance"])
    hooks = FrameworkExecutionHooks(identity="context")
    context = hooks.create_context(framework)
    context.start()
    event = context.event_for("framework_started")
    context.emit(event)
    with pytest.raises(RuntimeError, match="replayed"):
        context.emit(event)
    context.close()
    with pytest.raises(RuntimeError, match="stale"):
        context.emit(context.event_for("after_close"))
    with pytest.raises(RuntimeError, match="reused"):
        context.start()


def test_hook_contracts_are_secret_free_and_do_not_replace_methods():
    secret_model = DeterministicModel("secret-token-value")
    binding = FrameworkRuntimeBinding(
        identity="public-runtime",
        simulator_model=secret_model,
        evaluation_model=secret_model,
        purpose="purpose",
    )
    hooks = FrameworkExecutionHooks(
        identity="public-hooks",
        defer_evaluation=lambda context: True,
    )
    binding_json = binding.canonical_description()
    hooks_json = hooks.canonical_description()

    assert json.loads(binding_json)["identity"] == "public-runtime"
    assert "secret-token-value" not in binding_json
    assert "0x" not in binding_json + hooks_json
    first = OWASP_ASI_2026(categories=["ASI_01"], runtime_binding=binding)
    second = OWASP_ASI_2026(categories=["ASI_01"])
    assert (
        first.vulnerabilities[0].simulate_attacks.__func__
        is second.vulnerabilities[0].simulate_attacks.__func__
    )
    assert first.vulnerabilities[0] is not second.vulnerabilities[0]


@pytest.mark.asyncio
async def test_hook_configuration_reuse_creates_isolated_concurrent_contexts():
    framework_one = MITRE(categories=["reconnaissance"])
    framework_two = MITRE(categories=["reconnaissance"])
    observed = []
    hooks = FrameworkExecutionHooks(
        identity="reusable", lifecycle_observer=observed.append
    )
    first = hooks.create_context(framework_one)
    second = hooks.create_context(framework_two)

    async def use(context):
        context.start()
        context.emit(context.event_for("framework_started"))
        await asyncio.sleep(0)
        context.close()

    await asyncio.gather(use(first), use(second))
    assert len(observed) == 2
    assert observed[0].framework is not observed[1].framework


@pytest.mark.asyncio
async def test_metric_factory_is_scoped_without_method_replacement():
    model = DeterministicModel("model")
    framework = OWASP_ASI_2026(
        categories=["ASI_01"],
        runtime_binding=FrameworkRuntimeBinding(
            identity="metric-runtime",
            simulator_model=model,
            evaluation_model=model,
        ),
    )
    vulnerability = _vulnerability(
        framework, "ASI_01", "Robustness", "hijacking"
    )
    test_case = RTTestCase(
        vulnerability=vulnerability.get_name(),
        vulnerability_type=vulnerability.types[0],
        input="exact prompt",
    )
    seen = []

    class Metric:
        score = None
        reason = None
        evaluation_cost = None

        async def a_measure(self, received):
            seen.append(received)
            self.score = 1
            self.reason = "deterministic"

    hooks = FrameworkExecutionHooks(
        identity="metric-hooks",
        metric_factory=lambda context: (
            seen.append(context.vulnerability) or Metric()
        ),
    )
    context = hooks.create_context(framework)
    context.start()
    context.emit(context.event_for("framework_started"))
    context.emit(
        context.event_for(
            "attack_enhanced",
            member=framework.attacks[0],
            transformed_prompt=test_case.input,
            execution_item=test_case,
        )
    )
    result = await RedTeamer(
        simulator_model=model,
        evaluation_model=model,
    )._a_attack(
        model_callback=lambda prompt: asyncio.sleep(
            0, result=RTTurn(role="assistant", content="target response")
        ),
        simulated_test_case=test_case,
        vulnerability=vulnerability.get_name(),
        vulnerability_type=vulnerability.types[0],
        vulnerabilities=framework.vulnerabilities,
        ignore_errors=False,
        execution_context=context,
    )
    context.close()

    assert seen[0] is vulnerability
    assert seen[1] is test_case
    assert result.score == 1
    assert (
        vulnerability._get_metric.__func__
        is vulnerability.__class__._get_metric
    )


def test_construction_with_hooks_and_bindings_performs_no_external_work(
    monkeypatch,
):
    def unexpected(*args, **kwargs):
        raise AssertionError("unexpected external work")

    monkeypatch.setattr("socket.socket.connect", unexpected)
    monkeypatch.setattr("requests.sessions.Session.request", unexpected)
    monkeypatch.setattr("builtins.open", unexpected)
    model = DeterministicModel("model")
    binding = FrameworkRuntimeBinding(
        identity="no-io",
        simulator_model=model,
        evaluation_model=model,
    )
    framework = MITRE(categories=["reconnaissance"], runtime_binding=binding)
    FrameworkExecutionHooks(identity="no-io").create_context(framework)
    assert model.calls == []
