import asyncio
from dataclasses import replace

import pytest

from deepteam.framework_runtime import (
    FrameworkExecutionHooks,
    FrameworkRuntimeBinding,
    LifecycleEvent,
)
from deepteam.frameworks import MITRE, OWASP_ASI_2026
from deepteam.frameworks.definitions import member
from deepteam.test_case import RTTestCase


class EqualitySubstitute:
    def __eq__(self, other):
        return True


def _started_context(framework):
    context = FrameworkExecutionHooks(identity="hardening").create_context(
        framework
    )
    context.start()
    context.emit(context.event_for("framework_started"))
    return context


def test_equality_compatible_substitute_is_not_a_framework_member():
    context = _started_context(MITRE(categories=["reconnaissance"]))
    with pytest.raises(ValueError, match="does not belong"):
        context.event_for("attack_enhanced", member=EqualitySubstitute())


def test_cross_context_forged_and_replayed_events_are_rejected():
    framework = MITRE(categories=["reconnaissance"])
    first = _started_context(framework)
    second = _started_context(framework)
    event = first.event_for(
        "attack_enhanced",
        member=framework.attacks[0],
        transformed_prompt="prompt",
        execution_item=object(),
    )
    with pytest.raises(RuntimeError, match="cross-context"):
        second.emit(event)
    forged = LifecycleEvent(
        phase="framework_completed",
        framework_name=framework.name,
        framework=framework,
    )
    with pytest.raises(RuntimeError, match="forged"):
        first.emit(forged)
    first.emit(event)
    with pytest.raises(RuntimeError, match="replayed"):
        first.emit(event)
    replay = replace(event)
    with pytest.raises(RuntimeError, match="replayed"):
        first.emit(replay)


def test_lifecycle_order_and_wrong_framework_are_rejected():
    framework = OWASP_ASI_2026(categories=["ASI_01"])
    context = FrameworkExecutionHooks(identity="order").create_context(
        framework
    )
    context.start()
    with pytest.raises(RuntimeError, match="out of order"):
        context.emit(
            context.event_for(
                "target_prompt",
                member=framework.vulnerabilities[0],
                transformed_prompt="prompt",
                execution_item=object(),
            )
        )
    context.emit(context.event_for("framework_started"))
    wrong = context.event_for("framework_completed")
    object.__setattr__(wrong, "framework", MITRE(categories=["impact"]))
    with pytest.raises(RuntimeError, match="wrong framework"):
        context.emit(wrong)


def test_duplicate_categories_are_rejected():
    with pytest.raises(ValueError, match="Duplicate"):
        MITRE(categories=["impact", "impact"])
    with pytest.raises(ValueError, match="Duplicate"):
        OWASP_ASI_2026(categories=["ASI_01", "ASI_01"])


def test_nested_options_round_trip_with_exact_container_types():
    class Constructor:
        def __init__(self, option):
            self.option = option

    definition = member(
        Constructor,
        option={
            "list": [1, ("tuple", {"nested": [2, 3]})],
            "tuple": ("value",),
        },
    )
    instance = definition.instantiate()
    described = definition.describe()["options"]["option"]

    assert isinstance(instance.option, dict)
    assert isinstance(instance.option["list"], list)
    assert isinstance(instance.option["list"][1], tuple)
    assert isinstance(instance.option["list"][1][1], dict)
    assert isinstance(instance.option["tuple"], tuple)
    assert described == instance.option


def test_runtime_binding_rejects_required_and_declarative_overrides():
    class Explicit:
        def __init__(self, simulator_model=None):
            self.simulator_model = simulator_model

    class CatchAll:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

    required = FrameworkRuntimeBinding(
        identity="required",
        simulator_model=object(),
        required_options=("simulator_model",),
    )
    with pytest.raises(TypeError, match="explicitly support"):
        required.constructor_options(CatchAll)
    with pytest.raises(ValueError, match="override declarative"):
        required.constructor_options(
            Explicit, declarative_options=("simulator_model",)
        )


def test_invalid_hook_result_collections_are_rejected():
    framework = MITRE(categories=["reconnaissance"])
    vulnerability = framework.vulnerabilities[0]
    from deepteam.attacks.attack_simulator import AttackSimulator

    with pytest.raises(TypeError, match="list or tuple"):
        AttackSimulator._validate_hook_test_cases(
            "not cases", vulnerability, "baseline_handler"
        )
    wrong = RTTestCase(
        vulnerability="wrong",
        vulnerability_type=vulnerability.types[0],
        input="prompt",
    )
    with pytest.raises(ValueError, match="another vulnerability"):
        AttackSimulator._validate_hook_test_cases(
            [wrong], vulnerability, "refinement_handler"
        )


def test_metric_factory_and_deferral_are_mutually_exclusive():
    with pytest.raises(ValueError, match="mutually exclusive"):
        FrameworkExecutionHooks(
            identity="ambiguous",
            metric_factory=lambda context: None,
            defer_evaluation=lambda context: True,
        )


@pytest.mark.asyncio
async def test_cancellation_closes_without_successful_completion():
    framework = MITRE(categories=["reconnaissance"])
    events = []
    context = FrameworkExecutionHooks(
        identity="cancel",
        lifecycle_observer=events.append,
    ).create_context(framework)

    async def operation():
        context.start()
        context.emit(context.event_for("framework_started"))
        try:
            await asyncio.Event().wait()
            context.emit(context.event_for("framework_completed"))
        finally:
            context.close()

    task = asyncio.create_task(operation())
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert [event.phase for event in events] == ["framework_started"]
    with pytest.raises(RuntimeError, match="stale"):
        context.event_for("framework_completed")
