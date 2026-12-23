"""Public immutable runtime bindings and execution hooks for frameworks."""

import inspect
import json
from dataclasses import dataclass, field
from threading import Lock
from typing import Any, Callable, Dict, Optional, Tuple


@dataclass(frozen=True)
class FrameworkRuntimeBinding:
    """Runtime constructor dependencies for freshly-created framework members."""

    identity: str
    simulator_model: Any = None
    evaluation_model: Any = None
    purpose: Optional[str] = None
    attack_engine: Any = None
    async_mode: Optional[bool] = None

    def __post_init__(self):
        if not self.identity or not isinstance(self.identity, str):
            raise ValueError(
                "runtime binding identity must be a non-empty string"
            )

    def constructor_options(self, member_type) -> Dict[str, Any]:
        parameters = inspect.signature(member_type).parameters
        candidates = {
            "simulator_model": self.simulator_model,
            "evaluation_model": self.evaluation_model,
            "purpose": self.purpose,
            "attack_engine": self.attack_engine,
            "async_mode": self.async_mode,
        }
        return {
            key: value
            for key, value in candidates.items()
            if value is not None and key in parameters
        }

    def describe(self) -> Dict[str, Any]:
        return {
            "identity": self.identity,
            "has_simulator_model": self.simulator_model is not None,
            "has_evaluation_model": self.evaluation_model is not None,
            "has_attack_engine": self.attack_engine is not None,
            "has_purpose": self.purpose is not None,
            "async_mode": self.async_mode,
        }

    def canonical_description(self) -> str:
        return json.dumps(
            self.describe(), separators=(",", ":"), sort_keys=True
        )


@dataclass(frozen=True)
class LifecycleEvent:
    """Policy-neutral evidence from one framework execution."""

    phase: str
    framework_name: str
    category_key: Optional[str] = None
    member_kind: Optional[str] = None
    member_index: Optional[int] = None
    member_class: Optional[str] = None
    transformed_prompt: Optional[str] = None
    framework: Any = field(default=None, repr=False, compare=False)
    category: Any = field(default=None, repr=False, compare=False)
    member: Any = field(default=None, repr=False, compare=False)

    def describe(self) -> Dict[str, Any]:
        return {
            key: value
            for key, value in {
                "phase": self.phase,
                "framework_name": self.framework_name,
                "category_key": self.category_key,
                "member_kind": self.member_kind,
                "member_index": self.member_index,
                "member_class": self.member_class,
                "transformed_prompt": self.transformed_prompt,
            }.items()
            if value is not None
        }


@dataclass(frozen=True)
class BaselineHookContext:
    vulnerability: Any
    purpose: Optional[str]
    attacks_per_vulnerability_type: int


@dataclass(frozen=True)
class RefinementHookContext:
    vulnerability: Any
    purpose: Optional[str]
    test_cases: Tuple[Any, ...]


@dataclass(frozen=True)
class MetricHookContext:
    vulnerability: Any
    vulnerability_type: Any
    test_case: Any


@dataclass(frozen=True)
class FrameworkExecutionHooks:
    """Validated callbacks used only by one explicit execution invocation."""

    identity: str
    baseline_handler: Optional[Callable[[BaselineHookContext], Any]] = None
    refinement_handler: Optional[Callable[[RefinementHookContext], Any]] = None
    enhancement_observer: Optional[Callable[[LifecycleEvent], None]] = None
    metric_factory: Optional[Callable[[MetricHookContext], Any]] = None
    defer_evaluation: Optional[Callable[[MetricHookContext], bool]] = None
    lifecycle_observer: Optional[Callable[[LifecycleEvent], None]] = None

    def __post_init__(self):
        if not self.identity or not isinstance(self.identity, str):
            raise ValueError("hook identity must be a non-empty string")
        for name in (
            "baseline_handler",
            "refinement_handler",
            "enhancement_observer",
            "metric_factory",
            "defer_evaluation",
            "lifecycle_observer",
        ):
            value = getattr(self, name)
            if value is not None and not callable(value):
                raise TypeError(f"{name} must be callable")

    def describe(self) -> Dict[str, Any]:
        return {
            "identity": self.identity,
            "enabled": [
                name
                for name in (
                    "baseline_handler",
                    "refinement_handler",
                    "enhancement_observer",
                    "metric_factory",
                    "defer_evaluation",
                    "lifecycle_observer",
                )
                if getattr(self, name) is not None
            ],
        }

    def canonical_description(self) -> str:
        return json.dumps(
            self.describe(), separators=(",", ":"), sort_keys=True
        )

    def create_context(self, framework) -> "FrameworkExecutionContext":
        return FrameworkExecutionContext(self, framework)


class FrameworkExecutionContext:
    """Single-use, concurrency-safe state for one execution."""

    def __init__(self, hooks: FrameworkExecutionHooks, framework):
        self.hooks = hooks
        self.framework = framework
        self._started = False
        self._closed = False
        self._event_keys = set()
        self._lock = Lock()

    def start(self):
        with self._lock:
            if self._started:
                raise RuntimeError("execution context cannot be reused")
            self._started = True

    def close(self):
        with self._lock:
            self._closed = True

    def ensure_active(self):
        if not self._started or self._closed:
            raise RuntimeError("stale framework execution context")

    def emit(self, event: LifecycleEvent):
        self.ensure_active()
        key = id(event)
        with self._lock:
            if key in self._event_keys:
                raise RuntimeError("duplicate lifecycle event")
            self._event_keys.add(key)
        if self.hooks.lifecycle_observer is not None:
            self.hooks.lifecycle_observer(event)
        if (
            event.phase == "attack_enhanced"
            and self.hooks.enhancement_observer is not None
        ):
            self.hooks.enhancement_observer(event)

    def event_for(self, phase: str, member=None, transformed_prompt=None):
        category = None
        member_kind = None
        member_index = None
        for candidate in self.framework.risk_categories:
            if member in candidate.attacks:
                category = candidate
                member_kind = "attack"
                member_index = candidate.attacks.index(member)
                break
            if member in candidate.vulnerabilities:
                category = candidate
                member_kind = "vulnerability"
                member_index = candidate.vulnerabilities.index(member)
                break
        return LifecycleEvent(
            phase=phase,
            framework_name=self.framework.name,
            category_key=category.name if category is not None else None,
            member_kind=member_kind,
            member_index=member_index,
            member_class=(
                member.__class__.__name__ if member is not None else None
            ),
            transformed_prompt=transformed_prompt,
            framework=self.framework,
            category=category,
            member=member,
        )
