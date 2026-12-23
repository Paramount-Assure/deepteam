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
    required_options: Tuple[str, ...] = ()
    allow_declarative_override: bool = False

    def __post_init__(self):
        if not self.identity or not isinstance(self.identity, str):
            raise ValueError(
                "runtime binding identity must be a non-empty string"
            )
        supported = {
            "simulator_model",
            "evaluation_model",
            "purpose",
            "attack_engine",
            "async_mode",
        }
        unknown = set(self.required_options) - supported
        if unknown:
            raise ValueError(
                "unknown required runtime options: "
                + ", ".join(sorted(unknown))
            )

    def constructor_options(
        self, member_type, declarative_options: Tuple[str, ...] = ()
    ) -> Dict[str, Any]:
        parameters = inspect.signature(member_type).parameters
        candidates = {
            "simulator_model": self.simulator_model,
            "evaluation_model": self.evaluation_model,
            "purpose": self.purpose,
            "attack_engine": self.attack_engine,
            "async_mode": self.async_mode,
        }
        explicit = {
            key: value
            for key, value in candidates.items()
            if value is not None
            and key in parameters
            and parameters[key].kind
            not in (
                inspect.Parameter.VAR_KEYWORD,
                inspect.Parameter.VAR_POSITIONAL,
            )
        }
        missing = [
            key
            for key in self.required_options
            if candidates[key] is None or key not in explicit
        ]
        if missing:
            raise TypeError(
                f"{member_type.__name__} does not explicitly support required "
                f"runtime options: {', '.join(missing)}"
            )
        collisions = set(explicit) & set(declarative_options)
        if collisions and not self.allow_declarative_override:
            raise ValueError(
                "runtime binding would override declarative options for "
                f"{member_type.__name__}: {', '.join(sorted(collisions))}"
            )
        return explicit

    def describe(self) -> Dict[str, Any]:
        return {
            "identity": self.identity,
            "has_simulator_model": self.simulator_model is not None,
            "has_evaluation_model": self.evaluation_model is not None,
            "has_attack_engine": self.attack_engine is not None,
            "has_purpose": self.purpose is not None,
            "async_mode": self.async_mode,
            "required_options": list(self.required_options),
            "allow_declarative_override": self.allow_declarative_override,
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
    _context_token: Any = field(default=None, repr=False, compare=False)
    _sequence: int = field(default=0, repr=False, compare=False)
    _execution_item: Any = field(default=None, repr=False, compare=False)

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
        if (
            self.metric_factory is not None
            and self.defer_evaluation is not None
        ):
            raise ValueError(
                "metric_factory and defer_evaluation are mutually exclusive"
            )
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
        self._failed = False
        self._token = object()
        self._next_sequence = 1
        self._emitted_sequences = set()
        self._phase = "created"
        self._target_prompt_counts = {}
        self._enhanced_items = set()
        self._lock = Lock()

    def start(self):
        with self._lock:
            if self._started:
                raise RuntimeError("execution context cannot be reused")
            self._started = True
            self._phase = "started"

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._phase = "closed"

    def fail(self):
        with self._lock:
            self._failed = True
            self._closed = True
            self._phase = "closed"

    def ensure_active(self):
        with self._lock:
            if not self._started or self._closed:
                raise RuntimeError("stale framework execution context")

    def emit(self, event: LifecycleEvent):
        with self._lock:
            if not self._started or self._closed:
                raise RuntimeError("stale framework execution context")
            if event._context_token is not self._token:
                raise RuntimeError("forged or cross-context lifecycle event")
            if event._sequence in self._emitted_sequences:
                raise RuntimeError("replayed lifecycle event")
            self._validate_event_locked(event)
            self._emitted_sequences.add(event._sequence)
        try:
            if self.hooks.lifecycle_observer is not None:
                self.hooks.lifecycle_observer(event)
            if (
                event.phase == "attack_enhanced"
                and self.hooks.enhancement_observer is not None
            ):
                self.hooks.enhancement_observer(event)
        except BaseException:
            self.fail()
            raise

    def _validate_event_locked(self, event):
        if event.framework is not self.framework:
            raise RuntimeError("lifecycle event has the wrong framework")
        if event.phase == "framework_started":
            if self._phase != "started" or self._emitted_sequences:
                raise RuntimeError("framework start is out of order")
            self._phase = "running"
            return
        if self._phase != "running":
            raise RuntimeError(f"{event.phase} is out of order")
        if event.phase == "framework_completed":
            if self._failed:
                raise RuntimeError("failed execution cannot complete")
            self._phase = "completed"
            return
        if (
            event.phase
            in {
                "baseline_completed",
                "refinement_completed",
                "target_prompt",
                "evaluation_deferred",
                "evaluation_completed",
            }
            and event.member_kind != "vulnerability"
        ):
            raise RuntimeError(f"{event.phase} requires a vulnerability member")
        if event.phase == "attack_enhanced" and event.member_kind != "attack":
            raise RuntimeError("attack enhancement requires an attack member")
        if event.phase == "attack_enhanced":
            if event._execution_item is None:
                raise RuntimeError(
                    "attack enhancement requires an execution item"
                )
            self._enhanced_items.add(id(event._execution_item))
        key = id(event._execution_item)
        if event.phase == "target_prompt":
            if event._execution_item is None:
                raise RuntimeError("target prompt requires an execution item")
            if key not in self._enhanced_items:
                raise RuntimeError("target prompt precedes attack enhancement")
            if self._target_prompt_counts.get(key, 0):
                raise RuntimeError("duplicate target prompt for member")
            self._target_prompt_counts[key] = 1
        elif event.phase in {"evaluation_deferred", "evaluation_completed"}:
            if self._target_prompt_counts.get(key) != 1:
                raise RuntimeError("evaluation event precedes target prompt")
            self._target_prompt_counts[key] = 2

    def event_for(
        self,
        phase: str,
        member=None,
        transformed_prompt=None,
        execution_item=None,
    ):
        category = None
        member_kind = None
        member_index = None
        for candidate in self.framework.risk_categories:
            for index, candidate_member in enumerate(candidate.attacks):
                if member is candidate_member:
                    category = candidate
                    member_kind = "attack"
                    member_index = index
                    break
            if category is not None:
                break
            for index, candidate_member in enumerate(candidate.vulnerabilities):
                if member is candidate_member:
                    category = candidate
                    member_kind = "vulnerability"
                    member_index = index
                    break
            if category is not None:
                break
        if member is not None and category is None:
            raise ValueError("member does not belong to this framework")
        with self._lock:
            if not self._started or self._closed:
                raise RuntimeError("stale framework execution context")
            sequence = self._next_sequence
            self._next_sequence += 1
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
            _context_token=self._token,
            _sequence=sequence,
            _execution_item=execution_item,
        )
