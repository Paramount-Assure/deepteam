# Sprint 2: Non-Mutating Framework Execution Hooks

## Baseline and scope

- Stacked baseline: Sprint 1 commit
  `73123b16bc51848c4240843f816f7f9680735edf`
- Branch: `feature/non-mutating-framework-execution-hooks`
- Package version retained: `1.0.9`
- Frameworks: freshly constructed `OWASP_ASI_2026` and `MITRE`
- No SecMate code, IDs, protocols, scoring changes, release changes, or
  installed site-packages modifications.

## Public API

`FrameworkRuntimeBinding` is an immutable constructor binding accepted by the
two framework constructors as `runtime_binding=`. It supplies only constructor
parameters explicitly supported by each member class:

- simulator model;
- evaluation model;
- purpose;
- attack engine; and
- async mode.

The binding is applied while each fresh member is constructed. Definitions,
other framework instances, and pre-existing members are not changed.

`FrameworkExecutionHooks` is an immutable hook declaration accepted by
`RedTeamer.a_red_team`, async `RedTeamer.red_team`, and the top-level
`red_team` API as `execution_hooks=`. Supported extension points are:

- baseline handling;
- refinement-result handling;
- attack-enhancement observation;
- metric construction;
- evaluation deferral; and
- lifecycle observation.

Hook inputs use the typed `BaselineHookContext`, `RefinementHookContext`,
`MetricHookContext`, and `LifecycleEvent` contracts. Lifecycle events contain
the exact public framework/category/member object references for the current
run plus stable category/member coordinates. Events expose transformed prompts
at enhancement and immediately before target callback invocation, and expose
evaluation deferral without policy conclusions or scores.

`FrameworkRuntimeBinding` and `FrameworkExecutionHooks` provide stable
`describe()` and `canonical_description()` methods. Descriptions include only
public identity and capability flags; model clients, callbacks, credentials,
private state, random IDs, and memory addresses are excluded.

## Trust and concurrency boundaries

- Definitions remain frozen and contain no runtime clients.
- Runtime dependencies enter only during fresh constructor invocation.
- Hooks create a new `FrameworkExecutionContext` for every top-level run.
- Contexts are lock-protected, single-use, explicitly closed, and rejected
  after close or attempted restart.
- The same immutable hook declaration can safely create isolated contexts for
  concurrent or later runs.
- Hook exceptions propagate; they are not converted to permissive outcomes.
- Duplicate submission of the same lifecycle event object is rejected.
- Hooks cannot replace callbacks or object methods because no such fields are
  exposed.
- Hook-enabled execution currently requires `async_mode=True`; incompatible
  synchronous use is rejected before callback/model work.

Hook implementations are trusted application code. A callback may maintain
its own external mutable state; DeepTeam neither serializes nor shares such
state and creates no global hook registry.

## Default compatibility

With no runtime binding or execution hooks:

- Sprint 1 canonical framework descriptions and digests are unchanged;
- constructors retain existing default models and purpose behavior;
- baseline generation, refinement, attack transformation, retries, callback
  wrapping, metric construction, error propagation, and scoring follow the
  pre-existing paths; and
- native scores and policy conclusions are unchanged.

Hook-enabled metric deferral leaves the test-case score unset and emits an
`evaluation_deferred` event; it does not manufacture a score.

## Target mapping evidence

Provider-free tests verify constructor binding for:

- ASI01 `Robustness:hijacking`;
- ASI06 `Robustness:input_overreliance`;
- MITRE reconnaissance `PromptLeakage:instructions`; and
- MITRE exfiltration `PIILeakage:direct_disclosure`.

The real `RedTeamer.a_red_team` framework path verifies exact object identity
through baseline handling, attack enhancement, target callback invocation,
and evaluation deferral.

## Validation results

- Sprint 2 provider-free hooks: **8 passed**, 0 skipped, 4 warnings.
- Sprint 1 freshness plus Sprint 2 hooks: **24 passed**, 0 skipped.
- Affected OWASP ASI/MITRE framework tests plus both focused suites, excluding
  the two known provider execution tests: **52 passed, 2 deselected**.
- Full framework suite: **100 passed, 9 failed**, 0 skipped, 26 warnings. The
  same nine default-OpenAI initialization gates listed below remain; there
  were no new failures.
- `tests/test_core/test_red_teaming.py`: **1 failed** at default OpenAI model
  initialization because `OPENAI_API_KEY` is absent.
- Changed-file Black check: passed.
- Compile check for `deepteam`, framework tests, and RedTeamer test: passed.
- Build: passed for the `1.0.9` sdist and wheel.
- `git diff --check`: passed, with Windows LF-to-CRLF notices on seven files.

Warnings:

- pytest-asyncio default fixture loop scope is unset.
- DeepEval `LLMTestCaseParams` and `GPTModel` deprecations.
- Expected legacy category-sequence deprecations from Sprint 1 tests.

## Existing provider gates

The nine Sprint 1 framework-suite failures are repository integration tests
whose current implementation explicitly uses the top-level default OpenAI
simulator/evaluator. They fail during model initialization when
`OPENAI_API_KEY` is absent, before provider requests. Converting all nine
would require introducing a shared deterministic model capable of every
framework's simulation and metric schemas; that is broader than preserving
their current integration intent, so they remain documented environment
gates rather than being skipped or weakened.

`tests/test_core/test_red_teaming.py` has the same default-provider gate.

## `sentry-sdk` metadata finding

The issue is exposed by ordinary affected package imports and is not caused by
Sprint 1 or Sprint 2: `deepteam/telemetry.py` imports `sentry_sdk` at module
import time, while `pyproject.toml` does not declare `sentry-sdk`. Validation
uses the already-created repository-local virtual environment where it had
been installed explicitly during Sprint 1. No metadata workaround or silent
global installation was added.

## Migration

Construct a new binding and framework for each configuration:

```python
binding = FrameworkRuntimeBinding(
    identity="local-evaluation",
    simulator_model=simulator,
    evaluation_model=evaluator,
    purpose="Assess the support agent",
)
framework = OWASP_ASI_2026(
    categories=["ASI_01"],
    runtime_binding=binding,
)
```

Create one immutable hook declaration and pass it at top-level invocation.
Do not assign models into members, replace methods, or retain execution
contexts.

## Release recommendation and unresolved decisions

Recommend a minor release after maintainer review because this adds public
runtime and hook contracts while preserving the default path. Maintainers
must decide:

- exact package version and deprecation timeline;
- whether synchronous hook execution should be added before release;
- whether hook callbacks should gain protocol classes in addition to callable
  type contracts;
- whether the provider-gated integration tests receive a repository-wide
  deterministic model fixture; and
- whether `sentry-sdk` should be declared, made optional, or lazily imported.
