# Sprint 3: Framework Runtime Release Hardening

## Baseline and scope

- Stacked on Sprint 2 commit
  `63adcdd38b684328d204062bd97b4ea1e564e48e`.
- Branch: `feature/framework-runtime-release-hardening`.
- Sprint 1 and Sprint 2 commits were not rewritten.
- Package version remains `1.0.9`; no package was published.
- SecMate, `main`, and installed site-packages were not modified.

## Independent review findings and fixes

### Lifecycle security

Sprint 2 used equality membership and bare Python object IDs for replay
detection. Equality-compatible objects could therefore impersonate members,
and object-ID reuse was not a durable event capability.

Sprint 3:

- resolves categories, attacks, and vulnerabilities exclusively with `is`;
- rejects non-member and wrong-framework references;
- issues each event from its active context with an unforgeable context token
  and monotonic sequence;
- rejects forged, cross-context, replayed, stale, and post-close events;
- associates enhancement, target, and evaluation events with the exact
  execution item;
- rejects target prompts before enhancement, evaluation before target,
  duplicate target prompts for one execution item, invalid member kinds, and
  successful completion after failure;
- keeps lifecycle counters, state, issued sequences, and execution-item state
  behind one context lock; and
- closes idempotently on success, failure, exception, or cancellation.

Observer exceptions mark the context failed and closed before propagating.
Cancellation does not emit framework completion.

### Lifecycle state machine

1. `created`
2. `start()` → `started`
3. context-issued `framework_started` → `running`
4. zero or more member events:
   - `baseline_completed`
   - `refinement_completed`
   - `attack_enhanced`
   - `target_prompt`
   - exactly one of `evaluation_deferred` or `evaluation_completed`
5. `framework_completed` → `completed`
6. `close()` → `closed`

Failure transitions directly to `closed`; no further event creation or
emission is accepted.

### Factory and canonical configuration

- Lists, tuples, and mappings now use distinct immutable internal
  representations and materialize back to their exact container kinds.
- Nested combinations round-trip without turning mappings or tuples into
  lists.
- Duplicate category keys are rejected.
- Canonical descriptions remain sorted, hash-seed stable, and exclude runtime
  clients, callbacks, credentials, generated IDs, and addresses.
- Existing pinned framework canonical digests remain unchanged.

### Runtime binding validation

- Only explicit named constructor parameters are eligible; `*args` and
  `**kwargs` do not authorize injection.
- `required_options` provides fail-closed requirements and rejects unsupported
  members before construction/model work.
- Runtime values cannot replace declarative options unless
  `allow_declarative_override=True` is explicitly selected.
- Runtime binding still changes only the documented simulator/evaluator,
  purpose, attack-engine, and async constructor dependencies.

### Hook validation

- Metric creation and evaluation deferral are mutually exclusive.
- Baseline and refinement hooks must return a list or tuple of `RTTestCase`
  objects for the exact selected vulnerability and subtype.
- Hook-returned framework members or callbacks cannot replace the selected
  objects.
- Deferral leaves scores unset and emits no policy conclusion.
- Hook exceptions propagate and prevent callback continuation.

## Telemetry/package metadata decision

Telemetry imports `sentry_sdk` unconditionally and uses it for configured
error reporting. This is required package behavior rather than a purely
optional feature, so `sentry-sdk >=2.0.0` is now declared in package metadata.
This removes reliance on a manually installed transitive/undeclared package
without changing telemetry defaults.

## Provider-free and provider integration gates

The ten credential-dependent repository tests retain their original
assertions and are classified with `provider_integration`; they are not
unconditionally skipped. The default gate excludes that marker:

```text
pytest -m "not skip_test and not provider_integration"
```

A credentialed CI job should run:

```text
pytest -m provider_integration
```

with explicitly provisioned provider credentials. Deterministic offline
end-to-end tests cover fresh OWASP ASI and MITRE execution, enhancement,
callback prompts, member identity, and evaluation deferral.

## Compatibility impact

- Default no-binding/no-hook framework definitions, construction, simulation,
  scoring, retries, callback wrapping, and failures remain unchanged.
- Duplicate category lists now fail instead of repeating categories.
- Ambiguous metric-factory-plus-deferral hook declarations now fail.
- Runtime declarative overrides now require explicit authorization.
- Lifecycle events are context capabilities and cannot be caller-forged.
- `sentry-sdk` becomes an explicit required dependency.

## Test matrix

- Sprint 1 + Sprint 2 + hardening focused tests: **34 passed**, 0 failures.
- Combined provider-free framework and RedTeamer gate: **110 passed,
  10 provider integrations deselected**, 0 failures.
- Compile check: passed.
- Package build: passed for wheel and sdist.
- Changed-file Black: passed for 14 affected Python files.
- `git diff --check`: passed with the documented Windows line-ending notices.
- Twine validation: passed for wheel and sdist.
- Fresh wheel environment: dependency installation passed, including the
  newly declared `sentry-sdk`; importing `deepteam.telemetry`, fresh factory
  exports, runtime bindings, hooks, and constructing OWASP ASI/MITRE passed
  from the installed artifact rather than the checkout.
- Fresh sdist environment: source build, dependency installation, telemetry
  import, all new public exports, and OWASP ASI/MITRE construction passed from
  installed site-packages.

Warnings remain the existing pytest-asyncio loop-scope warning, DeepEval
`LLMTestCaseParams`/`GPTModel` deprecations, Sprint 1 compatibility
deprecations, and Windows line-ending notices.

## Release checklist

- [x] Immutable fresh definitions
- [x] Runtime bindings and execution hooks exported
- [x] Identity-only lifecycle membership
- [x] Replay/forgery/order/cancellation tests
- [x] Provider-free default framework gate
- [x] Explicit provider integration marker
- [x] Declared telemetry dependency
- [x] Wheel and sdist build
- [ ] Maintainer selects and applies the release version
- [ ] Credentialed provider CI job passes
- [ ] Maintainer reviews deprecation timeline and synchronous-hook policy
- [ ] Merge and publication approval

## Recommendation and unresolved decisions

Recommend a **minor release** because Sprint 2 adds public runtime and hook
APIs and Sprint 3 hardens their contracts. Maintainers must select the exact
version, expected to be the next minor after `1.0.9`, and decide:

- whether synchronous hooks are required before release;
- credential ownership and schedule for provider integration CI;
- compatibility duration for deprecated category views; and
- whether lifecycle callback protocols should become formal `Protocol`
  classes in a later release.
