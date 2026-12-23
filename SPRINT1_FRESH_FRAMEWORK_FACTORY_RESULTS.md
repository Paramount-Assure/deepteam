# Sprint 1: Fresh Framework Object Factory

## Scope and baseline

- Repository: `https://github.com/Paramount-Assure/deepteam.git`
- Baseline: `main` at `2fd3445c5bb2070ce09834f66f1622eb914f6f46`
- Implementation branch: `feature/fresh-framework-object-factory`
- Baseline package version: `1.0.9`
- Frameworks changed: `OWASP_ASI_2026` and `MITRE`
- Explicitly out of scope: SecMate, scoring, providers, execution hooks,
  releases, and dependency-pin changes.

## Design

The module-level, already-constructed category graphs were replaced as the
framework construction source with frozen `CategoryDefinition` and
`MemberDefinition` values. Definitions retain:

- category key, display name, and description;
- attack class, order, weight, role, persona, and explicit options; and
- vulnerability class, order, subtype list, custom name, and criteria.

Every framework constructor resolves requested keys against the immutable
definitions and invokes the trusted attack and vulnerability constructors
directly. It does not copy, clone, pickle, serialize, or mutate a prior
instance. Framework aggregate lists are newly allocated.

Unknown category keys now raise `ValueError` instead of silently producing an
incomplete framework. Caller-provided category lists are copied.

## Public API

- `framework.describe_configuration()` returns a stable plain-data
  description.
- `framework.canonical_description()` returns stable, sorted, compact JSON.
- Constructed categories, attacks, and vulnerabilities expose the same two
  methods for their own configuration.
- `CategoryDefinition` and `MemberDefinition` are exported from
  `deepteam.frameworks`.
- `OWASP_ASI_CATEGORY_DEFINITIONS` and `MITRE_CATEGORY_DEFINITIONS` are the
  immutable definition exports.

Descriptions contain public class/module names and explicit constructor
options. They exclude runtime model clients, credentials, generated
conversation IDs, mutable execution state, and memory addresses.

## Backward compatibility

Ordinary `OWASP_ASI_2026(...)`, `MITRE(...)`, names, descriptions, category
keys, ordering, member classes, subtype meaning, and defaults are preserved.

`OWASP_ASI_CATEGORIES` and `MITRE_CATEGORIES` remain importable as deprecated
sequence views. Access emits `DeprecationWarning`, and each iteration or index
access constructs fresh categories rather than exposing mutable singletons.
Consumers should migrate to framework construction or immutable
`*_CATEGORY_DEFINITIONS`.

## Verification

Focused tests cover:

- repeated and concurrent construction identity isolation;
- all 10 OWASP ASI and 6 MITRE categories and ordered members;
- pinned canonical configuration digests;
- mutation isolation;
- strict unknown-key rejection;
- hash-seed-stable, address-free descriptions;
- no network, provider, telemetry, or filesystem-write calls during
  construction; and
- deprecated-export and existing API compatibility.

### Results

- Focused fresh-factory suite:
  `pytest tests/test_frameworks/test_fresh_framework_factories.py -q`
  — **16 passed**, 0 skipped, 4 dependency deprecation warnings.
- Affected framework suites without execution/provider integration:
  `pytest test_mitre.py test_owasp_top_10_asi.py
  test_fresh_framework_factories.py -q -k "not framework_with_red_team"`
  — **44 passed**, 2 deselected, 26 warnings.
- Complete framework suite: **92 passed, 9 failed, 0 skipped**. All nine
  failures are pre-existing execution tests that initialize DeepEval's
  default OpenAI simulator and fail because `OPENAI_API_KEY` is absent:
  Aegis sync/async, BeaverTails sync/async, EU AI Act, MITRE, NIST,
  OWASP Top 10, and OWASP ASI 2026. No provider request was made.
- Changed-file Black check: passed (11 files unchanged).
- Repository-wide Black check: failed because 51 pre-existing files would be
  reformatted; none were changed as part of this sprint.
- `python -m compileall -q deepteam tests/test_frameworks`: passed.
- `python -m build`: passed; built the `1.0.9` sdist and wheel.
- `twine check dist/*`: passed for both artifacts.
- `git diff --check`: passed. Git emitted Windows line-ending notices for
  seven modified files (LF will be replaced by CRLF when Git next writes
  them).

Warnings observed:

- `pytest-asyncio`: `asyncio_default_fixture_loop_scope` is unset.
- DeepEval: `LLMTestCaseParams` is deprecated.
- DeepEval: `GPTModel` is deprecated.
- Expected `DeprecationWarning` messages for legacy
  `MITRE_CATEGORIES` and `OWASP_ASI_CATEGORIES` accesses.
- Editable installation initially exposed an existing metadata gap:
  `deepteam.telemetry` imports undeclared `sentry_sdk`. `sentry-sdk` was
  installed only in the repository-local validation virtual environment;
  package metadata was not changed.

## Package/version recommendation

Recommend a patch release after maintainer review because existing constructor
calls retain their behavior while fixing object ownership and adding
introspection APIs. A maintainer must choose the exact version; this sprint
does not alter `1.0.9` or publish artifacts.

## Migration notes

Downstream consumers should replace iteration over mutable
`OWASP_ASI_CATEGORIES` or `MITRE_CATEGORIES` with a fresh framework instance.
Consumers that need configuration-only bindings should use
`describe_configuration()` or `canonical_description()` and should not inspect
runtime object internals.

## Unresolved release decisions

- Exact patch version and changelog entry.
- Whether the deprecated compatibility sequences remain for one or more
  release cycles.
- Pull-request approvals, CI policy, and release ownership.
