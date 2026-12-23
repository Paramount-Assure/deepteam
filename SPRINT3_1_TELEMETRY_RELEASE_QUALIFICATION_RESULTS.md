# Sprint 3.1: Telemetry Release Qualification

## Scope and baseline

- Stacked baseline:
  `46d1b105f89a5124d492943520aeba5e16730cde`.
- Branch: `feature/telemetry-release-qualification`.
- Sprint 1–3 commits were not rewritten.
- Package version remains `1.0.9`; no merge, tag, publication, SecMate change,
  or final release-version selection was performed.
- Framework behavior, attacks, scoring, runtime hooks, and security claims were
  not changed.

## Reproduced failure and root cause

With telemetry not opted out and locally installed `sentry-sdk 3.1.0`,
`python -c "import deepteam"` failed during import:

```text
TypeError: Unknown option 'profiles_sample_rate'
```

No telemetry request was sent. The failure occurred while Sentry validated
constructor options. Inspection of the installed 3.1.0 package's
`sentry_sdk.client._get_options` and `sentry_sdk.consts.DEFAULT_OPTIONS`
confirmed that `profiles_sample_rate` and `send_default_pii` are not accepted
3.1.0 options. `traces_sample_rate`, `attach_stacktrace`,
`default_integrations`, and `transport` remain supported.

The original module also initialized Sentry, OpenTelemetry's batch exporter,
PostHog, public-IP discovery, and optional exception handling during import.
That made ordinary imports perform configuration, network setup, and worker
creation before application consent.

## Dependency and initialization policy

Sentry remains a mandatory dependency and is bounded to:

```text
sentry-sdk >=2.0.0,<4.0.0
```

The lower boundary and current resolved 3.x version were both installed and
tested from the built wheel. The upper bound prevents an unqualified future
major version. `profiles_sample_rate` and `send_default_pii` were removed.
Only options verified across 2.0.0 and 3.1.0 are used.

Telemetry initialization is now:

- explicit through `initialize_telemetry`;
- lazy, with no Sentry import from `deepteam.telemetry` itself;
- protected by a process-local reentrant lock;
- idempotent for repeated and concurrent calls;
- disabled before SDK import when `DEEPTEAM_TELEMETRY_OPT_OUT=YES`;
- represented by typed configuration and initialization errors;
- cleanly flushable and closeable through idempotent `shutdown_telemetry`;
- testable with Sentry's supported in-memory transport contract.

Import, framework construction, and RedTeamer setup do not initialize
telemetry, whether the opt-out variable is set or unset. An opt-out set after
module import but before explicit initialization still takes precedence.

## Privacy boundary

The existing public context-manager names and event names remain:

- `capture_red_teamer_run` / `Invoked redteamer`;
- `capture_guardrail_run` / `Invoked guardrail`.

Only those fixed event names are emitted after explicit initialization.
Vulnerability names, attack names, framework names, guard names, public IP,
provider keys, target credentials, prompts, model responses, runtime clients,
hook objects, and assessment evidence are not recorded. Existing function
arguments remain accepted for source compatibility but are deliberately not
forwarded to Sentry.

Import-time OpenTelemetry, PostHog, IP-discovery, filesystem identity, and
exception-hook setup were removed. This narrows rather than broadens
collection.

## Verification

Commands used the repository venv with isolated `PYTHONPYCACHEPREFIX` values
because its pre-existing OpenAI bytecode cache produced `bad marshal data`.
Installed site-packages were not changed to address that environment issue.

- `python -m pytest tests/test_telemetry.py -q`
  — **8 passed**, 7 warnings.
- Sprint 1–3 focused suites
  (`test_fresh_framework_factories.py`,
  `test_framework_execution_hooks.py`,
  `test_framework_runtime_hardening.py`)
  — **34 passed**, 7 warnings.
- Provider-free framework and RedTeamer gate:
  `pytest tests/test_frameworks tests/test_core/test_red_teaming.py
  -m "not skip_test and not provider_integration" -q`
  — **110 passed, 10 deselected**, 29 warnings.
- Credentialed collection:
  `pytest ... -m provider_integration --collect-only -q`
  — **10 collected, 110 deselected**. These tests were not executed because
  provider credentials and external-call authorization were not supplied.
- Import smoke with opt-out set and unset: passed without initialization.
- Metadata assertion for `sentry-sdk >=2.0.0,<4.0.0`: passed.
- Clean isolated build: wheel and sdist built successfully.
- Twine: wheel and sdist passed.
- Fresh wheel with `sentry-sdk 2.0.0`: opted-out import/framework smoke and
  enabled in-memory initialization/shutdown passed.
- Fresh wheel with `sentry-sdk 3.1.0`: opted-out import/framework smoke and
  enabled in-memory initialization/shutdown passed.
- Fresh sdist with `sentry-sdk 3.1.0`: source build, install, import, and
  OWASP ASI/MITRE construction passed from site-packages.
- `compileall`: passed.
- changed-file Black: passed after formatting.
- `git diff --check`: passed with Windows LF-to-CRLF notices.

Warnings were the existing pytest-asyncio loop-scope warning, DeepEval
deprecations, legacy category-view deprecations, and three pre-existing invalid
escape-sequence warnings surfaced by the clean bytecode cache.

## Release checklist and unresolved decisions

- [x] Reproduce Sentry 3.1.0 import failure without network telemetry
- [x] Remove import-time initialization and network/worker setup
- [x] Give opt-out precedence before Sentry initialization
- [x] Add thread-safe idempotent initialization and shutdown
- [x] Bound and test the mandatory Sentry dependency
- [x] Restrict telemetry payloads to fixed safe event names
- [x] Pass provider-free and artifact qualification
- [ ] Run the ten provider integrations in authorized credentialed CI
- [ ] Maintainer reviews telemetry opt-in policy and dependency range
- [ ] Maintainer selects the final semantic version
- [ ] Maintainer approves merge and publication

The existing minor-release recommendation remains appropriate because the
stack adds public framework runtime APIs. Maintainers retain ownership of the
exact version, merge, tag, and publication decisions.
