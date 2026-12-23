# Changelog

## 1.1.0

- Added fresh OWASP ASI and MITRE framework object graphs backed by immutable
  definitions and stable canonical configuration descriptions.
- Added non-mutating runtime bindings and execution hooks while preserving
  default execution and scoring behavior.
- Hardened lifecycle object identity, event ordering, replay/forgery rejection,
  and concurrent execution isolation.
- Made telemetry lazy and opt-out-first, with an explicit supported dependency
  range of `sentry-sdk >=2.0.0,<4.0.0`.
- Retained the legacy OWASP ASI and MITRE category views as deprecated,
  fresh-producing compatibility APIs.

The 10 tests marked `provider_integration` require authorized provider
credentials and were not part of the provider-free release gate. This release
does not claim live-target validation of OWASP or MITRE controls.
