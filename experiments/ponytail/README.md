# Ponytail baseline vs simplified experiment

- Baseline repository commit: 95919416fc9e3413305a577fb0a0da7d335f4115
- Baseline target: agent-lab/dorker_agent/remote_audit_service.py
- Baseline blob SHA: 891ef1ff11982e5802d136ceefec2eaa0ca15cb6
- Baseline target size: 1,081 lines / 55,738 bytes
- Dedicated tests: agent-lab/tests/test_remote_audit_service.py
- Baseline test execution: GitHub Actions workflow Dorker Agent Lab CI
- Source branch: experiment/ponytail-comparison

## Comparison gates

The simplified candidate must preserve all existing contract and security behavior.
Compare identical test commands and environment. Record test counts, runtime, warnings,
coverage where available, source LOC/bytes, imports/dependencies, and architecture findings.
No candidate is accepted if it weakens authentication, default-deny authorization,
approval evidence, replay prevention, idempotency, hash-chain integrity, request bounds,
rate limiting, concurrency controls, or SQLite transaction semantics.

This experiment branch is isolated. Do not merge it automatically.
