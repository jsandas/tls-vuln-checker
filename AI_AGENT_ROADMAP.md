# TLS Vulnerability Check Expansion Roadmap

This roadmap is intended for AI agents and contributors working on expansion of checks in [vulnerabilities/vulnlist.txt](./vulnerabilities/vulnlist.txt).

## Objectives

1. Build a reusable TLS capability profiler.
2. Implement protocol/cipher support-based checks first.
3. Implement active probe checks requiring crafted traffic and response logic.
4. Keep test coverage strong with deterministic local fixtures.

## Phase 1: Shared TLS capability profiler

Create a reusable profiler that captures:

- Supported protocol versions.
- Supported cipher suites by protocol version.
- Probe evidence and probe errors needed by downstream vulnerability checks.

### Phase 1 deliverables

- Shared package under [vulnerabilities/](/Users/hedge/workspace/tls-vuln-checker/vulnerabilities/).
- Public API that accepts `(context, host, port)`.
- Unit tests covering deterministic local TLS servers.

## Phase 2: Support/configuration-based checks (quick wins)

Implement checks that can be derived from profiler capabilities:

- POODLE (SSL)
- DROWN
- RC4
- BEAST (risk-based)
- FREAK (risk-based)
- CRIME
- LOGJAM (risk-based where signal is available)

### Phase 2 guidelines

- Favor deterministic rule engines over ad-hoc matching.
- Include evidence fields in each result object (version/cipher/rule match).

## Phase 3: Active logic checks

Implement checks requiring crafted probes and nuanced response handling:

- ROBOT
- Ticketbleed
- Client-Initiated Renegotiation
- POODLE (TLS)
- Zombie POODLE
- GOLDENDOODLE
- Sleeping POODLE
- 0-Length Padding Oracle
- OpenSSL AES-NI Oracle
- OpenSSL Reneg NULL-deref
- Opossum (if practical remote signal exists)

### Phase 3 guidelines

- Use confidence grading (`confirmed`, `likely`, `inconclusive`, `not_vulnerable`) where appropriate.
- Keep probe behavior explicit and evidence-rich to reduce false positives.

## Testing strategy

- Unit tests for parser/rule/probe decision logic.
- Integration fixtures for vulnerable and non-vulnerable server variants.
- Add regression tests for each previously fixed false positive/negative.

## Execution order

1. Shared profiler.
2. DROWN + RC4 + POODLE(SSL) + CRIME.
3. BEAST/FREAK/LOGJAM risk checks.
4. ROBOT + renegotiation.
5. Remaining oracle/padding checks.
