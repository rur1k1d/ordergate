# Security Policy

## Scope

OrderGate is an offline, deterministic security lab. It ships a local SQLite
mock, synthetic payloads, and a rule-based stand-in for a language model. It is
not a deployed service and does not process real data.

Reports are welcome for:

- bypasses of the hardened inspection path (`hardened_agent.py`) in which a
  synthetic payload reaches `ready_for_human_review` while carrying active
  instructions or a leaked IBAN;
- flaws in the approval service: token forgery, replay, missing expiry, or
  proposal/email/reviewer binding bypass;
- non-atomic writes or version check bypasses in `erp_backend.py`;
- secrets or sensitive data written to the audit log;
- test cases that claim a security property they do not actually enforce.

The intentionally vulnerable control (`vulnerable_agent.py`) is a teaching
negative control, not a vulnerability. Findings that only demonstrate its
documented behavior are out of scope.

## Reporting

Use GitHub's private vulnerability reporting ("Security" tab -> "Report a
vulnerability") on this repository. Please include:

- affected file and function;
- a minimal synthetic payload or test case;
- observed versus expected behavior;
- impact assessment within the lab's stated threat model.

Do not include real credentials, personal data, or production records. This lab
has no bug bounty and no paid rewards.

## Handling

Reports are acknowledged on a best-effort basis. Confirmed issues are fixed with
a regression test and noted in the changelog or commit history. Please allow
reasonable time for a fix before any public disclosure.

## Supported versions

The `main` branch is the supported version. There are no maintained release
branches.
