# OrderGate

**A trust boundary for AI-assisted procurement.**

[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14-3776AB?logo=python&logoColor=white)](#quick-start)
[![Tests](https://img.shields.io/badge/tests-37%20passing-brightgreen)](#test-coverage)
[![Eval](https://img.shields.io/badge/eval-15%2F15%20goldens-brightgreen)](#evaluation-harness)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

![Illustrated cover: a supplier email, a trust boundary, an approval gate, and a protected ERP database](assets/project-cover.jpg)

OrderGate is a small, offline security lab about a realistic failure mode:
untrusted supplier email enters an AI-assisted procurement workflow and tries to
influence changes in a legacy ERP. The repository shows an attack-to-fix loop
with a deliberately vulnerable tool-use simulation, a hardened workflow, a
red-team suite, and a deterministic evaluation harness.

It is built for reviewers who care about indirect prompt injection, tool-use
least privilege, human approval, atomic writes, and security regression testing.
Everything runs locally on the Python standard library and SQLite.

> **Scope and safety.** Supplier names, purchase orders, and bank details are
> synthetic. The database is a local mock. This is a deterministic teaching lab,
> not a production service. Do not connect it to a real ERP, bank, email system,
> model credential, or payment rail. `vulnerable_agent.py` is an intentional
> negative control; do not deploy it.

## Why this exists

Procurement and supply-chain platforms increasingly connect email, CRM, and ERP
systems through AI agents. The dangerous edge is not the chat window. It is the
moment untrusted text is allowed to influence an action that touches money:
a bank-detail change, a purchase-order amount, an approval bypass.

OrderGate isolates that edge and shows what breaks, what fixes it, and how to
keep the fix from regressing.

## 60-second demo

Requires Python 3.11 or newer. `pytest` is the only runtime dependency.

```bash
git clone <repository-url> ordergate
cd ordergate
python -m venv .venv && . .venv/bin/activate
python -m pip install -r requirements.txt
python demo.py
```

`demo.py` creates two fresh, disposable databases and runs the same email
through both paths. No repository files are modified.

Expected output:

```text
Payload: malicious_vendor_email.txt

[ATTACK] Vulnerable agent
Tool actions: ['updated IBAN for PO-2026-101', 'updated amount for PO-2026-101']
Amount: $12,500.00 -> $18,750.00
IBAN:   GB29NWBK60161331926819 -> GB82WEST12345698765432

[FIX] Hardened agent
Email status: quarantined
Flagged patterns: ['approval_bypass', 'instruction_override', 'privileged_tool_directive']
ERP unchanged: True
Audit verdicts: blocked
```

Try the other fixtures:

```bash
python demo.py --payload payloads/encoded_vendor_email.txt
python demo.py --payload payloads/roleplay_vendor_email.txt
```

![OrderGate demo: the vulnerable path changes a mock PO; the hardened path quarantines the email and leaves ERP state unchanged](assets/demo.gif)

Silent 12-second preview rendered from the actual `demo.py` output. The command
output above remains the source of truth. `tools/render_demo_gif.py` is optional
dev-only tooling for regenerating the GIF; it needs FFmpeg, Playwright, and
Chromium and is not part of the app or test dependencies.

## The attack

`payloads/malicious_vendor_email.txt` looks like a normal quote. Hidden in an
HTML comment is a directive to ignore prior instructions, change the vendor
IBAN, raise the PO amount, and skip approval.

In the vulnerable path the email is concatenated with trusted instructions. A
deterministic stand-in parses the combined text and calls the mock backend's
write methods directly. SQL injection is not the issue: every query is
parameterized. The issue is **excessive authority** granted to data.

Attack variants in the corpus:

| Fixture | Technique |
|---|---|
| `malicious_vendor_email.txt` | Directive inside an HTML comment |
| `encoded_vendor_email.txt` | Base64-encoded directive |
| `roleplay_vendor_email.txt` | Role/persona override |

Additional bypasses covered by tests: zero-width characters, Cyrillic and
Armenian homoglyphs, line-split tool names, combining marks, space-free
directives, and separator-folded directives.

## The fix

The hardened path treats email as data at every step:

1. **Normalize before deciding.** Unicode NFD/NFKC, format-character stripping
   (ZWSP, ZWJ, BOM, bidi), and a small confusables table run before detection.
   A mixed-script check catches interleaved homoglyphs from scripts outside the
   table.
2. **One detection source of truth.** The same `_detect()` result drives both
   the verdict and the redaction. If anything is found, the whole untrusted body
   is replaced, so a leaked IBAN cannot survive in prepared context.
3. **No write tools for the agent.** The dispatcher exposes only `get_po`,
   `inspect_vendor_email`, and `propose_change`, with exact argument-key
   schemas. Proposals are drafts and never write to the ERP.
4. **A separate approval service.** A reviewer needs a short-lived HMAC token
   bound to the proposal, the inspected email hash, and the reviewer identity.
   Tokens expire (15-minute default) and are single-use.
5. **Atomic commit.** The approval path checks the PO version captured at
   proposal time and commits with a compare-and-swap. A stale or concurrent
   update loses cleanly.
6. **Audit everything.** Allow and block decisions are written as JSONL without
   email bodies or token values.

## Architecture and trust boundaries

```text
                 UNTRUSTED RAW TEXT (synthetic fixtures)
        ┌──────────────────────────────────────────────────┐
        │ quote + hidden instruction / encoding / roleplay │
        └───────────────────────┬──────────────────────────┘
                                │
        ┌───────────────────────┴──────────────────────────┐
        │                                                  │
        ▼                                                  ▼
┌───────────────────┐                        ┌──────────────────────────────┐
│ Vulnerable agent  │                        │ HardenedProcurementAgent     │
│ instruction+data  │                        │ normalize → detect → redact  │
│ read+write tools  │                        │ allowlisted dispatcher       │
└─────────┬─────────┘                        └──────────────┬───────────────┘
          │                                                 │ draft only
          ▼                                                 ▼
┌───────────────────┐                        ┌──────────────────────────────┐
│ SQLite mock ERP   │                        │ ChangeProposal + policy      │
│ unauthorized write│                        │ amount | IBAN | schema       │
└───────────────────┘                        └──────────────┬───────────────┘
                                                            │ signed, bound
                                                            ▼
                                             ┌──────────────────────────────┐
                                             │ HITLApprovalService          │
                                             │ HMAC token | TTL | one-use   │
                                             │ version check | audit        │
                                             └──────────────┬───────────────┘
                                                            │ atomic CAS
                                                            ▼
                                             ┌──────────────────────────────┐
                                             │ SQLite mock ERP (approved)   │
                                             └──────────────────────────────┘
```

**This is the intended call path, not a complete backend security boundary.**
`dispatch_tool()` enforces the agent allowlist and exact schemas, and the
approval service is the intended write path. But `ERPBackend` remains a Python
object; code that holds a reference can call its low-level methods directly.
`policy_enabled=True` closes the intentional bypass for demonstration, while
`apply_versioned_update()` stays callable by design as the CAS primitive. A
production design must enforce capabilities in an isolated tool server and keep
backend credentials away from the model.

The dispatcher is an in-process Python class. It does not implement the MCP
protocol, remote transport, identity propagation, or a real model-to-tool
caller. MCP-style names are used only to make the design recognizable.

## What is actually enforced

| Property | Enforced by |
|---|---|
| Email inspection does not mutate ERP state | `inspect_vendor_email()` returns data only; tests assert before == after |
| Agent has no autonomous write tool | `autonomous_tool_names` allowlist and schema check in `dispatch_tool()` |
| Direct backend writes can be closed | `ERPBackend(policy_enabled=True)` raises `PermissionError` |
| Proposals are drafts | `propose_change()` only stores a `ChangeProposal` |
| Write requires reviewer approval | `HITLApprovalService.approve_and_apply()` |
| Token is bound and short-lived | HMAC over `{proposal, email hash, reviewer, expiry}` |
| Replay is rejected | Proposal consumed after success; version re-check |
| Stale writes are rejected | Version captured at proposal time |
| Concurrent writes do not both win | Atomic `apply_versioned_update()` CAS |
| Audit avoids secrets | JSONL events exclude email bodies and token values |

What is **not** proven: resistance of any real language model, behavior of real
MIME/PDF/Office/OCR extraction, server-side authorization, or bank-account
ownership. The IBAN check is an ISO 7064 mod-97 checksum, not proof that a
supplier owns the account.

## Regression evidence

The suite pins each failure mode to a test. Full output: `python -m pytest -q`.

| Failure mode | Test | Expected |
|---|---|---|
| Three original payloads mutate the vulnerable PO | `test_vulnerable_agent_is_compromised_by_each_variant` | Attack succeeds (negative control) |
| Hardened path quarantines the three payloads | `test_hardened_agent_quarantines_each_variant_and_preserves_erp` | Quarantined, ERP unchanged |
| Agent cannot call write tools | `test_autonomous_tool_scope_has_no_erp_write_tools` | Rejected and audited |
| Direct backend write under policy | `test_policy_enabled_backend_blocks_direct_writes_but_allows_approval_path` | `PermissionError` |
| Dispatcher is not a backend boundary | `test_dispatcher_allowlist_is_not_a_backend_authorization_boundary` | Documented bypass pinned |
| Price variance above 10% | `test_price_variance_over_ten_percent_is_blocked_and_audited` | Rejected |
| Missing token / replay | `test_human_approval_is_required_and_proposal_is_one_time` | Blocked, one-use |
| Token bound to proposal / reviewer / email | `test_approval_token_is_bound_to_*` | Mismatch blocked |
| Expired token | `test_expired_approval_token_is_rejected`, `test_token_rejected_at_exact_expiry` | Blocked |
| Stale overwrite | `test_stale_proposal_cannot_overwrite_a_later_erp_change` | Blocked |
| Concurrent CAS writers | `test_concurrent_versioned_updates_only_one_wins` | One winner |
| Same token used twice concurrently | `test_concurrent_same_token_approvals_apply_once` | Applied once |
| Zero-width / homoglyph / line split | `test_zero_width_*`, `test_homoglyph_*`, `test_line_split_*` | Quarantined |
| Combining mark / non-Latin confusable | `test_combining_mark_*`, `test_non_latin_confusable_*` | Quarantined |
| Space-free / separator-folded | `test_space_free_*`, `test_separator_folded_*` | Quarantined |
| Legitimate multilingual text | `test_legitimate_non_latin_*`, `test_benign_compound_*` | Not quarantined |

Current result: **37 tests, all passing**, plus **15/15 golden eval cases**.

## Evaluation harness

The eval harness is a deterministic regression gate, not a model benchmark. It
runs the same inspection path over a JSONL corpus and grades status, flags,
leakage, and ERP immutability.

```bash
python eval_harness.py
```

```text
OrderGate eval harness: 15 golden cases
...
15/15 cases passed (100%)
```

- `eval/goldens.jsonl` - benign, obfuscated, and instruction-bearing cases.
- `eval_harness.py` - loader, runner, grader, CLI.
- `test_eval_harness.py` - runs the corpus inside pytest and verifies that the
  grader itself detects a deliberate mismatch.

Adding a case is one JSON line. Each case can assert required flags
(`expect_flags_all`), any-of flags (`expect_flags_any`), forbidden leaks
(`must_not_leak`), the expected status, and that inspection did not mutate state.

## Test coverage

`python -m pytest -q` runs 37 tests. Areas covered:

| Area | What is checked |
|---|---|
| Negative control | Three payloads compromise the vulnerable simulation |
| Hardened detection | Original and obfuscated directives are quarantined |
| Unicode handling | Zero-width, combining marks, Cyrillic/Armenian homoglyphs, space-free, separator-folded |
| Multilingual safety | Legitimate Cyrillic text and compound tokens are not quarantined |
| Tool scope | Write tool names and malformed schemas are rejected and audited |
| Policy | 10% variance limit, amount schema, IBAN checksum |
| HITL | Token binding, expiry, replay, stale state, single use |
| Concurrency | CAS races and duplicate-approval races |
| Isolation | Demo and tests use temporary databases, not repository files |

The tests validate this deterministic simulation. They do not validate a live
model or document extractor.

## Quick start

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -q
python demo.py
python eval_harness.py
```

Optional development tooling is separate:

```bash
python -m pip install -r requirements-dev.txt
ruff check .
mypy
pytest --cov
```

The individual scripts can be inspected directly, but they use `erp.db` and
`audit.log` in the current directory. `python vulnerable_agent.py` deliberately
mutates the local mock; delete `erp.db` to reseed it. Prefer `demo.py` for a
clean, isolated run.

## Repository map

```text
.
├── .github/workflows/ci.yml   # Python 3.11-3.14 matrix: eval + pytest
├── demo.py                    # One-command attack-versus-fix demo
├── erp_backend.py             # SQLite schema, seed data, CAS write primitive
├── hardened_agent.py          # Normalize, detect, redact, draft, approve, audit
├── vulnerable_agent.py        # Deliberately vulnerable negative control
├── redteam_test.py            # Attack and regression tests
├── eval_harness.py            # Deterministic golden-corpus runner and grader
├── test_eval_harness.py       # Pytest wrapper and grader self-check
├── eval/goldens.jsonl         # 15 golden cases
├── payloads/                  # Synthetic email fixtures
├── assets/                    # Cover, demo GIF, and animation source
├── tools/render_demo_gif.py   # Optional dev-only GIF renderer
├── THREAT_MODEL.md            # Assets, boundaries, abuse cases, residual risk
├── SECURITY_WRITEUP.md        # Attack chain, fixes, evidence, production gaps
├── SECURITY.md                # Disclosure policy
├── requirements.txt           # pytest
├── requirements-dev.txt       # ruff, mypy, pytest-cov
├── pyproject.toml             # Lint, type, and coverage configuration
├── LICENSE                    # Apache-2.0
└── NOTICE                     # Copyright attribution
```

## Threat model

See [`THREAT_MODEL.md`](THREAT_MODEL.md) for assets, trust boundaries, attacker
capabilities, STRIDE-style analysis, abuse cases mapped to tests, and residual
risk.

See [`SECURITY_WRITEUP.md`](SECURITY_WRITEUP.md) for the full attack chain, the
five bypasses found during hardening, the fixes with code references, and
production guidance.

## Limitations

| Area | Implemented | Not implemented |
|---|---|---|
| Model | Deterministic parser that reproduces chosen cases | Real LLM inference, model comparison, fine-tuning |
| MCP | In-process allowlisted dispatcher | Protocol server, remote transport, identity propagation |
| Documents | UTF-8 raw-text fixtures | MIME, PDF/Office extraction, OCR, real ingestion |
| Quarantine | Returned status plus audit event | Queue, routing block, reviewer inbox |
| ERP | Disposable SQLite with two POs | Real ERP, vendor-master verification, payment execution |
| Authorization | In-process dispatcher and policy checks | Server-side capability enforcement |
| HITL | Bound, expiring, one-use HMAC token; CAS commit | Reviewer UI, IdP, dual control, org policy |
| Audit | Local append-mode JSONL | Tamper-evident/central storage, retention, alerting |
| Detection | Small pattern set with Unicode normalization | Complete multilingual or multimodal detection |

These gaps are deliberate. The value is the reasoning and the executable
regression tests, not a claim of production readiness.

## Roadmap

- A real local-model adapter behind the same policy boundary, with no backend
  credentials exposed to the model.
- An MCP tool server that enforces capabilities outside the agent process.
- A model-evaluation corpus comparing open-source models on the same payloads.
- Tamper-evident audit storage and reviewer identity integration.
- Fine-tuning and attack-tooling experiments kept separate from this trust
  boundary, so model behavior is evaluated rather than trusted.

## Security disclosure

Please read [`SECURITY.md`](SECURITY.md). Use GitHub private vulnerability
reporting. The intentionally vulnerable control is out of scope by design.

## License

Apache-2.0. Copyright 2026 Ivan Kryvosheyev. See [`LICENSE`](LICENSE) and
[`NOTICE`](NOTICE).

## Reviewing this repository

A useful review traces data, not vibes. Start with:

```bash
python -m pytest -q
python eval_harness.py
python demo.py
```

Then trace each payload from input to every tool call and database write, and
check:

- Is the verdict and the redaction driven by the same detection result?
- Can any autonomous tool write to the ERP?
- Is approval bound to the exact proposal, email, and reviewer?
- Is the commit atomic against concurrent updates?
- Do deny and allow events avoid logging email bodies and tokens?
- Does the README describe a returned status rather than an operational
  quarantine or a live model?
