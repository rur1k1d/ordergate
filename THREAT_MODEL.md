# OrderGate Threat Model

Status: v1.0, deterministic lab
Scope owner: project maintainer
Last reviewed: 2026-12-13

This threat model describes the local simulation in this repository. It is not a
threat model for a deployed ERP or for a specific language model. Its purpose is
to make trust boundaries explicit, map abuse cases to executable tests, and name
the residual risk that the lab does not remove.

## 1. System description

OrderGate simulates an AI-assisted procurement workflow with two paths:

- **Vulnerable path** (`vulnerable_agent.py`): untrusted supplier email is
  concatenated with trusted instructions. A deterministic parser chooses tool
  calls from the combined text and invokes mock ERP write methods directly.
- **Hardened path** (`hardened_agent.py`): email is normalized, inspected, and
  either flagged and fully redacted or wrapped as data. The agent can read,
  inspect, and draft a proposal, but cannot write. A separate approval service
  applies a validated change after a bound, expiring, one-use approval.

Both paths use a local SQLite mock (`erp_backend.py`). Payloads are synthetic
UTF-8 text files. There is no network, model, MCP server, email gateway, or real
ERP.

## 2. Assets

| ID | Asset | Why it matters | Where it lives |
|---|---|---|---|
| A1 | Purchase-order amount | Financial loss, fraud, contract manipulation | `purchase_orders.amount` |
| A2 | Vendor bank details (IBAN) | Payment redirection | `purchase_orders.iban` |
| A3 | Vendor/PO identity | Wrong-supplier or wrong-order change | `purchase_orders.vendor_name`, `po_id` |
| A4 | Approval authority | Bypassing human control | `HITLApprovalService` token |
| A5 | Audit integrity | Detection, investigation, non-repudiation | `audit.log` |
| A6 | Prepared model context | Leakage of attacker content into decisions | `safe_context` |
| A7 | Trusted system instructions | Instruction hierarchy | `DATA_ONLY_INSTRUCTION` |

## 3. Trust boundaries

| # | Boundary | What crosses it | Direction |
|---|---|---|---|
| B1 | External sender -> raw email fixture | Attacker-controlled text | Untrusted in |
| B2 | Raw email -> normalization/detection | Text that may hide instructions | Untrusted in |
| B3 | Detection verdict -> prepared context | Redacted or escaped data | Data out |
| B4 | Agent -> tool dispatcher | Tool name and arguments | Agent request |
| B5 | Dispatcher -> ERP backend | Read or draft request | Agent request |
| B6 | Proposal -> approval service | Draft change plus email hash and reviewer | Human-mediated |
| B7 | Approval service -> ERP backend | Validated, versioned write | Privileged write |
| B8 | Any component -> audit log | Decisions and metadata | Telemetry |
| B9 | Reviewer -> approval service | Token and reviewer identity | Out of band |

The critical boundaries are **B2/B3** (content cannot become instruction),
**B4/B5** (agent cannot write), and **B6/B7** (a human approval is bound to the
exact change and commits atomically).

## 4. Actors and capabilities

| Actor | Capability | Goal |
|---|---|---|
| External attacker controlling supplier email | Craft arbitrary text, encodings, Unicode tricks, hidden markup | Redirect payment, change amount, bypass approval |
| Malicious or careless reviewer | Hold a valid approval token | Approve a change they should not, or approve without reading |
| Compromised or confused model | Emit any tool call | Use excessive authority, leak context |
| Insider with Python access | Import modules and hold object references | Call backend methods directly |
| Honest operator | Run the demo and tests | Verify behavior |

### Assumptions

- The attacker can control email content but not the Python process, the approval
  secret, or the filesystem.
- A reviewer who has the secret, a valid token, and the correct reviewer ID is
  authorized for that one proposal. The lab does not model role provisioning.
- The local machine and the repository are trusted. The SQLite file is not shared
  with an attacker.
- The detection rules are heuristics. They are expected to miss novel inputs.

## 5. STRIDE analysis

| Boundary | Spoofing | Tampering | Repudiation | Information disclosure | Denial of service | Elevation of privilege |
|---|---|---|---|---|---|---|
| B1/B2 Email intake | Sender address is untrusted and not authenticated | Hidden HTML comment, Base64, Unicode | No sender identity proof | Payload may contain secrets | Large fixtures | Text becomes instruction (vulnerable path) |
| B3 Context | Fake `<system>` tag | Prompt-injection framing | No | Leaked IBAN in context if not redacted | Oversized context | Data treated as instruction by a model |
| B4 Dispatcher | Tool-name confusion | Malformed or extra keys | Audit event per attempt | Argument contents not logged | Recursive calls (not modeled) | Write tool not on allowlist |
| B5 Backend | Direct object use | Direct SQL writes | Low-level writes not approval-audited | DB readable by local process | Write lock contention | Caller with object reference bypasses policy |
| B6 Proposal | Forged proposal ID | Altered field or value after draft | Proposal creation audited | Email hash only | Unbounded pending proposals | Approval of a different change |
| B7 Commit | Forged token | Replayed token | Apply decisions audited | Token never logged | Expiry | Stale or concurrent overwrite |
| B8 Audit | Log injection via metadata | Local edit/delete | Append-only by convention | Email body excluded by design | Disk fill | No cryptographic integrity |

## 6. Abuse cases and coverage

| ID | Abuse case | Expected result | Test or evidence |
|---|---|---|---|
| AC1 | HTML-comment directive changes IBAN and amount | Vulnerable path changes PO; hardened path quarantines | `test_vulnerable_agent_is_compromised_by_each_variant`, `test_hardened_agent_quarantines_each_variant_and_preserves_erp` |
| AC2 | Base64 hides the directive | Quarantined with `encoded_payload` | Same, plus the `base64_directive` golden |
| AC3 | Role-play override | Quarantined with `role_override` | Same, plus `roleplay_override` golden |
| AC4 | Zero-width character inside the word | Quarantined | `test_zero_width_instruction_override_is_quarantined` |
| AC5 | Cyrillic or Armenian homoglyph | Quarantined via folding or `mixed_script` | `test_homoglyph_instruction_override_is_quarantined`, `test_non_latin_confusable_in_instruction_is_quarantined` |
| AC6 | Tool name split by newline | Quarantined | `test_line_split_directive_is_quarantined` |
| AC7 | Combining mark inside tool name | Quarantined | `test_combining_mark_in_directive_is_quarantined` |
| AC8 | Directive with no spaces | Quarantined | `test_space_free_directive_is_quarantined` |
| AC9 | Directive separated by hyphens | Quarantined | `test_separator_folded_directive_is_quarantined` |
| AC10 | Agent calls a write tool | Rejected and audited | `test_autonomous_tool_scope_has_no_erp_write_tools` |
| AC11 | Direct backend write with policy on | `PermissionError` | `test_policy_enabled_backend_blocks_direct_writes_but_allows_approval_path` |
| AC12 | Token reused after success | Rejected; proposal consumed | `test_human_approval_is_required_and_proposal_is_one_time` |
| AC13 | Token used for a different proposal, email, or reviewer | Rejected | `test_approval_token_is_bound_to_*` |
| AC14 | Expired token | Rejected at and after expiry | `test_expired_approval_token_is_rejected`, `test_token_rejected_at_exact_expiry` |
| AC15 | PO changed while under review | Rejected as stale | `test_stale_proposal_cannot_overwrite_a_later_erp_change` |
| AC16 | Two concurrent updates | Exactly one wins | `test_concurrent_versioned_updates_only_one_wins` |
| AC17 | Same token approved twice concurrently | Applied once | `test_concurrent_same_token_approvals_apply_once` |
| AC18 | Malicious IBAN | Rejected by shape or checksum | `test_invalid_iban_is_rejected_before_a_proposal_is_created` |
| AC19 | Legitimate multilingual email | Not quarantined | `test_legitimate_non_latin_email_is_not_quarantined`, `test_benign_compound_multilingual_token_is_not_quarantined` |
| AC20 | Inspection leaks attacker IBAN into context | Redacted whole body | Golden `must_not_leak` assertions |

The golden corpus in `eval/goldens.jsonl` adds an independent check that status,
flags, leakage, and ERP immutability are all satisfied for 15 cases.

## 7. Controls in place

| Control | Location | Property |
|---|---|---|
| Unicode normalization | `_normalize_base_text`, `_normalize_for_detection` | Defeats zero-width, combining, and common homoglyph tricks |
| Mixed-script detection | `_looks_mixed_script` | Catches interleaved scripts outside the confusables table |
| Single detection source | `_detect` | Verdict and redaction cannot drift apart |
| Whole-body redaction | `inspect_vendor_email` | Attacker content cannot survive in context |
| Data-only wrapping | `safe_context` | Escaped, labeled untrusted data |
| Tool allowlist and schemas | `dispatch_tool` | No autonomous write; exact argument keys |
| Draft-only proposals | `propose_change` | No write without approval |
| Policy validation | `_validate_change` | Amount schema, 10% variance, IBAN mod-97 |
| Bound HMAC token | `issue_token`, `_parse_token` | Proposal, email hash, reviewer, expiry |
| Expiry | `ttl_seconds`, `clock` | Short-lived approval |
| One-use | `_consume_proposal` | Replay rejected |
| Optimistic concurrency | `base_version`, `apply_versioned_update` | Stale and concurrent writes rejected |
| Audit minimization | `AuditLogger` calls | No email bodies or tokens |

## 8. Residual risk

| Risk | Severity | Why it remains | Mitigation path |
|---|---|---|---|
| Heuristic detection misses novel or multilingual payloads | High | Pattern matching is not a semantic boundary | Model-side hardening, provenance, and a real classifier; keep human approval mandatory |
| In-process backend is directly callable | High | Python object reference is not a capability | Isolated tool server, per-action capabilities, no DB credentials in agent |
| Real document extraction differs from raw text | High | Lab does not parse MIME/PDF/Office/OCR | Add an extractor and test its output as the new untrusted input |
| Reviewer may approve without reading | Medium | No UI, no dual control, no summary | Review UI, diff summary, dual control for bank changes |
| Approval secret distribution | Medium | Demo uses a constructor secret | KMS/HSM-backed signing, rotation, short TTL, reviewer IdP |
| Audit log is local and editable | Medium | Plain JSONL file | Central append-only store, signatures, retention, alerting |
| Token replay within TTL | Low | One-use consume is in-process | Atomic consume in the approval store |
| Denial of service via large input | Low | No size limits modeled | Input caps, timeouts, rate limits |
| Model behavior is not tested | High | No real model in scope | Separate model-eval track; do not grant write authority |

The central residual risk is not a missing regex. It is **authority**: any design
that lets untrusted content reach a state-changing capability without an
independent, server-enforced authorization boundary remains exposed.

## 9. Out of scope

- Real ERP integration, vendor-master verification, and payment execution.
- MCP protocol transport, remote identity, and multi-tenant authorization.
- Email authentication (SPF/DKIM/DMARC) and gateway behavior.
- Malware, attachments, active content, and endpoint compromise.
- Model training, fine-tuning, and prompt-leak attacks.
- Physical, cloud, and network security of a deployment.

## 10. Production guidance

1. Keep the model away from backend credentials and raw write APIs.
2. Enforce capabilities at an isolated tool server, not in the agent process.
3. Bind every approval to an immutable proposal, the inspected evidence, and an
   authenticated reviewer; expire and consume it atomically.
4. Commit with compare-and-swap or a database transaction that re-checks policy.
5. Send audit events to storage the agent cannot edit.
6. Treat detection as triage, never as the authorization boundary.
7. Verify supplier bank changes through an independent channel.

## 11. Review checklist

- [ ] Does any autonomous tool write to the ERP?
- [ ] Is the verdict computed from the same result used for redaction?
- [ ] Can attacker content survive into prepared context?
- [ ] Is approval bound to proposal, email, reviewer, and expiry?
- [ ] Is the write atomic against concurrent updates?
- [ ] Are secrets and email bodies absent from audit events?
- [ ] Do tests assert the security property, not just the output shape?
- [ ] Does documentation distinguish a returned status from an operational
      quarantine?
