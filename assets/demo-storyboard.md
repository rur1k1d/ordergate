# Demo GIF storyboard — approved cut

**Purpose:** Give a recruiter or code reviewer a quick visual preview of the offline attack-to-fix behavior without replacing the runnable Python demo.

**Delivery target:** Silent looping GIF embedded in the GitHub README. Target 960×540 px, approximately 12 seconds, readable at laptop width. Keep it short, use a real run of `demo.py` as the source of truth, and avoid fabricated output.

| State | Approx. hold | Terminal content / motion | Review point |
|---|---:|---|---|
| 1. Command | 1.0 s | Dark terminal frame; reveal `$ python demo.py` with a restrained type-on effect | Establish the exact command reviewers can run |
| 2. Vulnerable result | 3.5 s | Show `[ATTACK]`, then tool actions and amount/IBAN mutation from the command output | Make the unauthorized state change easy to notice; values must match actual output |
| 3. Hardened result | 4.0 s | Transition to `[FIX]`; show `quarantined`, the flagged patterns, and `ERP unchanged: True` | Keep the contrast as the primary visual focus |
| 4. Audit and close | 2.0 s | Show `Audit verdicts: blocked` and the temporary-file cleanup line; pause, then return to opening state | Explain that the log records the block and the demo leaves no artifacts |

**Design:** Terminal UI, graphite background, monospaced type, muted cyan prompts, amber for the unsafe mutation, and green for preserved state. No sound, logos, extra marketing claims, or invented data. Keep long IBANs legible or shorten them only in a companion caption; do not alter actual tool output if presenting it as command output.

**Source of truth:** Capture output from `python demo.py` and validate all displayed values against the current implementation. The GIF should not imply that a live LLM, MCP server, or external ERP was used.
