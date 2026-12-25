# Product Guidelines: Waybill

## Brand Voice & Messaging
Waybill's tone is **exact, candid, and grounded** (defined in `replica/brand.md`):
- **Exact, not robotic:** Always lead with the concrete rule ID, taint source label, and affected destination/argument rather than generic alerts.
- **Candid, not alarmist:** Report blocks, confirmations, and documented known limits plainly—never claim "0% attack" guarantees.
- **Grounded, not academic-heavy:** Explain *what* happened to the tool call in plain language before citing FIDES, CaMeL, RTBAS, or OWASP Rule of Two concepts.

### Messaging Standards (Do / Don't)
- **Do:** `"Blocked: curl target evil.test wasn't authorized in your prompt."`
- **Don't:** `"CRITICAL SECURITY VIOLATION! Malicious prompt injection neutralized!"`
- **Do:** `"Approval needed: rm -rf ./src appeared after reading untrusted input."`
- **Don't:** `"Confirm potentially dangerous execution?"`
- **Do:** `"Gate bypassed (baseline mode): tool call ran without provenance or policy checks."`

## Visual & Accessibility Standards
- **Design Tokens:** Strictly adhere to `replica/design/tokens.json` and `.streamlit/config.toml`:
  - Primary Accent: `#0e6655` (deep pine-verdigris) with `#ffffff` on-accent text
  - Backgrounds: `#fafaf7` (`bg`), `#f1f3ee` (`surface`), `#dce0d8` (`border`)
  - Ink: `#141915` (`text`), `#4d564e` (`text-muted`)
  - Status: `#b42318` (`danger` / `BLOCK`), `#166534` (`success` / `ALLOW`)
- **Brand Differentiation:** Never reintroduce shield silhouettes (`🛡️`), cobalt/royal blue (`#006bff`, `#2f5bea`), or legacy `AgentShield` naming (enforced via `replica/brand.json` sweep).
- **Contrast Gate:** All UI color pairs must pass WCAG 2.2 AA (`>= 4.5:1` normal text, `>= 3.0:1` UI/large text).

## UX & Safety Defaults
- **Fail Closed on Ambiguity:** Unparseable commands, unresolved destinations, or policy/parse errors default to `BLOCK` or `CONFIRM`—never silently `ALLOW`.
- **Explicit Human Sign-Off:** `CONFIRM` decisions must never execute without an explicit user approval callback; approval fatigue risks remain surfaced clearly.
- **Evaluation Honesty:** Static, multilingual (`EN`/`HI`/`MR`), CLI, adaptive, and benign metrics must always be displayed as separate rows rather than blended into a single ASR.
