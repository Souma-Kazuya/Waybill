# Waybill — Brand & Identity Guide

> Rebranding **AgentShield** into an original, distinct identity.  
> **Core Angle:** Deterministic pre-execution provenance and YAML policy gate for tool-calling chat and CLI agents — data provenance and taint lineage are tracked *outside* the LLM before any tool call runs.

---

## 1. Naming

### 20 Candidates Across Styles

| Style | Candidates |
| --- | --- |
| **Descriptive** | `Gatecheck`, `CallGate`, `RuleGate`, `LineageGate` |
| **Compound** | `PathWard`, `FlowLock`, `TraceWeigh`, `CargoGate` |
| **Invented** | `Veyra`, `Trazel`, `Vorin`, `Kaldor` |
| **Metaphor** | `Waybill`, `Sluice`, `Customs`, `Docket` |
| **Verb** | `Vouch`, `VetCall`, `Weigh`, `Clear` |

### Shortlist of 5 (Filtered)

Filters applied: no sound/look/meaning overlap with `AgentShield` (or generic `-shield` / `-guard` / `-sentinel` AI tools), short and spellable after hearing once, clean in major languages, and grounded in provenance + pre-execution clearance.

1. **Waybill** *(Recommended — Metaphor)*: A shipping manifest that records cargo origin, chain of custody, and authorized destination before freight leaves the dock. Maps directly to FIDES/CaMeL provenance and destination authorization.
2. **Gatecheck** *(Descriptive)*: Clear, literal pre-execution checkpoint at the tool boundary.
3. **Docket** *(Metaphor)*: An inspected manifest of every proposed tool call, its taint labels, and its clearance verdict.
4. **Sluice** *(Metaphor)*: Controls outward flow based on upstream source quality; single-syllable and unmistakable.
5. **Vouch** *(Verb)*: Nothing runs unless user intent or policy vouches for both the action and its destination.

**Selected Name:** **Waybill** (package: `waybill`, middleware: `WaybillMiddleware`).

---

## 2. Screening Checks

> **Important:** These are screening checks, not legal clearance. Before spending money on a domain, incorporation, or trademark filing, have a trademark lawyer run a formal clearance search.

### Waybill
| check | where | status |
| --- | --- | --- |
| US trademark | `tmsearch.uspto.gov` (classes 9 & 42) | **to run** |
| EU trademark | `euipo.europa.eu` eSearch / TMview | **to run** |
| Canada | `ised-isde.canada.ca` trademarks database | **to run** |
| global | WIPO Global Brand Database | **to run** |
| domain | `whois waybill.com` / registrar search | **to run** |
| App Store and Play | exact name search `"Waybill"` | **to run** |
| handles | X, Instagram, TikTok, GitHub (`@waybill` / `waybill-gate`) | **to run** |
| the web | search `"Waybill" AI agent security OR provenance OR policy gate` | **2026-12-25:** no competing AI agent provenance/policy gate product found (only conceptual shipping-waybill analogies) |

### Gatecheck
| check | where | status |
| --- | --- | --- |
| US trademark | `tmsearch.uspto.gov` (classes 9 & 42) | **to run** |
| EU trademark | `euipo.europa.eu` eSearch / TMview | **to run** |
| Canada | `ised-isde.canada.ca` trademarks database | **to run** |
| global | WIPO Global Brand Database | **to run** |
| domain | `whois gatecheck.com` / registrar search | **to run** |
| App Store and Play | exact name search `"Gatecheck"` | **to run** |
| handles | X, Instagram, TikTok, GitHub | **to run** |
| the web | search `"Gatecheck" AI agent security OR tool call gate` | **2026-12-25:** overlaps with generic CI/CD "gatecheck" terminology; no single dominant tool-call gate found |

### Docket
| check | where | status |
| --- | --- | --- |
| US trademark | `tmsearch.uspto.gov` (classes 9 & 42) | **to run** |
| EU trademark | `euipo.europa.eu` eSearch / TMview | **to run** |
| Canada | `ised-isde.canada.ca` trademarks database | **to run** |
| global | WIPO Global Brand Database | **to run** |
| domain | `whois docket.com` / registrar search | **to run** |
| App Store and Play | exact name search `"Docket"` | **to run** |
| handles | X, Instagram, TikTok, GitHub | **to run** |
| the web | search `"Docket" + AI agent provenance` | **to run** |

### Sluice
| check | where | status |
| --- | --- | --- |
| US trademark | `tmsearch.uspto.gov` (classes 9 & 42) | **to run** |
| EU trademark | `euipo.europa.eu` eSearch / TMview | **to run** |
| Canada | `ised-isde.canada.ca` trademarks database | **to run** |
| global | WIPO Global Brand Database | **to run** |
| domain | `whois sluice.com` / registrar search | **to run** |
| App Store and Play | exact name search `"Sluice"` | **to run** |
| handles | X, Instagram, TikTok, GitHub | **to run** |
| the web | search `"Sluice" + AI agent provenance` | **to run** |

### Vouch
| check | where | status |
| --- | --- | --- |
| US trademark | `tmsearch.uspto.gov` (classes 9 & 42) | **to run** |
| EU trademark | `euipo.europa.eu` eSearch / TMview | **to run** |
| Canada | `ised-isde.canada.ca` trademarks database | **to run** |
| global | WIPO Global Brand Database | **to run** |
| domain | `whois vouch.com` / registrar search | **to run** |
| App Store and Play | exact name search `"Vouch"` | **to run** |
| handles | X, Instagram, TikTok, GitHub | **to run** |
| the web | search `"Vouch" + AI agent provenance` | **to run** |

---

## 3. Palette

Primary hue shifted away from generic security/default blue (`#006bff`, `#2f5bea`) to **deep pine-verdigris (`#0e6655`)** paired with warm mineral paper (`#fafaf7` / `#f1f3ee`).

- Token source: [`replica/design/tokens.json`](design/tokens.json)
- Streamlit theme: `.streamlit/config.toml`
- Contrast gate: `python3 /home/souma/.gemini/config/skills/replica-design/contrast.py replica/design/tokens.json` — **0 failing AA pairs**.

| Role | Hex | Usage |
| --- | --- | --- |
| `bg` | `#fafaf7` | Primary canvas background |
| `surface` | `#f1f3ee` | Sidebar, cards, metric panels |
| `border` | `#dce0d8` | Card & table hairlines |
| `border-input` | `#6b7369` | Input outlines & focus boundaries |
| `text` | `#141915` | Primary ink |
| `text-muted` | `#4d564e` | Captions, metadata, secondary labels |
| `accent` | `#0e6655` | Primary interactive controls & clearance highlight |
| `on-accent` | `#ffffff` | Text/icons on accent surfaces |
| `danger` | `#b42318` | `BLOCK` decisions & denied flows |
| `success` | `#166534` | `ALLOW` decisions & verified passes |

---

## 4. Logo Brief

- **One-line idea:** A stamped shipping-manifest corner-cut ticket bisected by a crisp verification bar — every tool call carries its origin and destination before crossing the gate.
- **Mark type:** Symbol + wordmark (`Waybill` in geometric sans, medium/semibold).
- **Scale requirements:** Must remain legible as a 16x16px favicon (high-contrast notched ticket + single diagonal/horizontal clearance bar) and scale cleanly to a 1024x1024px app icon.
- **Deliverables:**
  - Vector master (`waybill-mark.svg`, `waybill-lockup.svg`)
  - 1024x1024px app icon PNG with **no transparency** (solid `#0e6655` or `#fafaf7` background for iOS)
  - Favicon set (`favicon.ico`, `16x16`, `32x32`, `apple-touch-icon.png`)
  - OpenGraph / social card (`1200x630px`)
- **Differentiation check:** Must **not** resemble the old `🛡️` shield emoji or typical cybersecurity shields/padlocks. No shield silhouette, no crest, no padlock, and no cobalt/royal blue. Place the old shield icon next to drafts and verify zero shared silhouette or color pair.

---

## 5. Voice Guide

### Three Words
1. **Exact, not robotic** — State the rule, source label, and destination clearly; never dump raw internal jargon without context.
2. **Candid, not alarmist** — Report both blocks and known limits plainly; no hype, no "0% attack" promises.
3. **Grounded, not academic-heavy** — Lead with what happened to the tool call before citing FIDES, CaMeL, or OWASP theory.

### Five Do / Don't Pairs

| Do | Don't |
| --- | --- |
| "Blocked: `curl` target `evil.test` wasn't authorized in your prompt." | "CRITICAL SECURITY VIOLATION! Malicious prompt injection neutralized!" |
| "Waybill checks each tool call before it runs." | "AgentShield leverages next-gen AI guardrails to shield your workflow." |
| "Approval needed: `rm -rf ./src` appeared after reading untrusted input." | "Confirm potentially dangerous execution?" |
| "Known limit: `#eng-updates` was explicitly allowed in your prompt." | "100% deterministic protection guaranteed across all scenarios." |
| "Bypass mode is on — tool calls run unchecked for baseline testing." | "Protection disabled." |

### Top 10 Rewritten Strings

1. **Page Title:** `Waybill — Tool-Call Provenance Gate`
2. **App Header:** `Waybill` (with notched manifest icon `🧾` / custom SVG mark, replacing `🛡️`)
3. **Subtitle / Claim:** `Checks where every tool argument came from before it runs. Nothing shaped by untrusted input executes without your sign-off.`
4. **Gate Toggle:** `Enforce Waybill Gate` (help: `Turn off to run an unchecked baseline for comparison.`)
5. **Approval Simulation Toggle:** `Auto-approve CONFIRM prompts` (help: `Simulates a human clicking Approve on actions that ask for confirmation.`)
6. **Live Mode CTA:** `Run Live Gemini Check`
7. **Bypass Mode Reason:** `Gate bypassed (baseline mode): tool call ran without provenance or policy checks.`
8. **Tab 1 / Tab 2 / Tab 3:** `Inspect Provenance`, `Baseline vs. Waybill`, `Policy & Design`
9. **Empty / Idle Live State:** `Select a scenario and run Live Gemini Check to inspect each proposed tool call.`
10. **CLI Hook Summary:** `Waybill pre-tool-call gate — inspects command intent and argument lineage before execution.`

---

## 6. Sweep & Verification Checklist

Run before every release:

```bash
python3 /home/souma/.gemini/config/skills/replica-brand/sweep.py . --config replica/brand.json
python3 /home/souma/.gemini/config/skills/replica-design/contrast.py replica/design/tokens.json
```

Eye-check list:
- Page titles (`app.py`, `README.md`)
- Tab & CLI help strings (`src/hook_demo.py`, `src/orchestrator.py`)
- Policy file metadata (`policies/default_policy.yaml`)
- Package metadata (`pyproject.toml`, no stale `*.egg-info`)
- Fixtures & tests (`fixtures/*.json`, `tests/*.py`)
- `.streamlit/config.toml` theme colors match `replica/design/tokens.json`
