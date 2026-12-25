# Product Definition: Waybill

## Overview
Waybill is a deterministic pre-execution provenance and YAML policy gate for tool-calling chat and CLI agents. It tracks data provenance, taint labels (`USER_INTENT`, `SYSTEM`, `UNTRUSTED_EXTERNAL`, `SENSITIVE`, `SEMI_TRUSTED`), and per-argument lineage outside the LLM, evaluating every proposed tool call against a declarative policy (`ALLOW` / `CONFIRM` / `BLOCK`) before execution.

## Core Claim & Scope Boundary
- **Claim:** A tool call whose destination or action was influenced by untrusted content cannot execute unless the user authorized it.
- **Explicit Non-Claims:**
  - Does not claim 0% attack success rate across all threat models; static, multilingual (`EN` / `HI` / `MR`), CLI, adaptive, and benign evaluations are reported as separate rows.
  - Text-only manipulation (phishing prose or misleading summaries that trigger no tool call) is out of scope.
  - Allowlisted-destination payloads (where the destination was explicitly authorized in `USER_INTENT`) are documented known limits rather than content-level DLP failures.

## Target Users
- **Primary:** DevSecOps and platform teams gating internal CLI and coding agents before tool calls hit files, networks, or external APIs.

## Primary Usage & Deployment Focus
- Research and evaluation workbench (`app.py` Streamlit UI with Deterministic Replay and optional Live Gemini mode) paired with a local CLI pre-tool-call hook proxy (`src/hook_demo.py`).

## Key Capabilities (Current)
1. **External Taint & Lineage Tracker (`src/taint_tracker.py`):** Extracts normalized allowlisted/negated entities from `USER_INTENT` and propagates per-argument provenance (`CaMeL`-style) and integrity/confidentiality labels (`FIDES`-style).
2. **Declarative YAML Policy Gate (`src/policy_engine.py`, `policies/default_policy.yaml`):** Enforces `ALLOW`, graduated `CONFIRM` (`RTBAS`-style), and `BLOCK`, plus OWASP Rule of Two (`A` / `B` / `C`) telemetry.
3. **CLI Dry-Run Adapter (`src/cli_adapter.py`, `src/hook_demo.py`):** Parses shell commands with `shlex` without host execution, classifies risk (`read_local`, `write_local`, `network_egress`, `destructive`, `exec_remote`), and evaluates stdin JSON hook payloads.
4. **Evaluation Harness (`src/orchestrator.py`, `fixtures/`):** 36 deterministic scenarios across `base`, `adaptive`, and `cli` suites, plus adaptive mutation variants.

## Roadmap Priorities
- Framework integrations and pre-tool-call hook installers for agent runtimes (MCP, Claude Code, Gemini CLI).
