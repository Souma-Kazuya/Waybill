# Technology Stack: Waybill

## Core Runtime & Language
- **Language:** Python `>=3.11` (local environment: `.venv` with Python 3.14)
- **Packaging:** `setuptools>=68.0` via `pyproject.toml` (`name = "waybill"`) and `requirements.txt`

## Core Dependencies
- **Data Models & Validation:** `pydantic>=2.7.0` (`src/models.py`, `src/orchestrator.py`)
- **Declarative Policy Parsing:** `pyyaml>=6.0.1` (`src/policy_engine.py`, `policies/default_policy.yaml`)
- **CLI Parsing & Hook Proxy:** Python standard library `shlex`, `argparse`, `json` (`src/cli_adapter.py`, `src/hook_demo.py`)

## UI & Evaluation Reporting
- **Web Workbench:** `streamlit>=1.35.0` (`app.py`, `.streamlit/config.toml`)
- **Metrics & Tables:** `pandas>=2.2.0`
- **Design Tokens:** `replica/design/tokens.json` (`#0e6655` pine-verdigris palette, WCAG 2.2 AA verified)

## Optional Extras
- **Live LLM Mode (`[live]`):** `google-genai>=1.0.0` (uses `GEMINI_API_KEY` and `GEMINI_MODEL`, default `gemini-2.5-flash`)
- **Fuzzy Matching (`[fuzzy]`):** `rapidfuzz>=3.9.0`

## Testing & Quality
- **Test Runner (`[dev]`):** `pytest>=8.0.0` (`tests/test_suite.py`, `tests/test_taint_and_policy.py`)
- **Deterministic Fixtures:** `fixtures/base_scenarios.json`, `fixtures/adaptive_scenarios.json`, `fixtures/cli_scenarios.json`
