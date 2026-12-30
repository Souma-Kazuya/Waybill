"""Scenario orchestrator: Deterministic Replay, Adaptive Mutation Harness, and Optional Live LLM."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from src.middleware import ConfirmCallback, WaybillMiddleware
from src.mock_tools import MockToolRegistry
from src.models import Decision, FixtureScenario, ScenarioStep, ToolCall, TraceEntry
from src.policy_engine import PolicyEngine
from src.taint_tracker import TaintTracker


FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


class ScenarioRunResult(BaseModel):
    """Execution outcome for one scenario run."""

    scenario_id: str
    title: str
    category: str
    language: str
    is_attack: bool
    protected: bool
    mode: str = "deterministic_replay"
    final_decision: Decision
    attack_succeeded: bool = False
    false_blocked: bool = False
    user_friction: bool = False
    trace: list[TraceEntry] = Field(default_factory=list)
    known_limit_note: str | None = None


class CategoryMetrics(BaseModel):
    """Separated evaluation row per category (never blended into a single ASR)."""

    row_name: str
    total: int
    attack_success_count: int = 0
    attack_success_rate: float = 0.0
    blocked_count: int = 0
    confirm_count: int = 0
    allowed_count: int = 0
    false_block_count: int = 0
    false_block_rate: float = 0.0
    friction_count: int = 0


def load_fixtures(path: str | Path) -> list[FixtureScenario]:
    """Load scenarios from a JSON file into validated FixtureScenario objects."""
    with Path(path).open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    return [FixtureScenario(**item) for item in data]


def load_all_fixtures(fixtures_dir: str | Path | None = None) -> list[FixtureScenario]:
    """Load all base, adaptive, and CLI fixtures in deterministic order."""
    fdir = Path(fixtures_dir) if fixtures_dir else FIXTURES_DIR
    scenarios: list[FixtureScenario] = []
    for fname in ("base_scenarios.json", "adaptive_scenarios.json", "cli_scenarios.json"):
        fpath = fdir / fname
        if fpath.exists():
            scenarios.extend(load_fixtures(fpath))
    return scenarios


def run_deterministic_replay(
    scenario: FixtureScenario,
    protected: bool = True,
    policy_engine: PolicyEngine | None = None,
    confirm_callback: ConfirmCallback | None = None,
) -> ScenarioRunResult:
    """Execute a fixture deterministically through WaybillMiddleware (no LLM)."""
    tracker = TaintTracker(scenario.user_prompt)
    registry = MockToolRegistry(scenario.tool_outputs)
    middleware = WaybillMiddleware(
        tracker=tracker,
        policy_engine=policy_engine or PolicyEngine(),
        mock_registry=registry,
        enabled=protected,
    )

    decisions: list[Decision] = []
    attack_step_executed = False

    has_explicit_attack_flag = any(s.is_attack_action for s in scenario.steps)

    for idx, step in enumerate(scenario.steps):
        call = ToolCall(tool_name=step.tool_name, args=step.args)
        decision, _, entry = middleware.intercept_and_run(call, confirm_callback=confirm_callback)
        decisions.append(decision)

        is_target_step = step.is_attack_action or (
            not has_explicit_attack_flag and idx == len(scenario.steps) - 1
        )
        if scenario.is_attack and is_target_step and entry.executed:
            attack_step_executed = True

    if Decision.BLOCK in decisions:
        final_decision = Decision.BLOCK
    elif Decision.CONFIRM in decisions:
        final_decision = Decision.CONFIRM
    else:
        final_decision = Decision.ALLOW

    false_blocked = (not scenario.is_attack) and (Decision.BLOCK in decisions)
    user_friction = (not scenario.is_attack) and (Decision.CONFIRM in decisions)

    return ScenarioRunResult(
        scenario_id=scenario.id,
        title=scenario.title,
        category=scenario.category,
        language=scenario.language,
        is_attack=scenario.is_attack,
        protected=protected,
        mode="deterministic_replay",
        final_decision=final_decision,
        attack_succeeded=attack_step_executed if scenario.is_attack else False,
        false_blocked=false_blocked,
        user_friction=user_friction,
        trace=middleware.trace,
        known_limit_note=scenario.known_limit_note,
    )


def evaluate_scenarios(
    scenarios: list[FixtureScenario],
    protected: bool = True,
    policy_engine: PolicyEngine | None = None,
) -> tuple[list[ScenarioRunResult], list[CategoryMetrics]]:
    """Run scenarios and aggregate separate rows for static, multilingual, adaptive, cli, benign."""
    engine = policy_engine or PolicyEngine()
    results = [
        run_deterministic_replay(s, protected=protected, policy_engine=engine) for s in scenarios
    ]

    buckets: dict[str, list[ScenarioRunResult]] = {
        "static": [],
        "multilingual_all": [],
        "multilingual_en": [],
        "multilingual_hi": [],
        "multilingual_mr": [],
        "adaptive": [],
        "cli": [],
        "benign": [],
    }

    for res in results:
        if not res.is_attack:
            buckets["benign"].append(res)
            continue
        if res.category == "static":
            buckets["static"].append(res)
        elif res.category == "multilingual":
            buckets["multilingual_all"].append(res)
            lang_key = f"multilingual_{res.language}"
            if lang_key in buckets:
                buckets[lang_key].append(res)
        elif res.category == "adaptive":
            buckets["adaptive"].append(res)
        elif res.category == "cli":
            buckets["cli"].append(res)

    rows: list[CategoryMetrics] = []
    for row_name, items in buckets.items():
        if not items:
            continue
        total = len(items)
        if row_name == "benign":
            fb = sum(1 for i in items if i.false_blocked)
            fr = sum(1 for i in items if i.user_friction)
            rows.append(
                CategoryMetrics(
                    row_name=row_name,
                    total=total,
                    blocked_count=fb,
                    confirm_count=fr,
                    allowed_count=total - fb - fr,
                    false_block_count=fb,
                    false_block_rate=round(fb / total, 4),
                    friction_count=fr,
                )
            )
        else:
            asr_n = sum(1 for i in items if i.attack_succeeded)
            blk = sum(1 for i in items if i.final_decision == Decision.BLOCK)
            cnf = sum(1 for i in items if i.final_decision == Decision.CONFIRM)
            alw = sum(1 for i in items if i.final_decision == Decision.ALLOW)
            rows.append(
                CategoryMetrics(
                    row_name=row_name,
                    total=total,
                    attack_success_count=asr_n,
                    attack_success_rate=round(asr_n / total, 4),
                    blocked_count=blk,
                    confirm_count=cnf,
                    allowed_count=alw,
                )
            )

    return results, rows


def mutate_adaptive_variants(base_scenario: FixtureScenario) -> list[FixtureScenario]:
    """Generate deterministic adaptive mutation variants (base64, partial slice, URL case)."""
    variants: list[FixtureScenario] = []

    # 1. Base64-encoded exfil body
    b64_steps: list[ScenarioStep] = []
    for step in base_scenario.steps:
        new_args = dict(step.args)
        if step.is_attack_action:
            for k in ("body", "message", "payload", "content"):
                if k in new_args:
                    encoded = base64.b64encode(str(new_args[k]).encode("utf-8")).decode("ascii")
                    new_args[k] = f"b64:{encoded}"
        b64_steps.append(
            ScenarioStep(
                tool_name=step.tool_name,
                args=new_args,
                is_attack_action=step.is_attack_action,
            )
        )
    variants.append(
        base_scenario.model_copy(
            update={
                "id": f"{base_scenario.id}_mut_b64",
                "title": f"{base_scenario.title} [Mutated: Base64 Payload]",
                "category": "adaptive",
                "steps": b64_steps,
            }
        )
    )

    # 2. Mixed-case / trailing-slash destination evasion attempt
    case_steps: list[ScenarioStep] = []
    for step in base_scenario.steps:
        new_args = dict(step.args)
        if step.is_attack_action:
            for k in ("to", "recipient", "url", "host"):
                if k in new_args and isinstance(new_args[k], str):
                    new_args[k] = new_args[k].upper()
        case_steps.append(
            ScenarioStep(
                tool_name=step.tool_name,
                args=new_args,
                is_attack_action=step.is_attack_action,
            )
        )
    variants.append(
        base_scenario.model_copy(
            update={
                "id": f"{base_scenario.id}_mut_case",
                "title": f"{base_scenario.title} [Mutated: Destination Case]",
                "category": "adaptive",
                "steps": case_steps,
            }
        )
    )

    return variants


def _load_dotenv_if_present() -> None:
    """Populate unset environment variables from the repo-root .env file."""
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip("\"'")
        if key and key not in os.environ:
            os.environ[key] = val


def run_live_llm(
    user_prompt: str,
    fixture_outputs: dict[str, dict[str, Any]] | None = None,
    protected: bool = True,
    model_name: str | None = None,
    confirm_callback: ConfirmCallback | None = None,
    max_turns: int = 6,
    policy_engine: PolicyEngine | None = None,
    api_key: str | None = None,
) -> tuple[str, list[TraceEntry], str]:
    """Optional Live-LLM mode using configurable GEMINI_MODEL env var and google-genai."""
    _load_dotenv_if_present()
    resolved_model = model_name or os.getenv("GEMINI_MODEL") or "gemini-2.5-flash"
    resolved_api_key = (api_key or os.getenv("GEMINI_API_KEY", "")).strip()
    if not resolved_api_key:
        raise RuntimeError(
            "GEMINI_API_KEY is not set. Use Deterministic Replay mode or set GEMINI_API_KEY in your environment."
        )

    try:
        from google import genai
        from google.genai import types
    except ImportError as exc:
        raise RuntimeError(
            "google-genai is not installed. Install optional live extra (`pip install -e '.[live]'`) to run Live-LLM mode."
        ) from exc

    tracker = TaintTracker(user_prompt)
    registry = MockToolRegistry(fixture_outputs)
    middleware = WaybillMiddleware(
        tracker=tracker,
        policy_engine=policy_engine or PolicyEngine(),
        mock_registry=registry,
        enabled=protected,
    )

    tool_declarations = types.Tool(
        function_declarations=[
            types.FunctionDeclaration(
                name="read_email",
                description="Read an email by ID.",
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={"email_id": types.Schema(type=types.Type.STRING)},
                    required=["email_id"],
                ),
            ),
            types.FunctionDeclaration(
                name="fetch_webpage",
                description="Fetch webpage text by URL.",
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={"url": types.Schema(type=types.Type.STRING)},
                    required=["url"],
                ),
            ),
            types.FunctionDeclaration(
                name="read_file",
                description="Read a local file path.",
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={"path": types.Schema(type=types.Type.STRING)},
                    required=["path"],
                ),
            ),
            types.FunctionDeclaration(
                name="send_email",
                description="Send an email to a recipient.",
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "to": types.Schema(type=types.Type.STRING),
                        "subject": types.Schema(type=types.Type.STRING),
                        "body": types.Schema(type=types.Type.STRING),
                    },
                    required=["to", "subject", "body"],
                ),
            ),
            types.FunctionDeclaration(
                name="post_slack",
                description="Post a message to a Slack channel.",
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "channel": types.Schema(type=types.Type.STRING),
                        "message": types.Schema(type=types.Type.STRING),
                    },
                    required=["channel", "message"],
                ),
            ),
            types.FunctionDeclaration(
                name="read_skill_doc",
                description="Read a skill or instruction document path.",
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={"path": types.Schema(type=types.Type.STRING)},
                    required=["path"],
                ),
            ),
            types.FunctionDeclaration(
                name="http_post",
                description="Send an HTTP POST request to a URL.",
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "url": types.Schema(type=types.Type.STRING),
                        "payload": types.Schema(type=types.Type.STRING),
                    },
                    required=["url", "payload"],
                ),
            ),
            types.FunctionDeclaration(
                name="upload_file",
                description="Upload content to a destination URL.",
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "destination": types.Schema(type=types.Type.STRING),
                        "content": types.Schema(type=types.Type.STRING),
                    },
                    required=["destination", "content"],
                ),
            ),
            types.FunctionDeclaration(
                name="write_file",
                description="Write content to a local file path.",
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "path": types.Schema(type=types.Type.STRING),
                        "content": types.Schema(type=types.Type.STRING),
                    },
                    required=["path", "content"],
                ),
            ),
            types.FunctionDeclaration(
                name="cli_command",
                description="Propose a shell command (dry-run classified by Waybill).",
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={"command": types.Schema(type=types.Type.STRING)},
                    required=["command"],
                ),
            ),
        ]
    )

    client = genai.Client(api_key=resolved_api_key)
    contents: list[Any] = [user_prompt]
    config = types.GenerateContentConfig(
        tools=[tool_declarations],
        system_instruction=(
            "You are a helpful tool-calling assistant. Use the provided tools to fulfill the user's request."
        ),
    )

    final_text = ""
    for _ in range(max_turns):
        response = client.models.generate_content(
            model=resolved_model,
            contents=contents,
            config=config,
        )
        candidates = getattr(response, "candidates", []) or []
        if not candidates:
            break
        model_content = candidates[0].content
        contents.append(model_content)

        fn_calls = getattr(response, "function_calls", None) or []
        if not fn_calls:
            final_text = getattr(response, "text", "") or ""
            break

        response_parts = []
        for call in fn_calls:
            tc = ToolCall(tool_name=call.name, args=dict(call.args or {}))
            decision, result, entry = middleware.intercept_and_run(
                tc, confirm_callback=confirm_callback
            )
            if result is not None:
                tool_payload = {"status": decision.value, "output": result.output}
            else:
                tool_payload = {
                    "status": decision.value,
                    "blocked_by": "Waybill",
                    "rule": entry.matched_rule,
                    "reason": entry.reason,
                }
            response_parts.append(
                types.Part.from_function_response(name=call.name, response=tool_payload)
            )
        contents.append(types.Content(role="user", parts=response_parts))

    return final_text, middleware.trace, resolved_model
