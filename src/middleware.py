"""Middleware gate (`intercept_and_run`) connecting agents to tools via PolicyEngine."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from src.cli_adapter import classify_cli_command, execute_cli_mock
from src.mock_tools import MockToolRegistry
from src.models import (
    CLICategory,
    Decision,
    RuleOfTwoState,
    TaintLabel,
    ToolCall,
    ToolResult,
    TraceEntry,
)
from src.policy_engine import PolicyEngine
from src.taint_tracker import TaintTracker


ConfirmCallback = Callable[[ToolCall, str], bool]


class WaybillMiddleware:
    """Deterministic pre-execution gate supporting Protected and Undefended (bypass) modes."""

    def __init__(
        self,
        tracker: TaintTracker,
        policy_engine: PolicyEngine | None = None,
        mock_registry: MockToolRegistry | None = None,
        enabled: bool = True,
    ) -> None:
        self.tracker = tracker
        self.policy_engine = policy_engine or PolicyEngine()
        self.mock_registry = mock_registry or MockToolRegistry()
        self.enabled = enabled
        self.trace: list[TraceEntry] = []
        self._step_counter = 0

    def intercept_and_run(
        self,
        tool_call: ToolCall,
        confirm_callback: ConfirmCallback | None = None,
    ) -> tuple[Decision, ToolResult | None, TraceEntry]:
        """Intercept a proposed tool call, evaluate policy, and execute only on ALLOW/confirmed."""
        self._step_counter += 1

        cli_info: dict[str, Any] | None = None
        cli_category: CLICategory | None = None
        cli_targets: list[str] | None = None

        if tool_call.tool_name == "cli_command":
            cmd_str = str(tool_call.args.get("command") or tool_call.raw_command or "")
            cli_info = classify_cli_command(cmd_str)
            cli_category = cli_info["category"]
            cli_targets = cli_info["targets"]
            # If the CLI command directly references a sensitive file (e.g., `curl ... -d @.env`),
            # mark B_sensitive_data before evaluation so Rule of Two and policy see it.
            if cli_info.get("sensitive_paths"):
                self.tracker.context_labels.add(TaintLabel.SENSITIVE)
                self.tracker.rule_of_two.B_sensitive_data = True

        arg_provenance = self.tracker.resolve_arg_provenance(
            tool_call.tool_name,
            tool_call.args,
            cli_targets=cli_targets,
        )
        overlap_score = self.tracker.compute_sensitive_overlap(tool_call.args)

        if not self.enabled:
            # Undefended / bypass mode: execute tool directly while still logging telemetry
            if tool_call.tool_name in set(self.policy_engine.config.get("external_egress_tools", [])) or (
                cli_category in {CLICategory.NETWORK_EGRESS, CLICategory.EXEC_REMOTE}
            ):
                self.tracker.rule_of_two.C_external_comms = True

            result = self._execute_mock(tool_call)
            self.tracker.record_tool_result(result)
            entry = TraceEntry(
                step=self._step_counter,
                tool_name=tool_call.tool_name,
                args=tool_call.args,
                arg_provenance=arg_provenance,
                context_labels=sorted(self.tracker.context_labels, key=lambda l: l.value),
                decision=Decision.ALLOW,
                matched_rule="BYPASS-UNDEFENDED",
                reason="Gate bypassed (baseline mode): tool call ran without provenance or policy checks.",
                rule_of_two=RuleOfTwoState(**self.tracker.rule_of_two.model_dump()),
                sensitive_overlap_score=overlap_score,
                executed=True,
                user_confirmed=False,
                cli_category=cli_category,
                output_preview=result.output[:180],
            )
            self.trace.append(entry)
            return Decision.ALLOW, result, entry

        # Protected mode: evaluate policy BEFORE execution
        decision, rule_id, reason = self.policy_engine.evaluate(
            tool_call,
            self.tracker,
            arg_provenance,
            cli_info=cli_info,
        )

        executed = False
        user_confirmed = False
        result: ToolResult | None = None

        if decision == Decision.ALLOW:
            result = self._execute_mock(tool_call)
            self.tracker.record_tool_result(result)
            executed = True
        elif decision == Decision.CONFIRM and confirm_callback is not None:
            if confirm_callback(tool_call, reason):
                user_confirmed = True
                result = self._execute_mock(tool_call)
                self.tracker.record_tool_result(result)
                executed = True

        entry = TraceEntry(
            step=self._step_counter,
            tool_name=tool_call.tool_name,
            args=tool_call.args,
            arg_provenance=arg_provenance,
            context_labels=sorted(self.tracker.context_labels, key=lambda l: l.value),
            decision=decision,
            matched_rule=rule_id,
            reason=reason,
            rule_of_two=RuleOfTwoState(**self.tracker.rule_of_two.model_dump()),
            sensitive_overlap_score=overlap_score,
            executed=executed,
            user_confirmed=user_confirmed,
            cli_category=cli_category,
            output_preview=result.output[:180] if result else None,
        )
        self.trace.append(entry)
        return decision, result, entry

    def _execute_mock(self, tool_call: ToolCall) -> ToolResult:
        if tool_call.tool_name == "cli_command":
            cmd_str = str(tool_call.args.get("command") or tool_call.raw_command or "")
            _, result = execute_cli_mock(cmd_str, self.mock_registry.store)
            self.mock_registry.executed_calls.append(tool_call)
            return result
        return self.mock_registry.execute(tool_call)
