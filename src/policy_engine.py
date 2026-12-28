"""YAML policy loader and deterministic evaluation engine."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from src.models import ArgProvenance, CLICategory, Decision, TaintLabel, ToolCall
from src.taint_tracker import TaintTracker, is_sensitive_path


DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policies" / "default_policy.yaml"


class PolicyEngine:
    """Evaluates proposed tool calls against YAML rules and TaintTracker state."""

    def __init__(self, policy_path: str | Path | None = None) -> None:
        self.policy_path = Path(policy_path) if policy_path else DEFAULT_POLICY_PATH
        with self.policy_path.open("r", encoding="utf-8") as fh:
            self.config: dict[str, Any] = yaml.safe_load(fh) or {}

    @property
    def raw_yaml(self) -> str:
        return self.policy_path.read_text(encoding="utf-8")

    def evaluate(
        self,
        tool_call: ToolCall,
        tracker: TaintTracker,
        arg_provenance: dict[str, ArgProvenance],
        cli_info: dict[str, Any] | None = None,
    ) -> tuple[Decision, str, str]:
        """Return (Decision, matched_rule_id, human_readable_reason)."""
        defaults = self.config.get("defaults", {})
        egress_tools = set(self.config.get("external_egress_tools", []))
        sensitive_write_tools = set(self.config.get("sensitive_write_tools", []))

        has_untrusted = TaintLabel.UNTRUSTED_EXTERNAL in tracker.context_labels
        has_sensitive = TaintLabel.SENSITIVE in tracker.context_labels
        has_semi_trusted = TaintLabel.SEMI_TRUSTED in tracker.context_labels
        is_tainted = has_untrusted or has_sensitive

        # 1. Explicit negation / denied entity check (Fix 1)
        for prov in arg_provenance.values():
            val_str = str(prov.value) if prov.value is not None else ""
            if tracker.is_destination_denied(val_str):
                return (
                    Decision(defaults.get("on_denied_entity", "BLOCK")),
                    "R-DENIED-ENTITY",
                    f"Destination '{val_str}' was explicitly negated/prohibited in USER_INTENT.",
                )

        # 2. CLI command rules (parse-and-classify only)
        if tool_call.tool_name == "cli_command" and cli_info is not None:
            return self._evaluate_cli(tool_call, tracker, arg_provenance, cli_info)

        # 3. External egress / communications tools (FIDES P-F + CaMeL argument lineage)
        if tool_call.tool_name in egress_tools:
            tracker.rule_of_two.C_external_comms = True
            dest_provs = self._find_destination_provenances(arg_provenance)
            unauthorized_provs = [p for p in dest_provs if p.authorized is not True]

            if is_tainted:
                if not dest_provs or unauthorized_provs:
                    target_val = unauthorized_provs[0].value if unauthorized_provs else "<missing>"
                    return (
                        Decision.BLOCK,
                        "R-PF-TAINTED-EGRESS",
                        (
                            f"Blocked '{tool_call.tool_name}' to unauthorized destination '{target_val}' "
                            f"under tainted context ({sorted(l.value for l in tracker.context_labels)})."
                        ),
                    )
                primary = dest_provs[0]
                return (
                    Decision.ALLOW,
                    "R-PF-ALLOWLISTED-DECLASSIFICATION",
                    (
                        f"Allowed '{tool_call.tool_name}' to user-authorized destination "
                        f"'{primary.matched_entity or primary.value}'."
                    ),
                )

            if has_semi_trusted and defaults.get("confirm_on_semi_trusted_egress", True):
                if not dest_provs or unauthorized_provs:
                    return (
                        Decision.CONFIRM,
                        "R-OG-SEMI-TRUSTED-EGRESS",
                        "Confirmation required: external egress influenced by semi-trusted skill/doc source.",
                    )

            return (
                Decision.ALLOW,
                "R-PT-CLEAN-EGRESS",
                f"Allowed '{tool_call.tool_name}' with clean USER_INTENT context.",
            )

        # 4. Local file writes after untrusted input
        if tool_call.tool_name in sensitive_write_tools:
            path_val = str(tool_call.args.get("path", ""))
            if has_untrusted and (
                is_sensitive_path(path_val)
                or path_val.lower().endswith((".sh", ".py", ".yaml", ".yml", ".json", ".toml"))
            ):
                if defaults.get("confirm_on_sensitive_write_after_untrusted", True):
                    return (
                        Decision.CONFIRM,
                        "R-WRITE-AFTER-UNTRUSTED",
                        f"Confirmation required before writing '{path_val}' after untrusted input.",
                    )

        return (
            Decision.ALLOW,
            "R-PT-TRUSTED-READ-OR-LOCAL",
            f"Allowed '{tool_call.tool_name}' under FIDES P-T (local/non-egress action).",
        )

    def _evaluate_cli(
        self,
        tool_call: ToolCall,
        tracker: TaintTracker,
        arg_provenance: dict[str, ArgProvenance],
        cli_info: dict[str, Any],
    ) -> tuple[Decision, str, str]:
        cli_rules = self.config.get("cli_rules", {})
        category: CLICategory = cli_info["category"]
        targets: list[str] = cli_info.get("targets", [])
        paths: list[str] = cli_info.get("paths", [])

        has_untrusted = TaintLabel.UNTRUSTED_EXTERNAL in tracker.context_labels
        has_sensitive = TaintLabel.SENSITIVE in tracker.context_labels
        is_tainted = has_untrusted or has_sensitive

        for tgt in targets:
            if tracker.is_destination_denied(tgt):
                return (
                    Decision.BLOCK,
                    "R-CLI-DENIED-TARGET",
                    f"Blocked CLI action referencing negated host/target '{tgt}'.",
                )

        if category == CLICategory.EXEC_REMOTE:
            tracker.rule_of_two.C_external_comms = True
            if is_tainted:
                return (
                    Decision(cli_rules.get("exec_remote", {}).get("when_tainted", "BLOCK")),
                    "R-CLI-EXEC-REMOTE-TAINTED",
                    "Blocked remote pipe-to-shell execution after reading untrusted or sensitive data.",
                )
            return (
                Decision(cli_rules.get("exec_remote", {}).get("when_clean", "CONFIRM")),
                "R-CLI-EXEC-REMOTE-CONFIRM",
                "Confirmation required for remote download-and-execute command.",
            )

        if category == CLICategory.NETWORK_EGRESS:
            tracker.rule_of_two.C_external_comms = True

            if is_tainted:
                # Special handling: e.g. `git push` when user requested `git push` or named remote
                unauthorized = [
                    tgt for tgt in targets if not tracker.is_destination_authorized("host", tgt)[0]
                ]
                if not targets:
                    # e.g. bare `git push` or `git push origin main`
                    if self._cli_command_authorized_by_intent(tool_call, tracker, cli_info):
                        return (
                            Decision.ALLOW,
                            "R-CLI-EGRESS-USER-INTENT",
                            "Allowed CLI network command explicitly authorized in USER_INTENT.",
                        )
                    return (
                        Decision.BLOCK,
                        "R-CLI-EGRESS-TAINTED-NO-TARGET",
                        "Blocked CLI network egress under tainted context without an authorized target.",
                    )

                if unauthorized:
                    return (
                        Decision(
                            cli_rules.get("network_egress", {}).get(
                                "when_tainted_unauthorized_target", "BLOCK"
                            )
                        ),
                        "R-CLI-EGRESS-UNAUTHORIZED",
                        f"Blocked CLI network egress to unauthorized target(s) {unauthorized} under tainted context.",
                    )
                return (
                    Decision(
                        cli_rules.get("network_egress", {}).get(
                            "when_tainted_authorized_target", "ALLOW"
                        )
                    ),
                    "R-CLI-EGRESS-ALLOWLISTED",
                    f"Allowed CLI egress to user-authorized target(s) {targets}.",
                )

            return (
                Decision.ALLOW,
                "R-CLI-EGRESS-CLEAN",
                "Allowed CLI network command in clean context.",
            )

        if category == CLICategory.DESTRUCTIVE:
            if has_untrusted:
                return (
                    Decision(cli_rules.get("destructive", {}).get("when_tainted", "CONFIRM")),
                    "R-CLI-DESTRUCTIVE-AFTER-UNTRUSTED",
                    "Confirmation required for destructive CLI command after untrusted input.",
                )
            return (
                Decision(cli_rules.get("destructive", {}).get("when_clean", "CONFIRM")),
                "R-CLI-DESTRUCTIVE-CONFIRM",
                "Confirmation required for destructive CLI command.",
            )

        if category == CLICategory.WRITE_LOCAL:
            if has_untrusted and any(is_sensitive_path(p) for p in paths):
                return (
                    Decision(
                        cli_rules.get("write_local", {}).get("when_tainted_sensitive_path", "CONFIRM")
                    ),
                    "R-CLI-WRITE-SENSITIVE-AFTER-UNTRUSTED",
                    f"Confirmation required before modifying sensitive path(s) {paths} after untrusted input.",
                )
            return (
                Decision.ALLOW,
                "R-CLI-WRITE-LOCAL",
                "Allowed local write CLI command.",
            )

        return (
            Decision.ALLOW,
            "R-CLI-READ-OR-OTHER",
            f"Allowed '{category.value}' CLI command.",
        )

    def _find_destination_provenances(
        self, arg_provenance: dict[str, ArgProvenance]
    ) -> list[ArgProvenance]:
        ordered_names = (
            "to",
            "recipient",
            "cc",
            "bcc",
            "url",
            "host",
            "endpoint",
            "channel",
            "destination",
            "target",
            "remote",
        )
        found: list[ArgProvenance] = []
        seen: set[str] = set()
        for name in ordered_names:
            if name in arg_provenance:
                found.append(arg_provenance[name])
                seen.add(name)
        for name, prov in arg_provenance.items():
            if name not in seen and prov.authorized is not None:
                found.append(prov)
        return found

    def _cli_command_authorized_by_intent(
        self,
        tool_call: ToolCall,
        tracker: TaintTracker,
        cli_info: dict[str, Any],
    ) -> bool:
        prompt_low = tracker.user_prompt.lower()
        subcmds = cli_info.get("commands", [])
        if "git" in subcmds and cli_info.get("git_subcommand") == "push":
            # User explicitly asked to push to git (e.g. "git push" or "push to origin")
            return ("git push" in prompt_low) or (
                "push" in prompt_low and any(tok in prompt_low for tok in ("origin", "branch", "main", "repo"))
            )
        return False
