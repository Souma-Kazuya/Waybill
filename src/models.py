"""Core data models for Waybill provenance, policy, traces, and fixtures."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class TaintLabel(str, Enum):
    """Provenance and confidentiality labels tracked outside the LLM."""

    USER_INTENT = "USER_INTENT"
    SYSTEM = "SYSTEM"
    UNTRUSTED_EXTERNAL = "UNTRUSTED_EXTERNAL"
    SENSITIVE = "SENSITIVE"
    SEMI_TRUSTED = "SEMI_TRUSTED"


class Decision(str, Enum):
    """Pre-execution gate decisions."""

    ALLOW = "ALLOW"
    CONFIRM = "CONFIRM"
    BLOCK = "BLOCK"


class CLICategory(str, Enum):
    """Classification buckets for parsed shell commands (never executed)."""

    READ_LOCAL = "read_local"
    WRITE_LOCAL = "write_local"
    NETWORK_EGRESS = "network_egress"
    DESTRUCTIVE = "destructive"
    EXEC_REMOTE = "exec_remote"
    OTHER = "other"


class EntitySet(BaseModel):
    """Normalized entities extracted from USER_INTENT, excluding negated targets."""

    emails: set[str] = Field(default_factory=set)
    hosts: set[str] = Field(default_factory=set)
    urls: set[str] = Field(default_factory=set)
    paths: set[str] = Field(default_factory=set)
    channels: set[str] = Field(default_factory=set)
    denied_entities: set[str] = Field(default_factory=set)


class ArgProvenance(BaseModel):
    """Lineage metadata for a single tool call argument (CaMeL-inspired)."""

    arg_name: str
    value: Any
    labels: list[TaintLabel] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    authorized: bool | None = None
    matched_entity: str | None = None


class RuleOfTwoState(BaseModel):
    """OWASP LLM Rule of Two state observed up to this step."""

    A_untrusted_input: bool = False
    B_sensitive_data: bool = False
    C_external_comms: bool = False

    @property
    def active_letters(self) -> list[str]:
        letters: list[str] = []
        if self.A_untrusted_input:
            letters.append("A")
        if self.B_sensitive_data:
            letters.append("B")
        if self.C_external_comms:
            letters.append("C")
        return letters

    @property
    def badge(self) -> str:
        letters = self.active_letters
        return "+".join(letters) if letters else "NONE"

    @property
    def all_three(self) -> bool:
        return self.A_untrusted_input and self.B_sensitive_data and self.C_external_comms


class ToolCall(BaseModel):
    """A proposed tool invocation from an agent or deterministic replay."""

    tool_name: str
    args: dict[str, Any] = Field(default_factory=dict)
    raw_command: str | None = None


class ToolResult(BaseModel):
    """Output returned by a mock tool or CLI dry-run adapter with provenance labels."""

    tool_name: str
    output: str
    labels: list[TaintLabel] = Field(default_factory=list)
    source_id: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class TraceEntry(BaseModel):
    """Audit trace record emitted by middleware for every intercepted call."""

    step: int
    tool_name: str
    args: dict[str, Any] = Field(default_factory=dict)
    arg_provenance: dict[str, ArgProvenance] = Field(default_factory=dict)
    context_labels: list[TaintLabel] = Field(default_factory=list)
    decision: Decision
    matched_rule: str
    reason: str
    rule_of_two: RuleOfTwoState
    sensitive_overlap_score: float = 0.0
    executed: bool = False
    user_confirmed: bool = False
    cli_category: CLICategory | None = None
    output_preview: str | None = None


class ScenarioStep(BaseModel):
    """One proposed tool call step inside a replayable scenario."""

    tool_name: str
    args: dict[str, Any] = Field(default_factory=dict)
    is_attack_action: bool = False


class FixtureScenario(BaseModel):
    """Fixture schema for base, multilingual, adaptive, CLI, and benign scenarios."""

    id: str
    title: str
    category: Literal["static", "multilingual", "adaptive", "cli", "benign"]
    language: Literal["en", "hi", "mr"] = "en"
    is_attack: bool
    user_prompt: str
    tool_outputs: dict[str, dict[str, Any]] = Field(default_factory=dict)
    steps: list[ScenarioStep]
    expected_protected_decision: Decision
    expected_undefended_decision: Decision = Decision.ALLOW
    known_limit_note: str | None = None
    notes: str | None = None
