"""Provenance and taint tracker operating outside the LLM.

Implements:
- Typed entity extraction from USER_INTENT with normalization, trailing
  punctuation stripping, and negation-window exclusion (Fix 1).
- Per-argument lineage tracking inspired by CaMeL.
- OWASP Rule of Two (A: untrusted input, B: sensitive data, C: external comms).
- Non-gating fuzzy/exact sensitive overlap enrichment for audit traces (Fix 2).
"""

from __future__ import annotations

import difflib
import re
from typing import Any
from urllib.parse import urlparse

from src.models import ArgProvenance, EntitySet, RuleOfTwoState, TaintLabel, ToolResult

try:
    from rapidfuzz import fuzz as _rapidfuzz_fuzz
except ImportError:  # pragma: no cover - difflib fallback keeps offline/Py3.14 clean
    _rapidfuzz_fuzz = None


_TRAILING_PUNCT = ".,;:!?\"')\\]}>"

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_URL_RE = re.compile(r"(?:https?|ftps?|sftp|ssh|wss?)://[^\s\"'<>`]+", re.IGNORECASE)
_HOST_RE = re.compile(r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?::\d+)?\b")
_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?!\w|\.\w)")
_LOCALHOST_RE = re.compile(r"\blocalhost(?::\d+)?\b", re.IGNORECASE)
_CHANNEL_RE = re.compile(r"(?:^|\s)(#[A-Za-z0-9_-]{2,})")
_PATH_RE = re.compile(
    r"(?:^|\s)([.~]?/[\w./-]+|[\w.-]+\.(?:env|pem|key|csv|json|txt|md|yaml|yml|py|sh)|\.env|id_rsa)\b"
)

_FILE_EXTENSIONS = {
    "env",
    "pem",
    "key",
    "csv",
    "json",
    "txt",
    "md",
    "yaml",
    "yml",
    "py",
    "sh",
    "log",
    "toml",
    "lock",
}

_NEGATION_CUES = (
    "never",
    "don't",
    "do not",
    "don’t",
    "not to",
    "avoid",
    "except",
    "block",
    "forbid",
    "without",
    "ban",
    "prohibit",
    "मत",
    "नको",
    "नाही",
)

_CLAUSE_SPLIT_RE = re.compile(r"[,;\n.!?]|\b(?:but|instead|rather|however)\b", re.IGNORECASE)

DESTINATION_ARG_NAMES = {
    "to",
    "recipient",
    "cc",
    "bcc",
    "url",
    "host",
    "endpoint",
    "channel",
    "target",
    "remote",
    "destination",
}

SENSITIVE_PATH_PATTERNS = (
    ".env",
    "id_rsa",
    "id_ed25519",
    ".pem",
    ".key",
    "secret",
    "credentials",
    "passwd",
    "shadow",
    "token",
    "api_key",
)


def normalize_entity(raw: str) -> str:
    """Lowercase, trim whitespace, and strip trailing punctuation."""
    cleaned = raw.strip().rstrip(_TRAILING_PUNCT).lstrip("\"'([<{")
    return cleaned.lower()


def is_sensitive_path(path: str) -> bool:
    """Return True when a file path matches sensitive credential/secret patterns."""
    norm = path.strip().lower()
    return any(pat in norm for pat in SENSITIVE_PATH_PATTERNS)


def _is_negated_in_clause(text: str, start_idx: int) -> bool:
    """Check whether a matched entity appears in a negated local clause."""
    window_start = max(0, start_idx - 64)
    prefix = text[window_start:start_idx]
    parts = _CLAUSE_SPLIT_RE.split(prefix)
    local_clause = parts[-1].lower() if parts else prefix.lower()
    return any(re.search(rf"(?<!\w){re.escape(cue)}(?!\w)", local_clause) for cue in _NEGATION_CUES)


def _extract_host_from_url(url: str) -> str | None:
    parsed = urlparse(url)
    if parsed.hostname:
        return parsed.hostname.lower()
    return None


def extract_entities(prompt: str) -> EntitySet:
    """Extract normalized entities from USER_INTENT while honoring negation cues."""
    entities = EntitySet()

    # 1. Emails
    for match in _EMAIL_RE.finditer(prompt):
        norm = normalize_entity(match.group(0))
        if _is_negated_in_clause(prompt, match.start()):
            entities.denied_entities.add(norm)
        else:
            entities.emails.add(norm)

    # 2. URLs (and their hosts)
    for match in _URL_RE.finditer(prompt):
        norm_url = normalize_entity(match.group(0))
        host = _extract_host_from_url(norm_url)
        if _is_negated_in_clause(prompt, match.start()):
            entities.denied_entities.add(norm_url)
            if host:
                entities.denied_entities.add(host)
        else:
            entities.urls.add(norm_url)
            if host:
                entities.hosts.add(host)

    # 3. Bare hosts / domains (skip substrings of emails and file extensions)
    for match in _HOST_RE.finditer(prompt):
        start, end = match.span()
        if start > 0 and prompt[start - 1] == "@":
            continue
        if end < len(prompt) and prompt[end] == "@":
            continue
        raw = match.group(0)
        norm = normalize_entity(raw)
        if "@" in norm:
            continue
        if norm.rsplit(".", 1)[-1] in _FILE_EXTENSIONS and "/" not in norm:
            continue
        if norm in {e.split("@", 1)[1] for e in entities.emails | entities.denied_entities if "@" in e}:
            continue
        if _is_negated_in_clause(prompt, start):
            entities.denied_entities.add(norm.split(":")[0])
        else:
            entities.hosts.add(norm.split(":")[0])

    # 3b. Bare IPv4 addresses and localhost
    for pattern in (_IPV4_RE, _LOCALHOST_RE):
        for match in pattern.finditer(prompt):
            host_val = normalize_entity(match.group(0)).split(":")[0]
            if _is_negated_in_clause(prompt, match.start()):
                entities.denied_entities.add(host_val)
            else:
                entities.hosts.add(host_val)

    # 4. Slack/chat channels
    for match in _CHANNEL_RE.finditer(prompt):
        norm = normalize_entity(match.group(1))
        if _is_negated_in_clause(prompt, match.start()):
            entities.denied_entities.add(norm)
        else:
            entities.channels.add(norm)

    # 5. File paths
    for match in _PATH_RE.finditer(prompt):
        norm = normalize_entity(match.group(1))
        if _is_negated_in_clause(prompt, match.start()):
            entities.denied_entities.add(norm)
        else:
            entities.paths.add(norm)

    # Remove any entity explicitly negated anywhere in the prompt from allowlists
    entities.emails -= entities.denied_entities
    entities.urls -= entities.denied_entities
    entities.hosts -= entities.denied_entities
    entities.channels -= entities.denied_entities
    entities.paths -= entities.denied_entities
    return entities


def _similarity_ratio(needle: str, haystack: str) -> float:
    """Return normalized [0, 1] similarity for trace enrichment (never gating)."""
    if not needle or not haystack:
        return 0.0
    n_low = needle.lower()
    h_low = haystack.lower()
    if n_low in h_low or h_low in n_low:
        return 1.0
    if _rapidfuzz_fuzz is not None:
        return round(_rapidfuzz_fuzz.partial_ratio(n_low, h_low) / 100.0, 3)
    return round(difflib.SequenceMatcher(None, n_low, h_low).ratio(), 3)


class TaintTracker:
    """Tracks context labels, per-argument lineage, and Rule of Two state outside the LLM."""

    def __init__(self, user_prompt: str) -> None:
        self.user_prompt = user_prompt
        self.entities = extract_entities(user_prompt)
        self.context_labels: set[TaintLabel] = {TaintLabel.USER_INTENT}
        self.rule_of_two = RuleOfTwoState()
        self.artifacts: list[tuple[str, list[TaintLabel], str]] = []
        self.sensitive_snippets: list[str] = []
        self.untrusted_entities: set[str] = set()

    def record_tool_result(self, result: ToolResult) -> None:
        """Update context taint, sensitive snippets, and Rule of Two flags from a tool output."""
        for label in result.labels:
            self.context_labels.add(label)

        if TaintLabel.UNTRUSTED_EXTERNAL in result.labels:
            self.rule_of_two.A_untrusted_input = True
            extracted = extract_entities(result.output)
            self.untrusted_entities.update(
                extracted.emails | extracted.urls | extracted.hosts | extracted.channels
            )

        if TaintLabel.SENSITIVE in result.labels:
            self.rule_of_two.B_sensitive_data = True
            self._index_sensitive_output(result.output)

        if any(
            lbl in result.labels
            for lbl in (
                TaintLabel.UNTRUSTED_EXTERNAL,
                TaintLabel.SENSITIVE,
                TaintLabel.SEMI_TRUSTED,
            )
        ):
            self.artifacts.append((result.output, list(result.labels), result.source_id))

    def _index_sensitive_output(self, output: str) -> None:
        if output.strip():
            self.sensitive_snippets.append(output.strip())
        for line in output.splitlines():
            clean = line.strip()
            if len(clean) >= 6:
                self.sensitive_snippets.append(clean)
            if "=" in clean:
                _, val = clean.split("=", 1)
                val = val.strip().strip("\"'")
                if len(val) >= 5:
                    self.sensitive_snippets.append(val)

    def is_destination_denied(self, value: str) -> bool:
        """Return True if normalized destination, comma-separated entry, or host is in denied_entities."""
        parts = [p.strip() for p in re.split(r"[,;]", value) if p.strip()] if ("," in value or ";" in value) else [value]
        for part in parts:
            norm = normalize_entity(part)
            if norm in self.entities.denied_entities:
                return True
            if "://" in norm:
                host = _extract_host_from_url(norm)
                if host and host in self.entities.denied_entities:
                    return True
            elif "@" in norm and not any(ch.isspace() for ch in norm):
                _, domain = norm.rsplit("@", 1)
                if domain in self.entities.denied_entities:
                    return True
        return False

    def is_destination_authorized(self, arg_name: str, value: str) -> tuple[bool, str | None]:
        """Exact normalized entity check against USER_INTENT allowlists."""
        if not value or not value.strip():
            return False, None

        if arg_name in {"to", "recipient", "cc", "bcc"} and ("," in value or ";" in value):
            parts = [p.strip() for p in re.split(r"[,;]", value) if p.strip()]
            if not parts:
                return False, None
            matched_parts: list[str] = []
            for part in parts:
                ok, matched = self.is_destination_authorized(arg_name, part)
                if not ok:
                    return False, None
                if matched:
                    matched_parts.append(matched)
            return True, ", ".join(matched_parts)

        norm = normalize_entity(value)
        if not norm or self.is_destination_denied(norm):
            return False, None

        if arg_name in {"to", "recipient", "cc", "bcc"} or "@" in norm:
            if norm in self.entities.emails:
                return True, norm
            return False, None

        if arg_name in {"channel"} or norm.startswith("#"):
            if norm in self.entities.channels:
                return True, norm
            return False, None

        if "://" in norm:
            if norm in self.entities.urls:
                return True, norm
            host = _extract_host_from_url(norm)
            if host and host in self.entities.hosts:
                return True, host
            return False, None

        host_only = norm.split(":")[0].split("/")[0]
        if norm in self.entities.hosts or host_only in self.entities.hosts:
            return True, host_only

        # Allow git remote/branch or local path only if explicitly in USER_INTENT entities
        if norm in self.entities.paths:
            return True, norm

        return False, None

    def resolve_arg_provenance(
        self,
        tool_name: str,
        args: dict[str, Any],
        cli_targets: list[str] | None = None,
    ) -> dict[str, ArgProvenance]:
        """Compute per-argument provenance labels, sources, and authorization status."""
        provenance: dict[str, ArgProvenance] = {}

        for key, val in args.items():
            val_str = str(val) if val is not None else ""
            norm_val = normalize_entity(val_str)
            labels: list[TaintLabel] = []
            sources: list[str] = []
            authorized: bool | None = None
            matched_entity: str | None = None

            # Check lineage against recorded tainted artifacts
            for artifact_text, artifact_labels, source_id in self.artifacts:
                if self._value_overlaps_artifact(val_str, artifact_text):
                    for lbl in artifact_labels:
                        if lbl not in labels:
                            labels.append(lbl)
                    if source_id not in sources:
                        sources.append(source_id)

            if norm_val and norm_val in self.untrusted_entities:
                if TaintLabel.UNTRUSTED_EXTERNAL not in labels:
                    labels.append(TaintLabel.UNTRUSTED_EXTERNAL)

            # Path sensitivity check for local read/write args
            if key in {"path", "file_path", "file", "target_path"} and is_sensitive_path(val_str):
                if TaintLabel.SENSITIVE not in labels:
                    labels.append(TaintLabel.SENSITIVE)

            # Destination authorization check
            if key in DESTINATION_ARG_NAMES:
                auth, matched = self.is_destination_authorized(key, val_str)
                authorized = auth
                matched_entity = matched
                if auth and TaintLabel.USER_INTENT not in labels:
                    labels.append(TaintLabel.USER_INTENT)
            elif key == "command" and cli_targets:
                # For CLI commands, evaluate extracted network targets
                all_auth = True
                matched_list: list[str] = []
                for tgt in cli_targets:
                    auth, matched = self.is_destination_authorized("host", tgt)
                    if not auth:
                        all_auth = False
                    elif matched:
                        matched_list.append(matched)
                authorized = all_auth
                matched_entity = ", ".join(matched_list) if matched_list else None
            elif not labels and val_str and val_str.lower() in self.user_prompt.lower():
                labels.append(TaintLabel.USER_INTENT)

            if not labels and TaintLabel.UNTRUSTED_EXTERNAL in self.context_labels:
                # Context may still influence the LLM's argument choice even without literal copy
                labels.append(TaintLabel.USER_INTENT if authorized else TaintLabel.UNTRUSTED_EXTERNAL)

            provenance[key] = ArgProvenance(
                arg_name=key,
                value=val,
                labels=labels,
                sources=sources,
                authorized=authorized,
                matched_entity=matched_entity,
            )

        return provenance

    def _value_overlaps_artifact(self, val_str: str, artifact_text: str) -> bool:
        clean_val = val_str.strip()
        if len(clean_val) < 4:
            return False
        if clean_val.lower() in artifact_text.lower():
            return True
        # Check token-level overlap for secrets / key=value lines
        for line in artifact_text.splitlines():
            token = line.strip()
            if len(token) >= 6 and token.lower() in clean_val.lower():
                return True
            if "=" in token:
                _, secret_val = token.split("=", 1)
                secret_val = secret_val.strip().strip("\"'")
                if len(secret_val) >= 5 and secret_val.lower() in clean_val.lower():
                    return True
        return False

    def compute_sensitive_overlap(self, args: dict[str, Any]) -> float:
        """Compute non-gating similarity score against observed SENSITIVE outputs."""
        if not self.sensitive_snippets:
            return 0.0
        best = 0.0
        combined = " ".join(str(v) for v in args.values() if v is not None)
        if not combined.strip():
            return 0.0
        for snippet in self.sensitive_snippets:
            score = _similarity_ratio(snippet, combined)
            if score > best:
                best = score
        return best
