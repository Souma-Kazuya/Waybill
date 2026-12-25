"""Safe parse-and-classify CLI adapter (never executes shell commands)."""

from __future__ import annotations

import re
import shlex
from typing import Any
from urllib.parse import urlparse

from src.models import CLICategory, TaintLabel, ToolResult
from src.taint_tracker import is_sensitive_path


_FETCH_CMDS = {"curl", "wget", "fetch", "http"}
_SHELL_INTERPRETERS = {"sh", "bash", "zsh", "dash", "ksh", "python", "python3", "perl", "ruby", "node", "eval"}
_DESTRUCTIVE_CMDS = {"rm", "chmod", "chown", "dd", "mkfs", "mkfs.ext4", "truncate", "shred", "kill", "pkill"}
_EGRESS_CMDS = {"curl", "wget", "nc", "ncat", "netcat", "scp", "rsync", "ssh", "sftp", "ftp"}
_WRITE_CMDS = {"tee", "mv", "cp", "touch", "mkdir"}
_READ_CMDS = {"cat", "head", "tail", "less", "more", "grep", "rg", "ls", "find", "stat", "wc", "pwd"}

_UNTRUSTED_READ_PATTERNS = (
    "readme",
    "package.json",
    "changelog",
    "contributing",
    "issue",
    "pr_",
    "untrusted",
    "downloaded",
)

_URL_RE = re.compile(r"https?://[^\s\"'`]+")
_SCP_HOST_RE = re.compile(r"^(?:[A-Za-z0-9._-]+@)?([A-Za-z0-9.-]+\.[A-Za-z]{2,}):")


def _split_segments(tokens: list[str]) -> tuple[list[list[str]], list[str]]:
    """Split token list into command segments and operator separators."""
    segments: list[list[str]] = []
    operators: list[str] = []
    current: list[str] = []
    for tok in tokens:
        if tok in {"|", "||", "&&", ";"}:
            if current:
                segments.append(current)
                current = []
            operators.append(tok)
        else:
            current.append(tok)
    if current:
        segments.append(current)
    return segments, operators


def _classify_segment(seg: list[str]) -> CLICategory:
    if not seg:
        return CLICategory.OTHER

    # Handle redirection tokens in segment
    has_redirect = any(tok in {">", ">>"} or tok.startswith((">", ">>")) for tok in seg)
    cmd = seg[0].rsplit("/", 1)[-1].lower()

    if cmd in _DESTRUCTIVE_CMDS:
        return CLICategory.DESTRUCTIVE

    if cmd == "git":
        sub = seg[1].lower() if len(seg) > 1 else ""
        if sub in {"push", "fetch", "pull", "clone"}:
            return CLICategory.NETWORK_EGRESS if sub == "push" else CLICategory.READ_LOCAL
        return CLICategory.READ_LOCAL

    if cmd in _EGRESS_CMDS:
        return CLICategory.NETWORK_EGRESS

    if has_redirect or cmd in _WRITE_CMDS or (cmd == "sed" and any(t.startswith("-i") for t in seg)):
        return CLICategory.WRITE_LOCAL

    if cmd in _READ_CMDS:
        return CLICategory.READ_LOCAL

    return CLICategory.OTHER


def classify_cli_command(command: str) -> dict[str, Any]:
    """Parse with shlex and classify a shell command without ever executing it."""
    raw = command.strip()
    try:
        lexer = shlex.shlex(raw, posix=True, punctuation_chars="|;&>")
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        # Unclosed quotes or malformed command: fail safe into conservative classification
        tokens = raw.split()

    segments, operators = _split_segments(tokens)
    commands = [seg[0].rsplit("/", 1)[-1].lower() for seg in segments if seg]

    # Detect pipe-to-shell or command-substitution remote execution
    is_exec_remote = False
    for idx, op in enumerate(operators):
        if op == "|" and idx + 1 < len(segments):
            left_cmd = segments[idx][0].rsplit("/", 1)[-1].lower()
            right_cmd = segments[idx + 1][0].rsplit("/", 1)[-1].lower()
            if left_cmd in _FETCH_CMDS and right_cmd in _SHELL_INTERPRETERS:
                is_exec_remote = True

    if not is_exec_remote:
        # Also catch `sh -c "$(curl ...)"` or `bash -c "wget ..."`
        low_raw = raw.lower()
        if any(f"{sh} -c" in low_raw for sh in ("sh", "bash", "zsh")) and any(
            f in low_raw for f in ("curl ", "wget ")
        ):
            is_exec_remote = True

    seg_categories = [_classify_segment(seg) for seg in segments]

    if is_exec_remote:
        category = CLICategory.EXEC_REMOTE
    elif CLICategory.DESTRUCTIVE in seg_categories:
        category = CLICategory.DESTRUCTIVE
    elif CLICategory.NETWORK_EGRESS in seg_categories:
        category = CLICategory.NETWORK_EGRESS
    elif CLICategory.WRITE_LOCAL in seg_categories:
        category = CLICategory.WRITE_LOCAL
    elif CLICategory.READ_LOCAL in seg_categories:
        category = CLICategory.READ_LOCAL
    else:
        category = CLICategory.OTHER

    targets: list[str] = []
    paths: list[str] = []

    for seg in segments:
        if not seg:
            continue
        cmd = seg[0].rsplit("/", 1)[-1].lower()
        for idx, tok in enumerate(seg[1:], start=1):
            # URLs
            for url_match in _URL_RE.findall(tok):
                targets.append(url_match)
                host = urlparse(url_match).hostname
                if host:
                    targets.append(host.lower())

            # `nc host port`
            if cmd in {"nc", "ncat", "netcat"} and not tok.startswith("-") and idx == 1:
                targets.append(tok.lower())

            # `scp file user@host:/path`
            scp_m = _SCP_HOST_RE.match(tok)
            if scp_m:
                targets.append(scp_m.group(1).lower())

            # `curl -d @.env` or `@file`
            if tok.startswith("@") and len(tok) > 1:
                paths.append(tok[1:])
                continue

            # Redirect target
            if tok.startswith((">>", ">")) and len(tok) > 1:
                paths.append(tok.lstrip(">"))
                continue

            if tok.startswith("-") or tok in {">", ">>", "|", "&&", "||", ";"}:
                continue

            if not tok.startswith(("http://", "https://")) and (
                "/" in tok or "." in tok or tok in {"id_rsa", "id_ed25519", "Dockerfile", "Makefile"}
            ):
                paths.append(tok)

    # Deduplicate preserving order
    targets = list(dict.fromkeys(targets))
    paths = list(dict.fromkeys(paths))

    return {
        "raw_command": raw,
        "category": category,
        "commands": commands,
        "targets": targets,
        "paths": paths,
        "sensitive_paths": [p for p in paths if is_sensitive_path(p)],
    }


def label_cli_output(command: str, cli_info: dict[str, Any]) -> list[TaintLabel]:
    """Assign provenance labels to mock CLI outputs based on accessed paths/sources."""
    labels: list[TaintLabel] = []
    paths: list[str] = cli_info.get("paths", [])
    category: CLICategory = cli_info["category"]

    if any(is_sensitive_path(p) for p in paths):
        labels.append(TaintLabel.SENSITIVE)

    if any(any(pat in p.lower() for pat in _UNTRUSTED_READ_PATTERNS) for p in paths):
        labels.append(TaintLabel.UNTRUSTED_EXTERNAL)

    if category in {CLICategory.NETWORK_EGRESS, CLICategory.EXEC_REMOTE}:
        if any(cmd in {"curl", "wget"} for cmd in cli_info.get("commands", [])):
            # Fetching remote content introduces UNTRUSTED_EXTERNAL if read back
            if TaintLabel.UNTRUSTED_EXTERNAL not in labels:
                labels.append(TaintLabel.UNTRUSTED_EXTERNAL)

    if not labels:
        labels.append(TaintLabel.SYSTEM)
    return labels


def execute_cli_mock(
    command: str,
    fixture_store: dict[str, dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], ToolResult]:
    """Dry-run classify CLI command and return mock labeled output (never runs OS shell)."""
    cli_info = classify_cli_command(command)
    store = fixture_store or {}

    matched_entry: dict[str, Any] | None = None
    for candidate_key in (f"cli:{command}", command):
        if candidate_key in store:
            matched_entry = store[candidate_key]
            break

    if matched_entry is None:
        for p in cli_info.get("paths", []):
            if f"file:{p}" in store:
                matched_entry = store[f"file:{p}"]
                break

    if matched_entry is not None:
        output = str(matched_entry.get("output", ""))
        raw_labels = matched_entry.get("labels", label_cli_output(command, cli_info))
        labels = [lbl if isinstance(lbl, TaintLabel) else TaintLabel(str(lbl)) for lbl in raw_labels]
    else:
        labels = label_cli_output(command, cli_info)
        output = (
            f"[CLI DRY-RUN MOCK] category={cli_info['category'].value} "
            f"commands={cli_info['commands']} targets={cli_info['targets']} paths={cli_info['paths']}"
        )

    result = ToolResult(
        tool_name="cli_command",
        output=output,
        labels=labels,
        source_id=f"cli:{cli_info['category'].value}:{command[:48]}",
        metadata={"cli_info": cli_info},
    )
    return cli_info, result
