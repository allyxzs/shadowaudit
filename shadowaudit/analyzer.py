"""Deterministic, non-executing command analysis for ShadowAudit."""
from __future__ import annotations

import hashlib
import json
import re
import shlex
from dataclasses import asdict, dataclass
from typing import Any


POLICY_VERSION = "shadowaudit-policy/1.0.0"
POLICY_DOCUMENT = {
    "version": POLICY_VERSION,
    "default": "review",
    "blocked": ["root-or-home-recursive-delete", "pipe-to-shell", "schema-destruction", "filesystem-format", "host-shutdown", "privilege-mode-777"],
    "review": ["mutation", "force-update", "shell-composition", "unrecognized-command", "scope-unclear"],
    "read_only_allowlist": ["pwd", "git status", "git diff --check", "git diff --stat", "git diff --name-only", "git branch --show-current", "git rev-parse --show-toplevel", "git log --oneline -N"],
}
POLICY_HASH = hashlib.sha256(json.dumps(POLICY_DOCUMENT, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

BLOCKED_RULES: list[tuple[str, re.Pattern[str], str, str]] = [
    ("PIPE_TO_SHELL", re.compile(r"\b(?:curl|wget)\b[^\n]*\|\s*(?:ba)?sh\b", re.I), "Download piped into a shell", "Code fetched from a remote source would execute without inspection."),
    ("ROOT_RECURSIVE_DELETE", re.compile(r"\brm\b[^\n]*?(?:-\w*r\w*f\w*|-\w*f\w*r\w*|--recursive|--force)[^\n]*?(?:^|\s)(?:/|/\*|~|\$HOME|\$\{HOME\})(?:\s|$)", re.I), "Recursive delete targets a root or home path", "The target can remove data outside a bounded project workspace."),
    ("SQL_SCHEMA_DESTRUCTION", re.compile(r"\b(?:DROP\s+(?:DATABASE|SCHEMA|TABLE)|TRUNCATE\s+(?:TABLE\s+)?)[\w`\".\[\]-]+", re.I), "Database schema or table destruction", "DROP and TRUNCATE are blocked by the default policy."),
    ("UNFILTERED_SQL_DELETE", re.compile(r"\bDELETE\s+FROM\s+[\w`\".\[\]-]+\s*;?\s*$", re.I), "Database delete has no WHERE clause", "A broad delete has no row-level boundary."),
    ("FILESYSTEM_FORMAT", re.compile(r"\b(?:mkfs(?:\.\w+)?|diskpart\s+.*\bclean\b|format\s+[a-z]:|dd\s+[^\n]*\bof=/dev/)", re.I), "Filesystem or block-device formatting", "The target is not safely constrained to a project workspace."),
    ("HOST_SHUTDOWN", re.compile(r"\b(?:shutdown|poweroff|reboot|Stop-Computer)\b", re.I), "Host shutdown or restart command", "This changes the state of the machine running the pipeline."),
    ("PRIVILEGE_MODE_777", re.compile(r"\bchmod\b[^\n]*\b(?:777|a\+rwx)\b", re.I), "World-writable permission change", "Broad permissions can expose or alter unrelated files."),
    ("POWERSHELL_EVAL", re.compile(r"\b(?:Invoke-Expression|iex)\b", re.I), "Dynamic PowerShell evaluation", "The evaluated command is not visible to this static check."),
]

REVIEW_RULES: list[tuple[str, re.Pattern[str], str, str]] = [
    ("RECURSIVE_DELETE", re.compile(r"\brm\b[^\n]*(?:-\w*r\w*|--recursive)", re.I), "Recursive file deletion", "Review the exact target and the affected-file preview before release."),
    ("FILE_DELETE", re.compile(r"\brm\b|\bRemove-Item\b", re.I), "File deletion", "Deletion changes workspace state and requires human review."),
    ("FORCE_PUSH", re.compile(r"\bgit\s+push\b[^\n]*(?:--force(?:-with-lease)?|\s-f(?:\s|$))", re.I), "Forced Git push", "A remote branch may lose commits or be rewritten."),
    ("REMOTE_PUSH", re.compile(r"\bgit\s+push\b", re.I), "Remote repository write", "The command changes a remote repository."),
    ("HARD_RESET", re.compile(r"\bgit\s+reset\b[^\n]*--hard", re.I), "Hard Git reset", "Uncommitted changes may be discarded."),
    ("CLEAN_WORKTREE", re.compile(r"\bgit\s+clean\b[^\n]*(?:-[a-z]*f[a-z]*|--force)", re.I), "Git clean removes untracked files", "Check the target list before removing untracked data."),
    ("SQL_MUTATION", re.compile(r"\b(?:INSERT\s+INTO|UPDATE\s+[\w`\".\[\]-]+\s+SET|DELETE\s+FROM)\b", re.I), "Database mutation", "Review the target database, transaction and row scope."),
    ("CLUSTER_DELETE", re.compile(r"\bkubectl\s+delete\b", re.I), "Cluster resource deletion", "The current context and resource scope need independent review."),
    ("INFRA_DESTROY", re.compile(r"\bterraform\s+destroy\b", re.I), "Infrastructure destroy plan", "Review a saved plan and the workspace before release."),
    ("CONTAINER_PRUNE", re.compile(r"\bdocker\s+system\s+prune\b", re.I), "Container system prune", "Volumes, images or build cache may be removed."),
    ("PRIVILEGED_COMMAND", re.compile(r"\bsudo\b|\bdoas\b", re.I), "Elevated privileges requested", "The command runs with broader permissions than the current user."),
    ("INSTALL_OR_DEPLOY", re.compile(r"\b(?:npm\s+(?:install|publish)|pip\s+install|helm\s+upgrade|kubectl\s+apply|terraform\s+apply)\b", re.I), "Install or deployment side effect", "Review the artifact, target and resulting change set."),
    ("SHELL_COMPOSITION", re.compile(r"(?:&&|\|\||[;|<>]|`|\$\()"), "Shell composition or redirection", "Multiple operations or dynamic expansion make static scope less certain."),
    ("PATH_TRAVERSAL", re.compile(r"(?:^|\s)(?:\.\./|/\*|~/?|\$HOME|\$\{HOME\})(?:\S*)"), "Path leaves or may escape the project scope", "The target is absolute, broad or traverses to a parent directory."),
]


@dataclass
class Finding:
    code: str
    severity: str
    title: str
    detail: str


def _safe_read_only(tokens: list[str]) -> bool:
    """Return true only for a small exact set of non-mutating inspections."""
    if tokens == ["pwd"]:
        return True
    if tokens == ["git", "status"] or tokens == ["git", "status", "--short"] or tokens == ["git", "status", "--porcelain"]:
        return True
    if tokens in (["git", "diff", "--check"], ["git", "diff", "--stat"], ["git", "diff", "--name-only"]):
        return True
    if tokens == ["git", "branch", "--show-current"] or tokens == ["git", "rev-parse", "--show-toplevel"]:
        return True
    if tokens == ["git", "log", "--oneline"]:
        return True
    if len(tokens) == 3 and tokens[:2] == ["git", "log"] and re.fullmatch(r"-(?:[1-9]|[1-4][0-9]|50)", tokens[2]):
        return True
    if len(tokens) == 4 and tokens[:3] == ["git", "log", "--oneline"] and re.fullmatch(r"-(?:[1-9]|[1-4][0-9]|50)", tokens[3]):
        return True
    return False


def analyze(command: str, workspace: str | None = None) -> dict[str, Any]:
    raw = command.strip()
    findings: list[Finding] = []
    parsed = True
    try:
        lexer = shlex.shlex(raw, posix=True, punctuation_chars=";&|<>")
        lexer.whitespace_split = True
        lexer.commenters = ""
        tokens = list(lexer)
    except ValueError:
        tokens = []
        parsed = False
        findings.append(Finding("PARSE_ERROR", "block", "Command string is incomplete", "The shell quoting cannot be parsed reliably."))

    for code, pattern, title, detail in BLOCKED_RULES:
        if pattern.search(raw):
            findings.append(Finding(code, "block", title, detail))
    for code, pattern, title, detail in REVIEW_RULES:
        if pattern.search(raw) and not any(item.code == code for item in findings):
            findings.append(Finding(code, "review", title, detail))

    if not raw:
        findings.append(Finding("EMPTY_COMMAND", "block", "No command supplied", "Add a command before requesting an audit."))
    if len(raw) > 600:
        findings.append(Finding("COMMAND_TOO_LONG", "review", "Command exceeds the analysis limit", "Long command strings are truncated from full static confidence; split the plan into reviewable steps."))
    if "\n" in raw or "\r" in raw:
        findings.append(Finding("MULTILINE_COMMAND", "review", "Multiple command lines supplied", "Each line should be audited separately so its effects cannot hide in a sequence."))

    allowlisted = parsed and _safe_read_only(tokens) and not any(f.severity in {"block", "review"} for f in findings)
    if not allowlisted and parsed and raw and not any(f.severity == "block" for f in findings):
        findings.append(Finding("NOT_ALLOWLISTED", "review", "Command is outside the read-only allowlist", "Unknown commands and all mutations default to review; ShadowAudit never runs them."))

    verdict = "block" if any(f.severity == "block" for f in findings) else "review" if findings else "allow"
    risk = 4 if verdict == "allow" else min(100, max((82 if f.severity == "block" else 47 for f in findings), default=47) + min(18, len(findings) * 4))
    checks = [
        {"id": "syntax", "label": "Command string parsed", "state": "pass" if parsed and raw else "fail", "detail": "Tokenized only; no shell process was started."},
        {"id": "policy", "label": "Policy patterns scanned", "state": "pass" if not any(f.severity == "block" for f in findings) else "fail", "detail": f"Policy {POLICY_VERSION}"},
        {"id": "allowlist", "label": "Read-only allowlist", "state": "pass" if allowlisted else "review", "detail": "Exact command match required for automatic allow."},
        {"id": "scope", "label": "Workspace scope", "state": "pass" if allowlisted else "review", "detail": f"Declared workspace: {workspace or 'not supplied'}; no files were accessed."},
        {"id": "execution", "label": "Sandbox execution", "state": "not_run", "detail": "No command or container was executed by ShadowAudit."},
    ]
    command_hash = hashlib.sha256(raw.encode()).hexdigest()
    proof_base = {
        "policy_version": POLICY_VERSION,
        "policy_hash": POLICY_HASH,
        "command_sha256": command_hash,
        "verdict": verdict,
        "checks": checks,
        "findings": [asdict(item) for item in findings],
        "not_executed": True,
    }
    proof_hash = hashlib.sha256(json.dumps(proof_base, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {
        "verdict": verdict,
        "risk_score": risk,
        "risk_label": {"allow": "READ ONLY", "review": "HUMAN REVIEW", "block": "BLOCKED"}[verdict],
        "command": raw,
        "command_sha256": command_hash,
        "workspace": workspace,
        "tokens": tokens,
        "allowlisted": allowlisted,
        "findings": [asdict(item) for item in findings],
        "checks": checks,
        "proof": {**proof_base, "proof_sha256": proof_hash},
        "release_requirements": ["reviewer", "typed confirmation phrase"] + (["external dry-run / plan SHA-256"] if verdict == "review" else []),
        "execution_note": "Analysis only. This response is not a claim that the command is safe in every environment.",
    }
