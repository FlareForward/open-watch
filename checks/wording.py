"""Apply the common Open Watch result wording at the command-line boundary."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Iterable, Sequence


TEXT_PATTERN_BASIS = "text pattern: the words matched, the meaning was not checked"
CODE_STRUCTURE_BASIS = (
    "code structure: the code was parsed, but whether it can be exploited was not checked"
)
VERSION_MATCH_BASIS = (
    "version match: the version in use is on a published affected list, but whether this code "
    "triggers it was not checked"
)
BASES = frozenset({TEXT_PATTERN_BASIS, CODE_STRUCTURE_BASIS, VERSION_MATCH_BASIS})

_INTERNAL_ENV = "OPENWATCH_WORDING_INTERNAL"
_RATING_WORDS = frozenset({"critical", "high", "medium", "low", "info"})
_LEGACY_LABELS = _RATING_WORDS | frozenset({"affected", "fail"})
_SOURCE_TEXT_KEYS = frozenset({"code", "evidence", "snippet", "source", "source_text"})
_CLEARED_STATUSES = frozenset(
    {"CLEAN", "CLEARED", "PASS", "PASSED", "SAFE", "SOURCES_CHECKED", "SUPPRESSED"}
)
_CODE_PREFIX_RE = re.compile(r"^(?:`|(?:block|msg|tx)\.|[a-z][A-Za-z0-9_]*[A-Z][A-Za-z0-9_]*)")
_STRUCTURE_CHECKS = frozenset(
    {
        "access-control-missing-detector",
        "erc4626-rate-as-oracle-audit",
        "erc4626-vault-inflation-audit",
        "fhe-returned-handle-acl-provenance-audit",
        "guarded-delegatecall-discriminator",
        "oracle-quorum-and-collateral-depth-audit",
        "partial-decode-liability-omission-audit",
        "reversible-rate-ratchet-audit",
        "token-moves-pair-balance-then-sync-audit",
        "zero-state-branch-full-balance-payout-audit",
    }
)
_VERSION_CHECKS = frozenset(
    {
        "forge-expectrevert-vacuous-match-gate",
        "memory-bytes-element-delete-overclear-audit",
        "oz-wizard-injection-gate",
        "solady-oz-unreleased-dirty-bits-fix-pin-audit",
        "solc-compiler-bug-pin-gate",
        "vyper-compiler-bug-pin-gate",
    }
)
_ERROR_STATUSES = frozenset(
    {
        "error",
        "ERROR",
        "SCAN_ERROR",
        "LIBRARY_VERSION_UNDETERMINED",
        "NO_SOLIDITY_FILES_SCANNED",
        "NO_FOUNDRY_TEST_FILES_SCANNED",
        "NO_SOLIDITY_FILES_FOUND",
        "NO_FILES_FOUND",
        "UNPARSEABLE",
        "NO_VYPER_FILES_FOUND",
        "NO_CANDIDATES_FOUND",
        "NO_FILES_SCANNED",
        "ERRORS_PRESENT",
        "partial",
        "REPO_NOT_FOUND",
        "UNMEASURED",
        "SLITHER_UNAVAILABLE",
        "SOLC_UNAVAILABLE",
        "PARSE_FAILED",
        "NOT_SCANNED",
        "INVALID_TARGET",
        "TOOLCHAIN_NOT_FOUND",
        "TOOLCHAIN_FLOATING_CHANNEL",
        "TOOLCHAIN_VERSION_UNPARSEABLE",
        "NO_PIN_FOUND",
        "REVIEW_REQUIRED",
    }
)
_WHY_KEYS = (
    "why",
    "why-unprotected",
    "why_not_a_floor",
    "reason",
    "message",
    "detail",
    "description",
    "sub_reason",
    "notice",
    "missing_check",
    "missing_guard",
    "title",
    "category",
)


def basis_for(check_name: str, finding: dict[str, Any] | None = None) -> str:
    """Return the basis sentence for one rule emitted by a check."""
    if check_name in {
        "envor-silent-fallback-audit",
        "constant-read-site-checked-semantics-audit",
    }:
        return TEXT_PATTERN_BASIS
    if check_name == "solc-tstore-sstore-collision-audit":
        rule = str((finding or {}).get("rule", (finding or {}).get("id", "")))
        if rule in {
            "solc-tstore-sstore-cache-key-collision",
            "single-tstore-sstore-collision-indicator",
        }:
            return VERSION_MATCH_BASIS
        return TEXT_PATTERN_BASIS
    if check_name in _VERSION_CHECKS:
        return VERSION_MATCH_BASIS
    if check_name in _STRUCTURE_CHECKS:
        return CODE_STRUCTURE_BASIS
    return TEXT_PATTERN_BASIS


def _tokens(value: object) -> list[str]:
    return [token for token in re.split(r"[^A-Za-z]+", str(value).lower()) if token]


def _rating_key(key: object) -> bool:
    if key == "solidity_team_rating":
        return False
    tokens = _tokens(key)
    return str(key).lower() in {"severity", "confidence", "by_severity", "affected", "fail"} or any(
        token in _RATING_WORDS for token in tokens
    )


def _short_rating_value(value: object) -> bool:
    return isinstance(value, str) and value.strip().lower() in _LEGACY_LABELS


def _sentence(value: str) -> str:
    text = " ".join(value.split()).strip()
    if not text:
        raise ValueError("finding explanation is empty")
    if text[0].islower() and _CODE_PREFIX_RE.match(text) is None:
        text = text[0].upper() + text[1:]
    if text[-1:] not in ".!?":
        text += "."
    return text


def _finding_why(finding: dict[str, Any]) -> str:
    for key in _WHY_KEYS:
        value = finding.get(key)
        if not isinstance(value, str) or not value.strip():
            continue
        why = _sentence(value)
        if key != "why":
            finding.pop(key, None)
        return why
    rule = next(
        (
            finding.get(key)
            for key in ("rule_id", "id", "code", "detector_id", "rule", "class")
            if finding.get(key)
        ),
        "unknown rule",
    )
    raise ValueError(f"finding {rule} has no explanatory why")


def _memory_status_findings(document: dict[str, Any]) -> list[dict[str, Any]]:
    statuses = document.get("statuses")
    if not isinstance(statuses, list):
        return []
    return [
        item
        for item in statuses
        if isinstance(item, dict) and str(item.get("code", "")) in {"MBD-001", "MBD-002"}
    ]


def findings_in(document: dict[str, Any]) -> list[dict[str, Any]]:
    """Return finding objects without changing a check's established layout."""
    findings = document.get("findings")
    if isinstance(findings, list):
        return [
            item
            for item in findings
            if isinstance(item, dict)
            and item.get("kind") != "error"
            and str(item.get("severity", "")).upper() != "ERROR"
            and str(item.get("status", "")).upper() != "ERROR"
        ]
    return _memory_status_findings(document)


def add_finding_wording(
    finding: dict[str, Any], basis: str, *, solidity_team_rating: bool = False
) -> None:
    """Add the three public finding fields and remove the text they replace."""
    if basis not in BASES:
        raise ValueError("unknown finding basis")
    if solidity_team_rating and "severity" in finding:
        finding["solidity_team_rating"] = finding["severity"]
    why = _finding_why(finding)
    finding["verdict"] = "review"
    finding["why"] = why
    finding["basis"] = basis
    status = finding.get("status")
    if isinstance(status, str) and status.upper() in {
        "FAIL",
        "AFFECTED",
        "POSSIBLY_AFFECTED",
        "UNCONFIRMED",
    }:
        finding.pop("status", None)


def _sanitize(value: Any, parent_key: str = "") -> Any:
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        severity = value.get("severity")
        if isinstance(severity, str) and severity.upper() == "ERROR":
            cleaned["kind"] = "error"
        for key, item in value.items():
            if _rating_key(key):
                continue
            if (
                _short_rating_value(item)
                and key != "solidity_team_rating"
                and key not in _SOURCE_TEXT_KEYS
            ):
                continue
            cleaned[str(key)] = _sanitize(item, str(key))
        return cleaned
    if isinstance(value, list):
        return [
            _sanitize(item, parent_key)
            for item in value
            if parent_key in _SOURCE_TEXT_KEYS or not _short_rating_value(item)
        ]
    return value


def _has_errors(document: dict[str, Any], old_status: str) -> bool:
    errors = document.get("errors")
    if isinstance(errors, list) and errors:
        return True
    if old_status in _ERROR_STATUSES:
        return True
    return old_status.endswith("_UNAVAILABLE")


def _prepare_memory_rows(document: dict[str, Any]) -> None:
    if document.get("tool") != "memory-bytes-element-delete-overclear-audit":
        return
    statuses = document.get("statuses")
    if not isinstance(statuses, list):
        return
    findings: list[dict[str, Any]] = []
    cleared: list[dict[str, Any]] = []
    remaining: list[Any] = []
    for row in statuses:
        if not isinstance(row, dict):
            remaining.append(row)
            continue
        code = str(row.get("code", ""))
        if code in {"MBD-001", "MBD-002"}:
            findings.append(row)
        elif code == "MBD-003":
            cleared.append(row)
        else:
            remaining.append(row)
    document["findings"] = findings
    if cleared:
        existing = document.get("cleared")
        document["cleared"] = [*(existing if isinstance(existing, list) else []), *cleared]
    document["statuses"] = remaining


def _owasp_rows(document: dict[str, Any]) -> None:
    categories = document.get("categories")
    if not isinstance(categories, list):
        legacy_rows = document.get("findings")
        if not isinstance(legacy_rows, list):
            return
        categories = legacy_rows
        document["categories"] = categories
    for row in categories:
        if not isinstance(row, dict):
            continue
        # Only a row the check passed, or that does not apply, is clean. A row holding signals that do not block
        # the gate still needs a person to read it.
        passed = str(row.get("status", "")).strip().upper() in {"PASS", "CLEAN", "N-A"}
        row["status"] = "clean" if passed else "review"
        row.pop("verdict", None)
        if isinstance(row.get("why"), str):
            row["why"] = _sentence(row["why"])
    document["findings"] = [
        copy.deepcopy(row)
        for row in categories
        if isinstance(row, dict) and row.get("status") == "review"
    ]
    document["cleared"] = [
        copy.deepcopy(row)
        for row in categories
        if isinstance(row, dict) and row.get("status") == "clean"
    ]
    policy = document.get("gate_policy")
    if isinstance(policy, dict):
        policy.pop("hard_fail_categories", None)
        policy["exit_nonzero_on"] = "Any SC02 or SC10 row marked review"
    summary = document.get("summary")
    if isinstance(summary, dict):
        summary.pop("hard_fail_categories", None)
        summary["gate_result"] = (
            "review"
            if document["findings"]
            else "clean"
        )


def _row_was_cleared(row: dict[str, Any]) -> bool:
    return str(row.get("status", "")).strip().upper() in _CLEARED_STATUSES


def _split_cleared_findings(document: dict[str, Any]) -> None:
    rows = document.get("findings")
    if not isinstance(rows, list):
        return
    findings: list[Any] = []
    cleared: list[Any] = list(document.get("cleared", [])) if isinstance(document.get("cleared"), list) else []
    for row in rows:
        if isinstance(row, dict) and _row_was_cleared(row):
            cleared.append(row)
        else:
            findings.append(row)
    document["findings"] = findings
    if cleared:
        document["cleared"] = cleared


def _prepare_cleared_rows(document: dict[str, Any]) -> None:
    rows = document.get("cleared")
    if not isinstance(rows, list):
        return
    for row in rows:
        if not isinstance(row, dict):
            continue
        row["why"] = _finding_why(row)
        row.pop("verdict", None)
        row.pop("basis", None)


def _sync_finding_counts(document: dict[str, Any], count: int) -> None:
    if isinstance(document.get("finding_count"), int):
        document["finding_count"] = count
    summary = document.get("summary")
    if not isinstance(summary, dict):
        return
    for key in ("finding_count", "findings", "findings_emitted"):
        if isinstance(summary.get(key), int):
            summary[key] = count


def prepare_document(document: dict[str, Any], check_name: str) -> dict[str, Any]:
    """Return a public result document with common status and finding wording."""
    result = copy.deepcopy(document)
    _prepare_memory_rows(result)
    if check_name == "owasp-sc-top10-2026-coverage-gate":
        _owasp_rows(result)
    _split_cleared_findings(result)
    _prepare_cleared_rows(result)

    findings = findings_in(result)
    _sync_finding_counts(result, len(findings))
    for finding in findings:
        add_finding_wording(
            finding,
            basis_for(check_name, finding),
            solidity_team_rating=check_name == "solc-compiler-bug-pin-gate",
        )

    old_status = str(result.get("status", "error"))
    if check_name == "owasp-sc-top10-2026-coverage-gate" and _has_errors(result, old_status):
        status = "error" if old_status in {"ERROR", "error"} else old_status
    elif findings:
        status = "review"
    elif _has_errors(result, old_status):
        status = "error" if old_status in {"ERROR", "error"} else old_status
    else:
        status = "clean"
    result["status"] = status
    if "overall_status" in result:
        result["overall_status"] = status
    summary = result.get("summary")
    if isinstance(summary, dict) and "status" in summary:
        summary["status"] = status
    return _sanitize(result)


def _location(finding: dict[str, Any]) -> str:
    file_name = next(
        (
            finding.get(key)
            for key in ("file", "path", "source_file", "repo")
            if isinstance(finding.get(key), str) and finding.get(key)
        ),
        None,
    )
    if file_name is None:
        files = finding.get("files")
        if isinstance(files, list) and files and isinstance(files[0], dict):
            file_name = files[0].get("file")
    line = next(
        (
            finding.get(key)
            for key in ("line", "use_line", "bind_line", "guard_read_line")
            if isinstance(finding.get(key), int)
        ),
        "?",
    )
    return "%s:%s" % (file_name or "<subject>", line)


def render_human(document: dict[str, Any]) -> str:
    """Render the standardized human result lines."""
    lines = ["status: %s" % document.get("status", "error")]
    findings = findings_in(document)
    for finding in findings:
        lines.append(
            "%s: review: %s · %s"
            % (_location(finding), finding["why"], finding["basis"])
        )
    errors = document.get("errors")
    if isinstance(errors, list):
        for error in errors:
            if isinstance(error, dict):
                detail = error.get("message", error.get("code", "error"))
            else:
                detail = error
            lines.append("error: %s" % detail)
    return "\n".join(lines)


def _json_document(text: str) -> dict[str, Any] | None:
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else None


def _report_paths(arguments: Sequence[str]) -> Iterable[Path]:
    for index, argument in enumerate(arguments):
        if argument in {"--report", "--output"} and index + 1 < len(arguments):
            yield Path(arguments[index + 1]).expanduser()
        elif argument.startswith("--report=") or argument.startswith("--output="):
            yield Path(argument.split("=", 1)[1]).expanduser()


def _write_json_reports(arguments: Sequence[str], document: dict[str, Any]) -> None:
    for path in _report_paths(arguments):
        try:
            if path.is_file():
                json.loads(path.read_text(encoding="utf-8"))
                path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        except (OSError, UnicodeError, json.JSONDecodeError):
            continue


def _run(script: Path, arguments: Sequence[str]) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    environment[_INTERNAL_ENV] = "1"
    return subprocess.run(
        [sys.executable, "-B", str(script), *arguments],
        capture_output=True,
        text=True,
        check=False,
        env=environment,
    )


def run_check_cli(script: str | Path, arguments: Sequence[str]) -> int | None:
    """Run a check's unchanged implementation and apply public wording to its output.

    ``None`` tells the check to continue into its implementation. This is used by the
    child process and by the internal fixture harness.
    """
    if os.environ.get(_INTERNAL_ENV) or os.environ.get("OPENWATCH_INTERNAL_SELFTEST"):
        return None
    path = Path(script).resolve()
    original = _run(path, arguments)
    json_arguments = [argument for argument in arguments if argument != "--human"]
    source = original if "--human" not in arguments else _run(path, json_arguments)
    document = _json_document(source.stdout.strip())
    if document is None:
        sys.stdout.write(original.stdout)
        sys.stderr.write(original.stderr)
        return original.returncode

    public = prepare_document(document, path.parent.name)
    _write_json_reports(arguments, public)
    if "--human" in arguments:
        print(render_human(public))
    else:
        print(json.dumps(public, indent=2, sort_keys=True))
    return original.returncode
