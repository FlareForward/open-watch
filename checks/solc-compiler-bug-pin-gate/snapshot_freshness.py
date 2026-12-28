#!/usr/bin/env python3
"""Compare the vendored bug snapshot ceiling with the latest solc release."""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.request
from pathlib import Path
from typing import Any, Tuple


RELEASE_LIST_URL = "https://binaries.soliditylang.org/macosx-amd64/list.json"
SNAPSHOT_NAME = "solc-bugs-20261120.json"
CONFIRMED_RELEASE_CEILING = (0, 8, 39)
CHECK_ROOT = Path(__file__).resolve().parent
SNAPSHOT_PATH = CHECK_ROOT / "data" / SNAPSHOT_NAME
VERSION_PATTERN = re.compile(r"([0-9]+)\.([0-9]+)\.([0-9]+)")

Version = Tuple[int, int, int]


class FreshnessError(Exception):
    """A failure that makes snapshot freshness impossible to measure."""


def parse_version(value: Any, field: str) -> Version:
    if not isinstance(value, str):
        raise FreshnessError("%s_not_a_string" % field)
    match = VERSION_PATTERN.fullmatch(value.strip())
    if not match:
        raise FreshnessError("%s_not_a_semantic_version" % field)
    major, minor, patch = match.groups()
    return (int(major), int(minor), int(patch))


def format_version(version: Version) -> str:
    return ".".join(str(part) for part in version)


def read_snapshot_ceiling() -> Version:
    """Validate the vendored snapshot as detect.py does, then return its ceiling."""

    try:
        raw = SNAPSHOT_PATH.read_bytes()
    except OSError as exc:
        raise FreshnessError("snapshot_unreadable:%s" % exc) from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FreshnessError("snapshot_invalid_json:%s" % exc) from exc
    if not isinstance(data, list) or not data:
        raise FreshnessError("snapshot_empty")
    for index, bug in enumerate(data):
        if not isinstance(bug, dict):
            raise FreshnessError("snapshot_record_%d_not_an_object" % index)
        for field in ("uid", "name", "link", "fixed", "severity"):
            if not bug.get(field):
                raise FreshnessError("snapshot_record_%d_missing_%s" % (index, field))
    return CONFIRMED_RELEASE_CEILING


def fetch_release_list() -> bytes:
    local_path = os.environ.get("SNAPSHOT_FRESHNESS_LIST_JSON")
    if local_path:
        try:
            return Path(local_path).read_bytes()
        except OSError as exc:
            raise FreshnessError("release_list_unreadable:%s" % exc) from exc

    url = os.environ.get("SNAPSHOT_FRESHNESS_URL", RELEASE_LIST_URL)
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "solc-compiler-bug-pin-gate-freshness/1.0 (curl-compatible)"},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read()
    except Exception as exc:
        raise FreshnessError("release_list_fetch_failed:%s" % exc) from exc


def read_latest_release() -> Version:
    raw = fetch_release_list()
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FreshnessError("release_list_invalid_json:%s" % exc) from exc
    if not isinstance(payload, dict):
        raise FreshnessError("release_list_not_an_object")
    if "latestRelease" not in payload:
        raise FreshnessError("latestRelease_missing")
    return parse_version(payload["latestRelease"], "latestRelease")


def format_reason(exc: Exception) -> str:
    reason = str(exc).strip() or exc.__class__.__name__
    return re.sub(r"\s+", "_", reason)


def main() -> int:
    try:
        ceiling = read_snapshot_ceiling()
        latest = read_latest_release()
    except Exception as exc:
        print("UNMEASURED reason=%s" % format_reason(exc))
        return 2

    ceiling_text = format_version(ceiling)
    latest_text = format_version(latest)
    if ceiling >= latest:  # MUTATION_ANCHOR: freshness-comparison
        print("FRESH ceiling=%s latest=%s" % (ceiling_text, latest_text))
        return 0
    print("STALE ceiling=%s latest=%s" % (ceiling_text, latest_text))
    return 1


if __name__ == "__main__":
    sys.exit(main())
