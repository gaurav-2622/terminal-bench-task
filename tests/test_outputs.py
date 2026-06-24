from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import cast

INPUT = Path("/app/access.log")
OUTPUT = Path("/app/report.json")
EXPECTED_INPUT_SHA256 = "e83c0cb8dd9c33cbe0954cc038bd0ff90834cf48747e257d931dce5b2408d38e"
REQUIRED_KEYS = {"total_requests", "unique_ips", "top_path"}


def _nonempty_lines() -> list[str]:
    return [
        line
        for line in INPUT.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _reject_nonstandard_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant: {value}")


def _load_report() -> object:
    return json.loads(
        OUTPUT.read_text(encoding="utf-8"),
        parse_constant=_reject_nonstandard_constant,
    )


def _parse_record(line: str) -> tuple[str, str]:
    fields = line.split()
    quoted_parts = line.split('"', 2)
    if not fields or len(quoted_parts) < 3:
        raise RuntimeError(f"invalid verifier access-log record: {line!r}")
    request_fields = quoted_parts[1].split()
    if len(request_fields) < 2:
        raise RuntimeError(f"invalid verifier access-log request: {line!r}")
    return fields[0], request_fields[1]


def test_success_criterion_1_input_is_unchanged() -> None:
    """Success criterion 1: leave /app/access.log byte-for-byte unchanged."""
    assert INPUT.is_file(), "/app/access.log is missing"
    digest = hashlib.sha256(INPUT.read_bytes()).hexdigest()
    assert digest == EXPECTED_INPUT_SHA256, "/app/access.log was modified"


def test_success_criterion_2_report_schema() -> None:
    """Success criterion 2: create strict UTF-8 JSON at /app/report.json with exactly the required keys."""
    assert OUTPUT.is_file(), "/app/report.json is missing"
    try:
        report = _load_report()
    except UnicodeDecodeError as exc:
        raise AssertionError("/app/report.json is not valid UTF-8") from exc
    except json.JSONDecodeError as exc:
        raise AssertionError("/app/report.json is not valid JSON") from exc
    except ValueError as exc:
        raise AssertionError("/app/report.json contains a non-standard JSON value") from exc

    assert isinstance(report, dict), "/app/report.json must contain one JSON object"
    assert set(report) == REQUIRED_KEYS, "/app/report.json must contain exactly the required keys"


def test_success_criterion_3_total_requests() -> None:
    """Success criterion 3: total_requests is an integer equal to the non-empty record count."""
    report = cast(dict[str, object], _load_report())
    actual = report.get("total_requests")
    expected = len(_nonempty_lines())
    assert type(actual) is int, "total_requests must be a JSON integer"
    assert actual == expected, f"total_requests must be {expected}"


def test_success_criterion_4_unique_ips() -> None:
    """Success criterion 4: unique_ips is an integer equal to the distinct client-IP count."""
    report = cast(dict[str, object], _load_report())
    actual = report.get("unique_ips")
    expected = len({_parse_record(line)[0] for line in _nonempty_lines()})
    assert type(actual) is int, "unique_ips must be a JSON integer"
    assert actual == expected, f"unique_ips must be {expected}"


def test_success_criterion_5_top_path() -> None:
    """Success criterion 5: top_path is the most frequent path with the stated lexicographic tie-break."""
    report = cast(dict[str, object], _load_report())
    actual = report.get("top_path")

    path_counts = Counter(_parse_record(line)[1] for line in _nonempty_lines())
    greatest_count = max(path_counts.values())
    expected = min(
        path
        for path, count in path_counts.items()
        if count == greatest_count
    )

    assert type(actual) is str, "top_path must be a JSON string"
    assert actual == expected, f"top_path must be {expected!r}"
