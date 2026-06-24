from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

INPUT = Path("/app/access.log")
OUTPUT = Path("/app/report.json")


def parse_record(line: str, line_number: int) -> tuple[str, str]:
    fields = line.split()
    if not fields:
        raise ValueError(f"empty record on line {line_number}")

    quoted_parts = line.split('"', 2)
    if len(quoted_parts) < 3:
        raise ValueError(f"missing quoted request on line {line_number}")
    request_fields = quoted_parts[1].split()
    if len(request_fields) < 2:
        raise ValueError(f"invalid quoted request on line {line_number}")

    return fields[0], request_fields[1]


def build_report() -> dict[str, int | str]:
    total_requests = 0
    unique_ips: set[str] = set()
    path_counts: Counter[str] = Counter()

    for line_number, raw_line in enumerate(
        INPUT.read_text(encoding="utf-8").splitlines(),
        start=1,
    ):
        if not raw_line.strip():
            continue
        client_ip, request_path = parse_record(raw_line, line_number)
        total_requests += 1
        unique_ips.add(client_ip)
        path_counts[request_path] += 1

    if not path_counts:
        raise ValueError("access log contains no request records")

    greatest_count = max(path_counts.values())
    top_path = min(
        path
        for path, count in path_counts.items()
        if count == greatest_count
    )
    return {
        "total_requests": total_requests,
        "unique_ips": len(unique_ips),
        "top_path": top_path,
    }


def main() -> None:
    OUTPUT.write_text(
        json.dumps(build_report(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
