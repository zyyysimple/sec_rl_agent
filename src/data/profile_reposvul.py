#!/usr/bin/env python3
"""Profile ReposVul C/C++ JSONL files for the RL audit agent project."""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from statistics import mean, median
from typing import Any


RAW_DIR = Path("/mnt/data/sec_rl_agent_data/reposvul/raw")
DEFAULT_INPUTS = [
    RAW_DIR / "ReposVul_c.jsonl",
    RAW_DIR / "ReposVul_cpp.jsonl",
]


def iter_jsonl(path: Path):
    with path.open("r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON in {path}:{line_no}: {exc}") from exc


def safe_len(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, str):
        return len(value)
    if isinstance(value, list):
        return len(value)
    return 0


def summarize_numbers(values: list[int]) -> dict[str, float | int]:
    if not values:
        return {"count": 0, "mean": 0, "median": 0, "p95": 0, "max": 0}
    ordered = sorted(values)
    p95_idx = min(len(ordered) - 1, int(len(ordered) * 0.95))
    return {
        "count": len(values),
        "mean": round(mean(values), 2),
        "median": round(median(values), 2),
        "p95": ordered[p95_idx],
        "max": max(values),
    }


def target_key(value: Any) -> str:
    if value is None or value == "":
        return "missing"
    return str(value)


def profile(paths: list[Path]) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "files": {},
        "total_cve_records": 0,
        "total_detail_records": 0,
        "languages": Counter(),
        "projects": Counter(),
        "cwes": Counter(),
        "target": Counter(),
        "llm_check": Counter(),
        "static_check": Counter(),
        "static_tools": defaultdict(Counter),
        "details_per_cve": [],
        "code_chars": [],
        "patch_chars": [],
        "function_before_count": [],
        "function_after_count": [],
        "records_with_missing_details": 0,
        "records_with_multiple_details": 0,
    }

    for path in paths:
        file_stats = {
            "cve_records": 0,
            "detail_records": 0,
            "projects": Counter(),
            "cwes": Counter(),
            "target": Counter(),
        }

        for record in iter_jsonl(path):
            file_stats["cve_records"] += 1
            summary["total_cve_records"] += 1

            language = record.get("cve_language") or path.stem.replace("ReposVul_", "")
            project = record.get("project") or "missing"
            cwes = record.get("cwe_id") or []
            details = record.get("details") or []

            summary["languages"][language] += 1
            summary["projects"][project] += 1
            file_stats["projects"][project] += 1

            for cwe in cwes:
                summary["cwes"][cwe] += 1
                file_stats["cwes"][cwe] += 1

            if not details:
                summary["records_with_missing_details"] += 1
            if len(details) > 1:
                summary["records_with_multiple_details"] += 1
            summary["details_per_cve"].append(len(details))

            for detail in details:
                file_stats["detail_records"] += 1
                summary["total_detail_records"] += 1

                t_key = target_key(detail.get("target"))
                summary["target"][t_key] += 1
                file_stats["target"][t_key] += 1

                summary["llm_check"][target_key(detail.get("llm_check"))] += 1
                summary["static_check"][target_key(detail.get("static_check"))] += 1
                summary["code_chars"].append(safe_len(detail.get("code")))
                summary["patch_chars"].append(safe_len(detail.get("patch")))
                summary["function_before_count"].append(safe_len(detail.get("function_before")))
                summary["function_after_count"].append(safe_len(detail.get("function_after")))

                static = detail.get("static") or {}
                for tool_name, result in static.items():
                    hit = False
                    if isinstance(result, list) and result:
                        hit = bool(result[0])
                    elif isinstance(result, bool):
                        hit = result
                    summary["static_tools"][tool_name]["hit" if hit else "miss"] += 1

        summary["files"][str(path)] = file_stats

    return summary


def top(counter: Counter, n: int = 15) -> list[tuple[str, int]]:
    return [(str(k), v) for k, v in counter.most_common(n)]


def counter_table(counter: Counter) -> str:
    rows = ["| Value | Count |", "| --- | ---: |"]
    for key, value in counter.most_common():
        rows.append(f"| `{key}` | {value} |")
    return "\n".join(rows)


def render_markdown(summary: dict[str, Any]) -> str:
    lines = [
        "# ReposVul 数据画像",
        "",
        "## 总览",
        "",
        f"- CVE 级记录数：{summary['total_cve_records']}",
        f"- detail/文件级记录数：{summary['total_detail_records']}",
        f"- 项目数：{len(summary['projects'])}",
        f"- CWE 数：{len(summary['cwes'])}",
        f"- 缺失 `details` 的 CVE 数：{summary['records_with_missing_details']}",
        f"- 包含多个 `details` 的 CVE 数：{summary['records_with_multiple_details']}",
        "",
        "## 输入文件",
        "",
        "| File | CVE Records | Detail Records | Projects | CWE Types |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]

    for path, stats in summary["files"].items():
        lines.append(
            f"| `{path}` | {stats['cve_records']} | {stats['detail_records']} | "
            f"{len(stats['projects'])} | {len(stats['cwes'])} |"
        )

    lines.extend(
        [
            "",
            "## 标签分布",
            "",
            "### `details.target`",
            "",
            counter_table(summary["target"]),
            "",
            "解释建议：通常可先把 `target == 1` 当作漏洞文件，`target == 0` 当作非漏洞文件，`target == -1` 或缺失单独保留为不确定/辅助上下文，避免直接混入二分类训练。",
            "",
            "### `llm_check`",
            "",
            counter_table(summary["llm_check"]),
            "",
            "### `static_check`",
            "",
            counter_table(summary["static_check"]),
            "",
            "## 静态工具命中",
            "",
            "| Tool | Hit | Miss |",
            "| --- | ---: | ---: |",
        ]
    )

    for tool_name, counts in sorted(summary["static_tools"].items()):
        lines.append(f"| `{tool_name}` | {counts.get('hit', 0)} | {counts.get('miss', 0)} |")

    lines.extend(
        [
            "",
            "## 长度统计",
            "",
            "| Field | Count | Mean | Median | P95 | Max |",
            "| --- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )

    for name, values in [
        ("details_per_cve", summary["details_per_cve"]),
        ("code_chars", summary["code_chars"]),
        ("patch_chars", summary["patch_chars"]),
        ("function_before_count", summary["function_before_count"]),
        ("function_after_count", summary["function_after_count"]),
    ]:
        stats = summarize_numbers(values)
        lines.append(
            f"| `{name}` | {stats['count']} | {stats['mean']} | {stats['median']} | "
            f"{stats['p95']} | {stats['max']} |"
        )

    lines.extend(
        [
            "",
            "## Top CWE",
            "",
            "| CWE | Count |",
            "| --- | ---: |",
        ]
    )
    for cwe, count in top(summary["cwes"], 20):
        lines.append(f"| `{cwe}` | {count} |")

    lines.extend(
        [
            "",
            "## Top Projects",
            "",
            "| Project | Count |",
            "| --- | ---: |",
        ]
    )
    for project, count in top(summary["projects"], 20):
        lines.append(f"| `{project}` | {count} |")

    lines.extend(
        [
            "",
            "## 下一步决策",
            "",
            "1. 先实现 `project_split`，避免同一项目泄漏到训练集和测试集。",
            "2. 从 `details.target == 1/0` 构造第一版单文件判别数据，暂时排除 `-1/missing`。",
            "3. 再按 CVE 聚合多个 `details`，构造仓库级多文件审计任务。",
            "4. 训练前必须保留 `without_patch` 版本，否则模型容易通过 patch 直接猜答案。",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--inputs", nargs="+", type=Path, default=DEFAULT_INPUTS)
    parser.add_argument("--output", type=Path, default=Path("reports/data_profile.md"))
    args = parser.parse_args()

    summary = profile(args.inputs)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(render_markdown(summary), encoding="utf-8")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
