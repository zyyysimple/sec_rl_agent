#!/usr/bin/env python3
import json
import re
from pathlib import Path
from typing import Optional


DATA_ROOT = Path("/mnt/data/sec_rl_agent_data")
SELECTED_DIR = DATA_ROOT / "selected_cwes"
OUT_PATH = DATA_ROOT / "processed" / "juliet_5cwe_tasks.jsonl"


CWE_NAME_TO_ID = {
    "CWE121_Stack_Based_Buffer_Overflow": "CWE-121",
    "CWE122_Heap_Based_Buffer_Overflow": "CWE-122",
    "CWE125_Out_of_Bounds_Read": "CWE-125",
    "CWE190_Integer_Overflow": "CWE-190",
    "CWE476_NULL_Pointer_Dereference": "CWE-476",
}


def infer_language(path: Path) -> str:
    if path.suffix == ".cpp":
        return "C++"
    if path.suffix == ".c":
        return "C"
    return "unknown"


def contains_bad_function(code: str) -> bool:
    return bool(re.search(r"\b\w*bad\s*\(", code))


def contains_good_function(code: str) -> bool:
    return bool(re.search(r"\b\w*good\w*\s*\(", code))


def main():
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    records = []
    task_id = 0

    for cwe_dir in sorted(SELECTED_DIR.glob("CWE*")):
        if not cwe_dir.is_dir():
            continue

        cwe_name = cwe_dir.name
        cwe_id = CWE_NAME_TO_ID.get(cwe_name)

        if cwe_id is None:
            print(f"[WARN] Unknown CWE dir: {cwe_name}, skip.")
            continue

        for src_path in sorted(cwe_dir.rglob("*")):
            if src_path.suffix not in [".c", ".cpp"]:
                continue

            try:
                code = src_path.read_text(errors="ignore")
            except Exception as e:
                print(f"[WARN] failed to read {src_path}: {e}")
                continue

            has_bad = contains_bad_function(code)
            has_good = contains_good_function(code)

            if not has_bad and not has_good:
                continue

            rel_path = src_path.relative_to(DATA_ROOT)

            record = {
                "task_id": f"juliet5_{task_id:06d}",
                "source": "Juliet C/C++ 1.3",
                "cwe": cwe_id,
                "cwe_dir": cwe_name,
                "language": infer_language(src_path),
                "file_path": str(rel_path),
                "abs_file_path": str(src_path),
                "is_vulnerable": bool(has_bad),
                "has_bad_function": bool(has_bad),
                "has_good_function": bool(has_good),
                "code": code,
                "question": (
                    "请分析下面 C/C++ 代码是否存在安全漏洞。"
                    "如果存在，请给出 CWE 类型、漏洞位置、危险变量、关键证据链和修复建议；"
                    "如果不存在，请说明为什么没有形成可利用的漏洞路径。"
                ),
            }

            records.append(record)
            task_id += 1

    with OUT_PATH.open("w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    print(f"[DONE] wrote {len(records)} records to {OUT_PATH}")


if __name__ == "__main__":
    main()
