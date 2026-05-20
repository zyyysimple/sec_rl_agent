#!/usr/bin/env python3
import argparse
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

import torch
from tqdm import tqdm
from transformers import AutoModelForCausalLM, AutoTokenizer


def load_jsonl(path: Path, limit: Optional[int] = None) -> List[Dict[str, Any]]:
    records = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                records.append(json.loads(line))
                if limit is not None and len(records) >= limit:
                    break
    return records


def write_jsonl(path: Path, records: List[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def extract_json_object(text: str) -> Optional[Dict[str, Any]]:
    """
    尝试从模型输出中抽取 JSON 对象。
    第一版尽量宽松，后续可以改得更严格。
    """
    text = text.strip()

    # 去掉 markdown code fence
    text = re.sub(r"^```(?:json)?", "", text.strip(), flags=re.IGNORECASE)
    text = re.sub(r"```$", "", text.strip())

    # 直接解析
    try:
        return json.loads(text)
    except Exception:
        pass

    # 从文本中找第一个 {...}
    match = re.search(r"\{.*\}", text, flags=re.DOTALL)
    if not match:
        return None

    obj_text = match.group(0)
    try:
        return json.loads(obj_text)
    except Exception:
        return None


def normalize_bool(x: Any) -> Optional[bool]:
    if isinstance(x, bool):
        return x
    if isinstance(x, str):
        s = x.strip().lower()
        if s in {"true", "yes", "y", "1", "vulnerable", "存在", "有漏洞"}:
            return True
        if s in {"false", "no", "n", "0", "safe", "not vulnerable", "不存在", "无漏洞"}:
            return False
    if isinstance(x, int):
        return bool(x)
    return None


def normalize_cwe(x: Any) -> Optional[str]:
    if x is None:
        return None
    s = str(x).strip().upper()
    m = re.search(r"CWE[-_ ]?(\d+)", s)
    if m:
        return f"CWE-{m.group(1)}"
    if s.isdigit():
        return f"CWE-{s}"
    return s if s else None


def build_prompt(record: Dict[str, Any], max_code_chars: int = 12000) -> str:
    code = record["code"]
    if len(code) > max_code_chars:
        code = code[:max_code_chars] + "\n/* [TRUNCATED] */\n"

    cwe_hint = record.get("cwe", "unknown")
    language = record.get("language", "C/C++")

    return f"""你是一个防御性代码审计助手。请分析下面的 {language} 代码是否存在安全漏洞。

要求：
1. 只分析代码审计和漏洞成因，不要生成可直接攻击真实系统的利用代码。
2. 判断代码是否存在漏洞。
3. 如果存在漏洞，给出 CWE 类型、漏洞位置、危险变量、关键证据链和修复建议。
4. 如果不存在漏洞，说明为什么没有形成可利用的漏洞路径。
5. 必须严格输出 JSON，不要输出 Markdown，不要输出额外解释。

候选 CWE 类型提示：{cwe_hint}

输出 JSON 格式如下：
{{
  "is_vulnerable": true 或 false,
  "cwe": "CWE-xxx 或 null",
  "vuln_location": "漏洞函数/语句/行号，如果无法确定则写 unknown",
  "dangerous_variables": ["变量1", "变量2"],
  "evidence": ["证据1", "证据2", "证据3"],
  "fix_suggestion": "修复建议",
  "confidence": 0.0 到 1.0
}}

代码如下：
```{language}
{code}
```

"""

@torch.inference_mode()
def generate_one(
    model,
    tokenizer,
    prompt: str,
    max_new_tokens: int = 768,
    temperature: float = 0.0,
    ) -> str:
    messages = [
    {
        "role": "system",
        "content": "You are a defensive security code review assistant. Always answer in strict JSON.",
    },
    {
        "role": "user",
        "content": prompt,
    },
    ]

    text = tokenizer.apply_chat_template(
        messages,
        tokenize=False,
        add_generation_prompt=True,
    )

    inputs = tokenizer([text], return_tensors="pt").to(model.device)

    do_sample = temperature > 0.0

    outputs = model.generate(
        **inputs,
        max_new_tokens=max_new_tokens,
        do_sample=do_sample,
        temperature=temperature if do_sample else None,
        pad_token_id=tokenizer.eos_token_id,
    )


    generated = outputs[0][inputs["input_ids"].shape[-1]:]
    return tokenizer.decode(generated, skip_special_tokens=True)

def compute_metrics(pred_records: List[Dict[str, Any]]) -> Dict[str, Any]:
    total = 0
    parse_ok = 0
    vuln_correct = 0
    cwe_total = 0
    cwe_correct = 0

    tp = fp = tn = fn = 0

    for r in pred_records:
        total += 1

        gold_vuln = bool(r["gold"]["is_vulnerable"])
        gold_cwe = normalize_cwe(r["gold"].get("cwe"))

        pred = r.get("parsed_prediction")
        if pred is None:
            pred_vuln = None
            pred_cwe = None
        else:
            parse_ok += 1
            pred_vuln = normalize_bool(pred.get("is_vulnerable"))
            pred_cwe = normalize_cwe(pred.get("cwe"))

        if pred_vuln is not None:
            if pred_vuln == gold_vuln:
                vuln_correct += 1

            if pred_vuln and gold_vuln:
                tp += 1
            elif pred_vuln and not gold_vuln:
                fp += 1
            elif (not pred_vuln) and gold_vuln:
                fn += 1
            elif (not pred_vuln) and (not gold_vuln):
                tn += 1

        if gold_vuln:
            cwe_total += 1
            if pred_cwe == gold_cwe:
                cwe_correct += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    return {
        "total": total,
        "parse_ok": parse_ok,
        "parse_rate": parse_ok / total if total else 0.0,
        "vulnerability_accuracy": vuln_correct / total if total else 0.0,
        "cwe_accuracy_on_vulnerable_samples": cwe_correct / cwe_total if cwe_total else 0.0,
        "cwe_total": cwe_total,
        "confusion_matrix": {
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
        },
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": fp / (fp + tn) if (fp + tn) else 0.0,
        "false_negative_rate": fn / (fn + tp) if (fn + tp) else 0.0,
    }

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=str, default="/mnt/data/sec_rl_agent_data/processed/juliet_5cwe_tasks.jsonl")
    parser.add_argument("--output", type=str, default="/mnt/data/sec_rl_agent_data/processed/direct_baseline_predictions.jsonl")
    parser.add_argument("--metrics-output", type=str, default="/mnt/data/sec_rl_agent_data/processed/direct_baseline_metrics.json")
    parser.add_argument("--model", type=str, default="Qwen/Qwen2.5-Coder-7B-Instruct")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--max-code-chars", type=int, default=12000)
    parser.add_argument("--max-new-tokens", type=int, default=768)
    parser.add_argument("--temperature", type=float, default=0.0)
    args = parser.parse_args()
    input_path = Path(args.input)
    output_path = Path(args.output)
    metrics_path = Path(args.metrics_output)

    records = load_jsonl(input_path, limit=args.limit)
    print(f"[INFO] Loaded {len(records)} records from {input_path}")

    print(f"[INFO] Loading model: {args.model}")
    tokenizer = AutoTokenizer.from_pretrained(
        args.model,
        trust_remote_code=True,
    )

    model = AutoModelForCausalLM.from_pretrained(
        args.model,
        torch_dtype="auto",
        device_map="auto",
        trust_remote_code=True,
    )
    model.eval()

    pred_records = []

    for record in tqdm(records, desc="Direct baseline"):
        prompt = build_prompt(record, max_code_chars=args.max_code_chars)

        raw_output = generate_one(
            model=model,
            tokenizer=tokenizer,
            prompt=prompt,
            max_new_tokens=args.max_new_tokens,
            temperature=args.temperature,
        )

        parsed = extract_json_object(raw_output)

        pred_record = {
            "task_id": record["task_id"],
            "file_path": record["file_path"],
            "language": record["language"],
            "gold": {
                "is_vulnerable": record["is_vulnerable"],
                "cwe": record["cwe"],
                "has_bad_function": record.get("has_bad_function"),
                "has_good_function": record.get("has_good_function"),
            },
            "raw_prediction": raw_output,
            "parsed_prediction": parsed,
        }

        pred_records.append(pred_record)

    write_jsonl(output_path, pred_records)
    print(f"[DONE] Wrote predictions to {output_path}")

    metrics = compute_metrics(pred_records)
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    with metrics_path.open("w", encoding="utf-8") as f:
        json.dump(metrics, f, ensure_ascii=False, indent=2)

    print(f"[DONE] Wrote metrics to {metrics_path}")
    print(json.dumps(metrics, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()