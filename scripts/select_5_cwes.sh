#!/usr/bin/env bash
set -euo pipefail

DATA_ROOT="/mnt/data/sec_rl_agent_data"

JULIET_ROOT="${DATA_ROOT}/raw/juliet"
OUT_DIR="${DATA_ROOT}/selected_cwes"

mkdir -p "${OUT_DIR}"

TESTCASES_DIR="$(find "${JULIET_ROOT}" -type d -name testcases | head -n 1)"

if [[ -z "${TESTCASES_DIR}" ]]; then
  echo "[ERROR] Cannot find testcases directory under ${JULIET_ROOT}"
  exit 1
fi

echo "[INFO] Found testcases dir: ${TESTCASES_DIR}"

CWES=(
  "CWE121_Stack_Based_Buffer_Overflow"
  "CWE122_Heap_Based_Buffer_Overflow"
  "CWE125_Out_of_Bounds_Read"
  "CWE190_Integer_Overflow"
  "CWE476_NULL_Pointer_Dereference"
)

for cwe in "${CWES[@]}"; do
  src="${TESTCASES_DIR}/${cwe}"
  dst="${OUT_DIR}/${cwe}"

  if [[ ! -d "${src}" ]]; then
    echo "[WARN] Missing ${src}, skip."
    continue
  fi

  echo "[INFO] Copying ${cwe}"
  rm -rf "${dst}"
  cp -r "${src}" "${dst}"
done

echo "[DONE] Selected CWE directories are saved to ${OUT_DIR}"
