for d in /mnt/data/sec_rl_agent_data/selected_cwes/CWE*; do
  echo "$(basename "$d")"
  find "$d" \( -name "*.c" -o -name "*.cpp" -o -name "*.h" \) | wc -l
done
