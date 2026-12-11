#!/usr/bin/env bash
# 在本机以三个独立进程模拟“甲/乙独立容器 + 各自持久存储 + 合流入口”。
# 不依赖 docker；数据目录彼此独立（等价于两个命名卷）。
#
# 用法:
#   bash deploy/run-local.sh [ROOT]
#   ROOT 默认 /tmp/consult-merge-demo
# 端口可用环境变量覆盖: PORT_A=18081 PORT_B=18082 PORT_C=18083
set -euo pipefail

ROOT="${1:-/tmp/consult-merge-demo}"
PORT_A="${PORT_A:-18081}"
PORT_B="${PORT_B:-18082}"
PORT_C="${PORT_C:-18083}"
WORKSPACE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

export PYTHONPATH="${WORKSPACE}${PYTHONPATH:+:${PYTHONPATH}}"
export PYTHONDONTWRITEBYTECODE=1

mkdir -p "${ROOT}/a-lib" "${ROOT}/b-lib" "${ROOT}/logs"

A_URL="http://127.0.0.1:${PORT_A}"
B_URL="http://127.0.0.1:${PORT_B}"
C_URL="http://127.0.0.1:${PORT_C}"

echo "[run-local] workspace=${WORKSPACE}"
echo "[run-local] 甲站 A  ${A_URL}  storage=${ROOT}/a-lib"
echo "[run-local] 乙站 B  ${B_URL}  storage=${ROOT}/b-lib"
echo "[run-local] 合流入口 ${C_URL}  UI=${C_URL}/"

python3 -m consultnet.station \
  --root "${ROOT}/a-lib" --station-id A --station-name 甲站 \
  --host 127.0.0.1 --port "${PORT_A}" --advertise-url "${A_URL}" \
  --ticket WO-CONSULT-MERGE-20261211 \
  --rate-bps "$((2 * 1024 * 1024))" \
  > "${ROOT}/logs/station-a.log" 2>&1 &
PID_A=$!

python3 -m consultnet.station \
  --root "${ROOT}/b-lib" --station-id B --station-name 乙站 \
  --host 127.0.0.1 --port "${PORT_B}" --advertise-url "${B_URL}" \
  --ticket WO-CONSULT-MERGE-20261211 \
  --rate-bps "$((2 * 1024 * 1024))" \
  > "${ROOT}/logs/station-b.log" 2>&1 &
PID_B=$!

python3 -m consultnet.console \
  --host 127.0.0.1 --port "${PORT_C}" \
  --a-url "${A_URL}" --b-url "${B_URL}" \
  --rate-bps "$((2 * 1024 * 1024))" \
  > "${ROOT}/logs/console.log" 2>&1 &
PID_C=$!

cleanup() {
  echo
  echo "[run-local] 停止进程 ${PID_A} ${PID_B} ${PID_C}"
  kill "${PID_C}" "${PID_B}" "${PID_A}" 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup INT TERM EXIT

# 等待健康
for url in "${A_URL}/health" "${B_URL}/health" "${C_URL}/health"; do
  for _ in $(seq 1 200); do
    if python3 -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('${url}',timeout=2).status==200 else 1)" 2>/dev/null; then
      echo "[run-local] healthy: ${url}"
      break
    fi
    sleep 0.1
  done
done

echo "[run-local] 全部就绪。浏览器打开 ${C_URL}/ ；Ctrl-C 停止。"
echo "[run-local] 可运行完整验收: python3 tests/merge_harness.py acceptance --mode local --auto-ports"
wait -n "${PID_A}" "${PID_B}" "${PID_C}"
