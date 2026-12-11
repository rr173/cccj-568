#!/usr/bin/env bash
# 在 docker compose 拓扑上运行题面完整验收，并模拟“甲站关停并卸下存储”。
# 前提: 本机已安装 docker compose（无需在本仓库安装任何 Python 依赖）。
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
COMPOSE=(docker compose -f deploy/docker-compose.yml)
REPORT="${REPORT:-/tmp/merge-compose-report.json}"

echo "[accept-compose] 构建并启动甲/乙/合流入口…"
"${COMPOSE[@]}" up -d --build

echo "[accept-compose] 等待健康检查…"
for svc in station-a station-b merge-console; do
  for _ in $(seq 1 60); do
    status="$("${COMPOSE[@]}" ps --format '{{.Health}}' "${svc}" 2>/dev/null | head -1 || true)"
    if [ "${status}" = "healthy" ]; then echo "  ${svc} healthy"; break; fi
    sleep 2
  done
done

echo "[accept-compose] 运行完整场景（24MiB / 2MiB/s / 250ms 客户端 / 3s SLA）…"
# 远程模式：harness 从宿主机访问发布端口；冲突项先保持待核对（resolve none）。
python3 tests/merge_harness.py acceptance --mode remote \
  --console-url http://127.0.0.1:18083 \
  --a-url http://127.0.0.1:18081 \
  --b-url http://127.0.0.1:18082 \
  --resolve-side none \
  --report "${REPORT}"

echo "[accept-compose] 关停甲站并删除其容器/卷（模拟卸下持久存储）…"
"${COMPOSE[@]}" stop station-a || true
"${COMPOSE[@]}" rm -f station-a || true
docker volume rm consult-merge-station-a-data 2>/dev/null || true

echo "[accept-compose] 甲存储已卸载；校验乙站独立承接新批次、提供 24MiB 与待核对两侧结果，并裁决采用甲侧…"
python3 tests/merge_harness.py verify-after-down \
  --report "${REPORT}" \
  --console-url http://127.0.0.1:18083 \
  --b-url http://127.0.0.1:18082 \
  --resolve-side a

echo "[accept-compose] 全部通过，报告: ${REPORT}"
echo "[accept-compose] 控制台仍在 http://127.0.0.1:18083/ ；清理: docker compose -f deploy/docker-compose.yml down -v"
