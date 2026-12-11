# 会诊库网络服务 / 在线合流入口镜像（仅依赖 Python 标准库 + 仓库内 minidump 包）。
# 甲站与乙站使用同一镜像，以环境变量 STATION_ID 区分角色并各自挂载持久卷；
# merge-console 使用同一镜像、以不同 command 启动 consultnet.console。
FROM python:3.11-slim

ENV PYTHONPATH=/app \
    PYTHONDONTWRITEBYTECODE=1 \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

WORKDIR /app

# 整仓拷贝（含 minidump/ 存储引擎与 consultnet/ 网络合流层、tests/ 验收 harness）。
COPY . /app

EXPOSE 8080 8088

# 默认启动会诊库网络服务（甲/乙由 compose 环境变量配置）。
# 控制台服务在 compose 中以 command 覆盖为 python -m consultnet.console。
CMD ["python", "-m", "consultnet.station"]
