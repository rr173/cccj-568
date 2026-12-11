# 会诊库网络服务与在线合流入口（consultnet）

在既有标准库本地会诊库 [`minidump.consult`](../minidump/consult.py) 之上，
`consultnet` 提供：

* **会诊库网络服务** `consultnet.station`：甲站、乙站各跑一个独立进程/容器，
  各自挂载自己的持久化库目录；对外提供原子批次、目录查询、原件逐字节取回、
  保留视图保存等 HTTP API。
* **在线合流入口** `consultnet.console`：值班员 Web 控制台 + 编排网关，
  选择两张工单与两站内容相同的起始视图，预览三方对照结果，启动限速合流，
  取回两侧原件并对“待核对”项裁决，触发甲站向乙站合并工单的接管。
* **合流编排** `consultnet.merger` / `merge_engine.py`：共同清单三方对照、
  2 MiB/s 令牌桶限速复制、持续批次下的收敛重试、乙站原子发布、甲站门禁
  线性化切换为代理。

全部仅依赖 Python 3.11 标准库与仓库内 `minidump.consult`，无需 pip 安装。

## 1. 合流语义（与题面逐条对应）

值班员选择：甲站工单 `a_ticket`、乙站工单 `b_ticket`，以及两站各自保存的
**内容相同的起始视图** `a_view` / `b_view`（服务端校验两份视图的
name→SHA-256 指纹完全一致，否则拒绝合流）。共同清单 `B0` 即该视图的附件图。

遍历 `B0 ∪ 甲当前 A ∪ 乙当前 B` 的全部附件名，按名称对应：

| 情形 | 判定 | 合并目录结果 |
|---|---|---|
| A 与 B 都没有该项，或同名原件 SHA-256 相同 | `consensus` 两侧一致 | 采用该结果（缺失=撤下，相同字节=该引用） |
| A≠B，仅甲相对 B0 不同 | `adopt_a` | 采用甲侧当前结果 |
| A≠B，仅乙相对 B0 不同 | `adopt_b` | 采用乙侧当前结果 |
| A≠B，甲、乙都相对 B0 不同 | `pending` 待核对 | 不自动采用；该项移出当前目录但在合流作业册中保留**两侧引用与全部字节** |

待核对项在控制台/API 中可：

* 分别取回甲侧、乙侧原件（`GET .../side/a/bytes`、`.../side/b/bytes`）；
* 看到某侧状态为 `removed`（撤下，返回 410 与 `state:"removed"`）；
* 选择 `a` 或 `b` 作为该项最终结果（`POST .../resolve`）。裁决只提交该
  附件的一次原子变更，其他附件保持合流结果不变；裁决持久化在乙站存储。

## 2. 运行形态与持久化

```
docker compose (deploy/docker-compose.yml)
├── station-a   容器 consult-station-a   端口 18081->8080  卷 consult-merge-station-a-data -> /data/consult
├── station-b   容器 consult-station-b   端口 18082->8080  卷 consult-merge-station-b-data -> /data/consult
└── merge-console 容器 consult-merge-console 端口 18083->8088（无状态网关+Web UI）
```

每个站点的库目录（`ConsultLibrary` 根）布局在原有
`blobs/ meta/ tmp/ lock` 之外增加网络层状态：

```
<LIB>/
  blobs/<xx>/<sha256>          # 内容寻址不可变原件（合流复制的甲侧字节也落在这里）
  meta/state.json              # 工单当前图 + 保留视图（原子索引）
  net/
    journal.jsonl              # 本站每笔已确认批次的仅追加台账（幂等事实来源）
    cutover.json               # 甲站接管代理状态（local/proxy + 乙站地址）
    merge/jobs/<MJ-id>/job.json        # 合流作业：共同清单、逐项判定、两侧引用、
    merge/jobs/<MJ-id>/events.jsonl    #   复制/收敛/接管事件与限速证据
    merge/jobs/<MJ-id>/a-journal.jsonl # 导入的甲站接管前批次台账（编号保留来源）
```

合流的**全部产物都写入乙站卷**：被采用/待核对两侧的甲侧原件经限速复制进入
乙站 blob 库，判定表与两侧引用写入 `job.json`，并为甲/乙两侧权威快照各写一个
系统保留视图（`SYS-MERGE-*`）钉住 blob，使 `compact` 不会回收待核对证据。
因此甲站关停、容器删除并卸下其卷后，乙站仍可：接受新批次、逐字节提供
24 MiB 级保留原件、提供每个待核对项的两侧结果与裁决。

## 3. 一致性与“恰好一次”

* 批次在 `ConsultLibrary` 的单次索引切换内原子生效；网络层在进程内
  `write_gate` 与库跨进程 `flock` 的固定加锁顺序（gate→flock）下提交，
  台账 `journal.jsonl` 追加并 fsync。
* 每笔批次支持 `Idempotency-Key`（或 `idempotency_key`；缺省时由
  `站点:工单:batch_no` 派生）。重放返回首次确认结果并标记 `replayed:true`，
  **不会二次生效**。
* 两站客户端可以使用碰巧相同的批次编号（如都从 `00001` 起编）：台账以
  `station` + 各自 uid/幂等键区分；合流把甲站全部接管前已确认批次导入
  乙站作业的 `a-journal.jsonl` 与 `job.imported_a_entries`，历史中同一
  `batch_no` 可分别找到 `station=A` 与 `station=B` 的两笔不同批次及其
  互不相关的附件。
* **合流期间两站入口照常服务**：慢复制（24 MiB @2 MiB/s ≈ 12 s）在后台
  线程进行，不持有写锁；批次/查询走各自 HTTP 线程，实测 250 ms 批次与
  100 ms 目录查询的最大延迟均远低于 3 s。
* **收敛与接管线性化**：合流收尾循环中，乙站在写入门禁内用最新乙目录
  重算并原子发布合并图；随后请甲站 `POST /admin/cutover`，甲站在同一
  写入门禁内比对台账长度与本轮快照一致才切换为 proxy。若甲站在快照后
  又确认了批次（持续客户端场景），cutover 返回 409 `journal_advanced`，
  编排器带新快照整轮收敛（实测 12 轮），直到切换点与最后一次合并所用
  甲站快照严格一致。切换瞬间到达甲站的批次：
  - 若已在门禁内提交 -> 必在该一致快照前缀中，已计入合并；
  - 若切换后才取得门禁 -> 读到 `proxy` 模式，透明转发到乙站合并工单，
    由乙站幂等提交。在途请求无需调用方重试即可成功结束。
* 接管后甲站所有 `/v1/` 请求（目录、原件、批次、历史、合流 API）反向
  代理到 `STATION_ADVERTISE_URL` 指向的乙站；`/health` 与 `/admin/*`
  仍为甲站本地状态（便于观测与关停）。

## 4. HTTP API（稳定契约）

所有 JSON 响应含 `ok`；错误为 `{"ok":false,"error":{"code","message","status"}}`。

### 站点客户 API（甲/乙相同；甲接管后 `/v1/**` 由代理转发乙站）

| 方法 路径 | 说明 |
|---|---|
| `GET /health` | 站点、角色、`mode=local/proxy`、接管目标 |
| `GET /v1/station` | 站点配置与接管状态 |
| `GET /v1/tickets` | 工单列表及附件数 |
| `GET /v1/tickets/<t>/directory[?view=VID]` | 当前目录 `attachments[{name,size,sha256}]`；当前视图还含 `pending[]`（未裁决待核对项） |
| `GET /v1/tickets/<t>/attachments/<name>/bytes[?view=VID]` | 原始字节，响应头 `X-SHA256/X-Size` |
| `PUT /v1/tickets/<t>/attachments/<name>/bytes` | 原始字节流式登记（一个原子批次；可选 `X-SHA256`、`X-Batch-No`、`Idempotency-Key`） |
| `POST /v1/tickets/<t>/batches` | 原子多操作批次：`{"batch_no","idempotency_key","ops":[{"op":"put","name","content_b64"},{"op":"remove","name"}]}` |
| `GET /v1/tickets/<t>/history` | 本站批次/裁决台账 |
| `GET /v1/tickets/<t>/views` / `POST .../views` | 列出/保存保留视图（POST 可带 `view_id`，用于两站约定同一起始视图号） |
| `GET /v1/views/<vid>` | 视图完整目录 |
| `GET /v1/blobs/<sha256>` | 内容寻址原件（合流数据面按 SHA 精确复制） |

### 合流 API（在乙站；控制台转发同一组接口）

| 方法 路径 | 说明 |
|---|---|
| `POST /v1/merge/jobs` | `{a_url,a_ticket,b_ticket,a_view,b_view,rate_bps}`；校验起始视图一致，建作业并后台运行；返回 `job`（201） |
| `GET /v1/merge/jobs` / `GET /v1/merge/jobs/<jid>` | 作业列表/完整记录（逐项判定、进度、限速统计、接管信息） |
| `GET /v1/merge/jobs/<jid>/events` | 复制/收敛/接管事件（含每 blob 耗时与限速等待，验收证据） |
| `POST /v1/merge/jobs/<jid>/resolve` | `{"name","choice":"a\|b"}` 裁决待核对项 |
| `GET /v1/merge/jobs/<jid>/items/<name>/side/<a\|b>` | 该侧状态元数据（`present`+ref 或 `removed`） |
| `GET /v1/merge/jobs/<jid>/items/<name>/side/<a\|b>/bytes` | 该侧原件字节；撤下返回 410 |

### 站点间管理 API

| 方法 路径 | 说明 |
|---|---|
| `GET /admin/snapshot?ticket=<t>` | 写入门禁内的 `{directory, journal_len, entries}` 一致快照 |
| `POST /admin/cutover` | `{expect_journal_len,target_url,merged_ticket,merge_id}`；长度不符 409，相符则持久化并切换 proxy |
| `GET /admin/status` | 接管模式、台账长度、作业数 |

### 控制台 API（`consultnet.console`，供 Web UI 与脚本使用）

`GET /`（中文值班界面）、`GET /health`、`GET /api/stations`（聚合两站
工单/视图/健康）、`POST /api/merge/plan`（纯预览，不改状态）、
`POST /api/merge/jobs`（转发乙站并注入 A 地址与默认限速）、
`GET /api/merge/jobs/<jid>`、`POST /api/merge/jobs/<jid>/resolve`、
`GET /api/merge/jobs/<jid>/items/<name>/side/<a|b>/bytes`、
`/api/up/<a|b>/<原始 /v1 路径>` 通用透传。

## 5. 运行与验收

### 方式 A：Docker Compose（题面要求的独立容器 + 持久存储）

```bash
bash deploy/acceptance-compose.sh          # 构建、起三服务、跑完整验收、停甲删卷、乙站下线校验
# 或手动：
docker compose -f deploy/docker-compose.yml up -d --build
# 浏览器打开 http://127.0.0.1:18083/  （甲 18081 / 乙 18082）
docker compose -f deploy/docker-compose.yml down -v
```

### 方式 B：本机三进程（无 docker 时的等价拓扑，验收 harness 自动管理）

```bash
bash deploy/run-local.sh /tmp/consult-demo      # 手动值班，UI 在 http://127.0.0.1:18083/
# 完整题面验收（自动拉起三个进程、临时独立数据目录、结束后自动清理乙/控制台）：
python3 tests/merge_harness.py acceptance --mode local --resolve-side a
# 快速小拓扑（秒级）：
python3 tests/test_merge.py
```

`tests/merge_harness.py acceptance` 的默认参数即题面数字：甲站
**24 MiB** 确定性不可压缩独有原件、合流限速 **2 MiB/s**、两站独立客户端
每 **250 ms** 一批（每批新增原件 ≤ **32 KiB**，批次号两站都从 `00001`
起编制造碰撞）、两个目录查询客户端每 100 ms 轮询、所有合法请求 **3 s**
SLA；冲突窗口由“24 MiB 复制开始”事件确定性触发：甲把 `server.dmp`
换成 96 KiB 新版、乙撤下旧 `server.dmp` 并登记 `server-catalog-new.dmp`。
验收覆盖：合流未完成时两站均已确认新批次、限速节奏证据、冲突项
pending 且两侧可取回/可见撤下、编号碰撞的不同批次同时入账、全部客户端
批次原件在合并目录逐字节一致、接管后甲乙目录一致、甲关停并把其存储目录
整体移走后乙仍接受新批次并提供 24 MiB 与待核对两侧结果、经入口裁决
（默认选甲；`--resolve-side b` 或 `none` + `verify-after-down` 可验乙侧）、
裁决只改 `server.dmp` 而其他附件结果不变。机器可读报告写入
`/tmp/merge-full-report.json`（或 `--report`）。

### 本机已执行的一次完整结果（2026-12-11，标准库 Python 3.11，16 核容器）

证据摘要存档于 [`tests/evidence/merge-acceptance-24mib.json`](../tests/evidence/merge-acceptance-24mib.json)：

* `ACCEPTANCE_OK`，**1017 项断言全部通过，0 失败**；
* 24 MiB 大原件限速复制：11.928 s，其中限速等待 11.64 s，
  实测 **2.012 MiB/s**（上限 2 MiB/s + 256 KiB 突发桶）；
* 合流在持续批次下经 **12 轮收敛**完成接管；第 2 轮起 `server.dmp`
  即为 `pending`；
* 甲客户端 160 批全部成功、最大延迟 **74.6 ms**；乙 155 批全部成功、
  最大 **412.6 ms**（SLA 3000 ms）；合流窗口内分别确认 156/151 批；
* 目录查询甲 440 次最大 15.8 ms、乙 399 次最大 267.2 ms，无超时/失败；
* 合并目录裁决前 319 项 = 两站 315 个客户端独有附件 + 共同清单未分歧项
  与乙新登记附件等，全部与客户端记录哈希一致；
* 甲进程关闭、`a-lib` 整体改名为 `a-lib.unmounted` 后，乙站新批次成功、
  24 MiB 哈希一致、待核对甲侧字节一致/乙侧 410，控制台裁决选甲后
  仅 `server.dmp` 一项变化。

## 6. 代码地图

```
consultnet/
  __init__.py        常量（角色、默认工单、2 MiB/s）
  jsonio.py          标准库 HTTP 客户端、流式 GET、响应透传
  ratelimit.py       令牌桶 RateLimiter 与 ThrottledReader / LengthLimitedReader
  merge_engine.py    三方分类 decide_item/build_plan、作业/台账/接管持久化、
                     乙站原子发布 apply_merge_plan、裁决 resolve_pending_item
  merger.py          乙站后台 MergeRunner：快照→限速复制→门禁发布→收敛→甲切换
  station.py         StationServer + StationHandler：全部站点/合流/管理路由、
                     幂等台账、甲站 proxy、CLI（python -m consultnet.station）
  console.py         ConsoleServer + ConsoleHandler：Web UI 托管与编排网关
                     （python -m consultnet.console）
  web/index.html     值班员单页控制台（零外部依赖，中文）
tests/
  test_merge.py      5 个快速 unittest（分类真值表、限速节奏、幂等、
                     控制台+双站小拓扑端到端、裁决乙侧、甲下线）
  merge_harness.py   题面 canonical 验收（acceptance / client-loop /
                     query-loop / verify-after-down）
deploy/
  Dockerfile  docker-compose.yml  run-local.sh  acceptance-compose.sh
```

既有 `tests/test_consult.py`（19 项本地库测试）与 `tests/test_delta.py`
不受影响，仍可 `make test-consult` / `make test-delta` 运行。
