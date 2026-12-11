![Supported Python versions](https://img.shields.io/badge/python-3.7+-blue.svg) [![Twitter](https://img.shields.io/twitter/follow/skelsec?label=skelsec&style=social)](https://twitter.com/intent/follow?screen_name=skelsec)

## :triangular_flag_on_post: Sponsors

If you like this project, consider sponsoring it on GitHub! [Sponsors](https://github.com/sponsors/skelsec/)

# minidump
Python library to parse and read Microsoft minidump file format. Can create minidumps on Windows machines using the windows API (implemented with ctypes).

# Requirements
Python >= 3.6

# Basic Usage
This module is primarily intended to be used as a library, however for the sake of demonstarting its capabilities there is a command line tool implemented called `minidump`. This tool has the following modes of operation.

#### Console
One-shot parsing and information retrieval.  
  
```minidump.py --all <mindidump file>  ```  
See help for possible options.
#### Shell
There is and interactive command shell to get all info (modules, threads, excetpions etc) and browse the virtual memory of the process dumped (read/read int/read uint/move/peek/tell)  
  
```minidump.py -i <mindidump file>  ```  
Once in the shell, all commands are documented. Use the `?` command to see all options.

# Advanced usage
After parsing the minidump file, you can use the MinidumpFileReader and MinidumpBufferedReader objects to perform various searches/reads in the dumped process' address space.  
Those objects will be able to read and search the VA of the dumped process and have a notion on integer sizes based on the CPU arch.

## VA-aware Minidump delta updates

The `minidump.delta` module provides a standard-library-only binary delta for sending a new Minidump when the consultation station already has the previous dump from the same process.  Matching is performed by virtual address ranges and SHA-256 block identities, not by raw file offsets, so memory is reused when RVAs differ or when a range is split into different `Memory64List`/`MemoryList` segments.

Default blocks are 64 KiB, matching the alignment used by the representative handoff scenario.  All non-memory file bytes (header, directory, streams and tables) are included literally; unchanged VA blocks are references verified against the receiver's old file.

### Command line workflow

Collector creates the update:

```bash
python -m minidump.delta create old.dmp new.dmp update.mddelta \
  --block-size 65536 --max-bytes 3145728
```

Receiver with a complete, matching old dump restores atomically:

```bash
python -m minidump.delta apply old.dmp update.mddelta new-restored.dmp \
  --max-bytes 3145728
```

If the receiver's old copy has wrong blocks in otherwise common memory, it creates a request:

```bash
python -m minidump.delta plan old-corrupt.dmp update.mddelta request.mddreq
```

The collector answers from its complete old dump:

```bash
python -m minidump.delta supplement old.dmp request.mddreq supplement.mddsup
```

The receiver then applies the update and supplement together.  The quota counts the update, request and supplement bytes:

```bash
python -m minidump.delta apply old-corrupt.dmp update.mddelta new-restored.dmp \
  --supplement supplement.mddsup --max-bytes 3145728
```

The same commands are available as `minidump-delta` after installation and through the top-level `minidump_delta.py` wrapper.

### Python API

```python
from minidump.delta import (
    create_update, apply_update, plan_recovery, build_supplement,
    apply_update_bytes, build_supplement,
)

# Collector
report = create_update("old.dmp", "new.dmp", "update.mddelta")
update = open("update.mddelta", "rb").read()
old = open("old.dmp", "rb").read()

# Receiver with a healthy old copy
result = apply_update("old.dmp", "update.mddelta", "new-restored.dmp")
assert result.data == open("new.dmp", "rb").read()

# Receiver whose old copy may contain a few bad aligned blocks
plan = plan_recovery(receiver_old_bytes, update)
request = plan.request

# Collector side, over any transport: send request bytes and receive supplement
supplement = build_supplement(collector_old_bytes, request)

# Receiver side
restored = apply_update_bytes(
    receiver_old_bytes,
    update,
    supplement_data=supplement,
    max_total_bytes=3 * 1024 * 1024,
)
assert restored.data == collector_new_bytes
```

An interactive transport can instead supply a callback:

```python
restored = apply_update_bytes(
    receiver_old_bytes,
    update,
    supplement_provider=lambda request: build_supplement(collector_old_bytes, request),
)
```

For local testing or a deployment where the collector old file is reachable by the same Python process, `recover_with_collector(receiver_old, update, output, collector_old)` and `python -m minidump.delta recover ... --collector-old ...` run the request/supplement exchange automatically.  The repository-root `delta.py` and `minidump_delta.py` are thin entry-point shims for `minidump.delta`.

`UpdateFormatError` means the update is truncated, has a bad container/checksum, or declares a range outside the target.  CLI exits with code `3` and never replaces the output file.  `RecoveryImpossibleError` (including `QuotaExceededError`) means a syntactically valid update cannot be tied to sufficient local/collector evidence; the CLI exits with codes `5`/`4` and does not deliver a new file.  Processing is stateless, so a later healthy update in the same Python process or CLI session is unaffected.

The end-to-end test in `tests/test_delta.py` constructs the 24 MiB/22 MiB representative topology, verifies byte equality and opening with this library, and checks the two-corrupt-64-KiB-block supplement case.  In that topology the update is 2,128,965 bytes and update+request+supplement is 2,260,429 bytes, both below 3 MiB.

# 本机会诊库（minidump.consult）

`minidump.consult` 是一个仅依赖 Python 标准库的**本机会诊库**：写入方按
**工单号（ticket）+ 附件名（name）**，在**一个批次**里对任意多个 Windows x64
Minidump（或任意原件）做登记、替换或撤下；批次对所有读者整体生效。两位值班
人员可以列出当前视图、按名称逐字节取回原件，也可以把某一完整视图保存为
**视图编号**，在其他进程或服务重启后凭编号查看同一批附件，直到主动释放。
值班人员可以把某个保留视图整体恢复为当前目录并继续接收新批次；整理
（compaction）会收回所有当前视图与未释放视图都不再引用的原件空间，且不影响
正在读取旧视图的独立进程。

## 存储布局与一致性模型

给定一个库目录 `LIB`：

```
LIB/
  lock                     # flock(2) 维护锁锚点（0 字节）
  blobs/<sha256 前两位>/<sha256>   # 内容寻址、不可变的原件
  tmp/stage-*.part         # 上传暂存（流式哈希 + fsync 后原子改名）
  meta/state.json          # 唯一索引：工单当前图 + 全部保留视图（原子替换）
  meta/state.json.bak      # 上一份完整索引备份
```

* 原件先流式写入 `tmp/` 并计算 SHA-256、fsync，再原子发布到内容寻址路径；
  相同内容只存一份。索引 `state.json` 用“临时文件 + fsync + `os.replace`
  + 目录 fsync”整体切换，读者永远只能读到一份完整的旧索引或新索引。
* 提交元数据（批次、保存视图、释放、恢复）在跨进程 `flock` 串行化的
  读-改-写临界区内完成；**读者不加锁**，直接读原子索引与不可变 blob，因此
  整理期间持续进行的合法读取不会被阻塞。
* 一个批次只有一次索引切换：校验或写入中途失败时，旧的完整状态保持可见，
  绝不会出现“部分附件已替换”。进程在持久化中途被杀死后，库可重新打开；
  已确认的批次/视图完整，未确认批次整体缺失或整体生效。
* `compact()` 以“所有工单当前图 ∪ 所有未释放视图”为可达根集合，删除无引用
  blob、清扫 `tmp/` 与 `meta/` 残留临时件，并重写索引。它幂等、崩溃安全，
  可反复执行。

## Python API

```python
from minidump.consult import ConsultLibrary, Put, Remove, ViewReleased

lib = ConsultLibrary("/var/lib/consult")          # 不存在则创建；也可用 open_library(...)

# 一个批次：任意多个登记/替换/撤下，整体生效
result = lib.commit_batch("WO-2026-001", [
    Put("exception.dmp", "/collector/exception.dmp"),   # 路径 / bytes / 文件对象均可
    Put("memory64.dmp", open("/collector/memory64.dmp", "rb")),
    Remove("old-sampling.dmp"),
])
print(result.commit_id, result.seq, result.put, result.removed)

# 登记成功后，输入文件即可移走/删除（字节已落入内容寻址库）
os.rename("/collector/exception.dmp", "/archive/exception.dmp")

# 读者：当前视图的附件清单与逐字节取回
for item in lib.list_attachments("WO-2026-001"):
    print(item.name, item.size, item.sha256)
data = lib.read_attachment("WO-2026-001", "exception.dmp")   # 默认校验 SHA-256
lib.export_attachment("WO-2026-001", "memory64.dmp", "/值班目录/memory64.dmp")
with lib.open_attachment("WO-2026-001", "memory64.dmp") as fh:  # 流式读取，可跨整理持有
    ...

# 也可以拿到绑定编号的视图句柄，供同事进程直接 list/read/export/release/restore
handle = lib.open_view(vid)
handle.names()                 # ['exception.dmp', 'memory64.dmp']
handle.read("exception.dmp")   # 自动绑定 view=vid
handle.export("memory64.dmp", "/值班目录/memory64.dmp")

# 保存一个完整视图的编号（跨进程/重启有效，直到 release_view）
view = lib.save_view("WO-2026-001")
vid = view.id                       # 例如 "V-000001"；str(view) 也是编号

# 另一个进程 / 服务重启后
lib2 = ConsultLibrary("/var/lib/consult")
snapshot = lib2.get_view(vid)      # 已释放编号抛 ViewReleased（亦是 ViewNotFound 子类）
data = lib2.read_attachment("WO-2026-001", "exception.dmp", view=vid)
lib2.list_attachments("WO-2026-001", view=vid)

# 把某个保留视图整体恢复为当前目录，随后继续接收新批次
lib.restore_view(vid)
lib.commit_batch("WO-2026-001", [Put("memory64.dmp", "/new/memory64.dmp")])

# 释放编号；其他保留视图不受影响
lib.release_view("V-000002")

# 整理空间并查看账目
report = lib.compact()
print(report.removed_blobs, report.removed_blob_bytes,
      report.logical_bytes_before, report.logical_bytes_after)
print(lib.stats().as_dict())
print(lib.verify().as_dict())      # 校验所有可达 blob 的大小与 SHA-256
```

也提供模块级函数（每次调用打开一个句柄，天然跨进程安全）：
`open_library`、`commit_batch`、`list_attachments`、`get_attachment`、
`fetch_attachment`、`save_view`、`get_view`、`list_views`、`release_view`、
`restore_view`、`compact_library`、`library_stats`、`verify_library`。
别名：`ConsultStore` / `ConsultationLibrary` / `ConsultLib`；整理方法别名
`gc()` / `vacuum()` / `organize()` / `reclaim()`。根目录还提供
`consult.py`、`minidump_consult.py`、`consultation.py`、`consultlib.py`
兼容入口，以及 `minidump.consultation` / `minidump.consultlib` 子模块。

## 命令行

```bash
python -m minidump.consult init /var/lib/consult
python -m minidump.consult put /var/lib/consult WO-001 exception.dmp ./exception.dmp --json
python -m minidump.consult commit /var/lib/consult WO-001 batch.json --json
# batch.json: [{"op":"put","name":"a.dmp","path":"./a.dmp"},
#               {"op":"remove","name":"old.dmp"}]
python -m minidump.consult save-view /var/lib/consult WO-001 --json
python -m minidump.consult list /var/lib/consult WO-001 --view V-000001 --json
python -m minidump.consult fetch /var/lib/consult WO-001 exception.dmp ./out.dmp --view V-000001
python -m minidump.consult views /var/lib/consult --all --json
python -m minidump.consult restore /var/lib/consult V-000001
python -m minidump.consult release-view /var/lib/consult V-000002
python -m minidump.consult compact /var/lib/consult --json
python -m minidump.consult stats /var/lib/consult --json
python -m minidump.consult verify /var/lib/consult
```

安装后还有 `minidump-consult` 控制台脚本。CLI 退出码：`0` 成功；`4`
视图/工单/附件/库不存在或编号已释放；`3` 索引或原件完整性错误；`2`
参数、锁超时或其他 I/O 错误。

## 代表场景与验收测试

`tests/test_consult.py`（无需 pytest，`python3 tests/test_consult.py`，
或 `make test-consult`）覆盖：单批次多操作原子性、失败批次不可见、
批次内 put/remove 顺序、源文件登记后移走、内容去重、CLI 全流程、
视图跨重启与相互隔离、释放语义、恢复后继续接收、双进程并发写同一工单
（无丢失更新）+ 并发读、`SIGKILL` 杀死发布进程后已确认视图逐一校验、
五个确定性崩溃注入点（发布/索引切换/整理各阶段）、索引截断后回退备份、
以及用本库取回的真实 AMD64 Minidump 经 `MinidumpFile` 打开读内存。

其中 `TestRepresentativeScenario` 与 `tests/consult_harness.py scenario`
原样复现题目的磁盘紧张拓扑：两个附件各为 **16 MiB 不可压缩随机原件**；
保留初始视图 `V-000001=(A0,B0)`；对 A 做 3 次中间更换后换成 A1 并保留
`V-000002=(A1,B0)`；恢复 `V-000001` 后对 B 做 2 次中间更换再换成 B2，
并保存最终视图 `V-000003=(A0,B2)`；释放 `V-000002`。随后**另起独立读者
进程**持有 `V-000001` 的两个 blob 持续完整读取（实测整理期间完成数十轮
哈希一致的读取），同时**另起独立整理进程**执行 `compact`。验收断言：

* 整理后两个可读视图 `V-000001`、`V-000003`（及当前目录）的 6 项取回
  在独立校验进程中逐字节一致；
* 库内恰好剩 **3 份不同原件** `{A0,B0,B2}`，合计 `3×16 MiB = 48 MiB`；
* 整理回收 **6 份**（≥ 题目要求的 4 份）各约 16 MiB 的无引用原件
  （`100,663,296` 字节）；
* 整理完成时库目录所有常规文件逻辑长度之和约 `50,336,542` 字节
  （3 个 16 MiB blob + 两个约 2.4 KiB 索引 + 0 字节锁），**≤ 56 MiB**
  （`58,720,256` 字节），余量约 8 MiB，覆盖索引/备份/日志与临时件；
  源文件与读者取出的副本位于库外，不计入。

直接运行可复现并打印完整 JSON 证据：

```bash
python3 tests/consult_harness.py scenario --root /tmp/consult-demo --size-mib 16
```

# 会诊库网络服务与在线合流入口（consultnet）

在 `minidump.consult` 本地库之上，仓库新增仅依赖标准库的 `consultnet` 层，
实现题面的**甲站/乙站独立网络服务 + 在线合流入口**。完整设计、API 契约、
一致性论证与验收证据见 [MERGE.md](MERGE.md)；要点：

* `python -m consultnet.station` 启动会诊库网络服务（甲/乙各一进程/容器，
  各自挂载独立持久库目录）：原子批次（含 `Idempotency-Key` 幂等）、
  目录查询、按名/按 SHA-256 逐字节取回、保留视图、批次台账。
* `python -m consultnet.console` 启动值班员在线合流入口（中文 Web 控制台，
  默认 `http://127.0.0.1:8088/`）：选择两张工单与两站内容相同的起始视图，
  按共同清单逐项三方对照——两侧一致即采用；仅一侧偏离共同清单则采用该侧；
  双方都偏离则标 `待核对`，可分别取回两侧原件（或看到一侧已撤下）并选定
  最终侧。
* 合流数据面以令牌桶限速（默认 2 MiB/s）把甲站独有原件（含 24 MiB 不可压缩
  件）与待核对两侧结果复制进乙站持久卷；持续批次下通过快照-发布-切换的
  收敛循环保证不丢变更、编号相同的不同批次按来源分别入账；接管后甲站 `/v1/`
  透明代理到乙站合并工单，在途请求无需重试；甲站关停并卸下存储后乙站仍
  独立服务。
* 容器拓扑：`docker compose -f deploy/docker-compose.yml up -d --build`
  （甲 `:18081`、乙 `:18082`、合流入口 `:18083`，各自命名卷）。
* 验收：`python3 tests/merge_harness.py acceptance --mode local`
  （默认即 24 MiB / 2 MiB/s / 250 ms 批次 / 3 s SLA 的完整场景；
  本机实测 1017 项断言全过，证据见 `tests/evidence/merge-acceptance-24mib.json`）；
  快速测试 `python3 tests/test_merge.py`（或 `make test-merge`）。
  Compose 全流程（含停甲删卷后校验）：`bash deploy/acceptance-compose.sh`。

# Creating minidump file
The ```createminidump.py``` script in the utils folder uses the Windows API to create minidump files. This script can also dump processes running on a different user context by enabling ```SeDebugPrivilege```.  
Of course it only works if you are running it as administrator or a use that has ```SeDebugPrivilege```.

# Installing
```python3 setup.py install```
