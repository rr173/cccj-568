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

# Creating minidump file
The ```createminidump.py``` script in the utils folder uses the Windows API to create minidump files. This script can also dump processes running on a different user context by enabling ```SeDebugPrivilege```.  
Of course it only works if you are running it as administrator or a use that has ```SeDebugPrivilege```.

# Installing
```python3 setup.py install```
