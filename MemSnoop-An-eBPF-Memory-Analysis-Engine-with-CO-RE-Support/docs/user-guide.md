# MemSnoop 使用说明

本工具观察 Linux 内核对象分配、伙伴系统空闲块以及页分配 fallback。先从短时间运行开始，再按需要开启调用栈、逐条事件和 JSON；这些选项会增加采集或输出工作量。

## 1. 环境与构建

需要 Linux、内核 BTF（`/sys/kernel/btf/vmlinux`）、可用的 tracefs，以及 clang 的 BPF 后端、bpftool、libbpf、libelf、zlib 和 make。加载 BPF 程序与读取内核地址需要相应权限，下面示例使用 `sudo`。Ubuntu 默认 libbpf 0.5 较旧；已验证的 Ubuntu 5.15 环境使用 libbpf 1.4.7。不同发行版的包名、权限和内核配置可能不同。

```sh
# 在项目根目录
uname -r
ls -l /sys/kernel/btf/vmlinux
clang --version
bpftool version
pkg-config --modversion libbpf
make
./output/memsnoop --help
```

Ubuntu 可从 `clang llvm bpftool libbpf-dev libelf-dev zlib1g-dev make` 开始安装依赖；如果 `bpftool` 包装器提示缺少当前内核版本的工具，安装匹配的 linux-tools，或用 `make BPFTOOL=/实际路径/bpftool` 指定可执行文件。构建产物位于 `output/`。仓库提供 `vmlinux.h`；确需使用当前内核重新生成时，先备份或移走原文件，再执行 `make vmlinux`。

## 2. 第一次运行

```sh
sudo ./output/memsnoop --buddy --page --interval 5 --duration 20 --json report.json
```

这会每 5 秒报告一次，20 秒后退出并写最终 JSON。无 `--duration` 或设为 0 时持续运行，按 Ctrl-C 结束。`--buddy` 显示伙伴系统；`--page` 跟踪页分配及 fallback。程序启动后观察系统活动；短时间没有 fallback 很常见，不意味着程序必然有问题。

只观察某一分配者及其长寿命对象：

```sh
sudo ./output/memsnoop --pid 1234 --leak-after 30 --min-size 1K --top 10 --interval 5
```

将 `1234` 替换为运行工具所在 PID 命名空间中的目标进程号。筛选发生在分配端，其他上下文释放该对象仍可匹配。报告里的对象所有者是内核初始 PID 命名空间编号，在容器或嵌套命名空间中可能不同。Buddy 和页分配是系统范围数据，不按 PID 过滤。

## 3. 命令行选项

| 选项 | 功能 | 默认 |
| --- | --- | --- |
| `--pid PID` | 按分配者筛选 | 全部 |
| `--top N` | 最多显示 N 个热点 | 10 |
| `--interval SEC` | 报告间隔 | 1 秒 |
| `--duration SEC` | 运行时长；0 表示持续运行 | 0 |
| `--hist` | 显示对象分配大小直方图 | 关闭 |
| `--stack` | 对象分配采集调用栈并显示栈热点 | 关闭 |
| `--leak-after SEC` | 按存活时间筛选疑似泄漏；正值开启对象栈采集 | 0，关闭 |
| `--min-size SIZE` | 疑似泄漏筛选的**单个对象**最小大小，可用 K/M/G | 0 |
| `--buddy` | 显示 Buddy 和 migratetype 快照 | 关闭 |
| `--page` | 追踪页分配与 fallback；fallback 按需采栈 | 关闭 |
| `--order N` | 高阶页阈值，范围 0～15 | 3 |
| `--verbose` | 通过 Ring Buffer 输出逐条对象事件 | 关闭 |
| `--json PATH` | 退出时写最终 JSON | 不输出 |
| `--help` | 显示帮助 | — |

`--page` 不会为每次对象分配采栈；`--stack` 和 `--leak-after` 会。`--verbose` 在高频事件下可能产生大量输出，建议短时间使用。

## 4. 读终端报告

### PID 与对象生命周期

`ALLOCS` / `ALLOC_BYTES` 是观察到的成功对象分配累计值；`FREES` / `FREE_BYTES` 是能在生命周期表中匹配到的释放累计值。`LIVE_BYTES` 与 `live objects` 从当前对象表遍历得到，并非简单的分配减释放。无法找到 PID 计数器的存活对象会单独汇总，且不进入 PID 排名。

观察启动前已经存在的对象不可见；对象表容量为 65536。地址重用、表满、采栈失败等健康计数应与热点一起看。

### Buddy 与碎片代理指标

`blocks` 中 `i:n` 表示 order `i` 的空闲块数。一个 order `i` 的块包含 `2^i` 个基本页：

```text
总空闲页 = Σ(各阶块数 × 2^order)
高阶空闲页 = Σ(order >= 阈值的块数 × 2^order)
碎片代理指标 = 1 - 高阶空闲页 / 总空闲页
```

例如 order 2 及以上有 44 页、总共 49 页，代理指标约 0.102；总空闲页为 0 时显示 `n/a`。`high_delta` 是相邻报告中高阶页数的变化。该指标不是内核的 `extfrag_index`，也不能单独证明某次分配会失败；它不包含 per-CPU 页缓存。`pagetypeinfo` 的 `>100000` 表示下界，而非精确值。

### 页分配与 Fallback

页分配按 order 显示累计数及相邻窗口增量。Fallback 行显示申请 order、取用 order、两种 migratetype、次数和调用栈；热点次数为累计值，报告另有 fallback 总数的窗口增量。结合高阶页变化观察趋势，不能将一次 fallback 直接解释为分配失败。

### 疑似泄漏

对象达到 `--leak-after` 和 `--min-size` 后，按分配 PID 与栈 ID 聚合，显示对象数、累计字节和最长存活时间。长期缓存也可能符合条件；需要结合多次观察和对应内核代码判断。符号无法解析时会显示地址。

### 采集健康

报告列出 Ring Buffer 已提交和丢弃数、对象 Map / PID Map / fallback Map 更新失败、栈采集失败、地址复用、PID 命名空间查询失败与空指针分配结果。事件丢失只描述 Ring Buffer 传输，不代表所有 Map 更新都无误；默认未开启 `--verbose` 时不产生逐条事件。

## 5. JSON 字段

`timestamp` 为墙上时钟秒数；`snapshot_monotonic_ns` 与对象 `timestamp_ns` 同属单调时钟，可用于估算对象年龄。`allocations` 是存活对象快照，`processes` 是 PID 累计计数，`buddy` 包含原始块数和代理指标，`migratetypes` 中的 `truncated` 标记下界，`page_orders` / `fallbacks` 是页事件统计，`stacks` 保存被引用的栈地址及可解析符号。

`collection` 表示相关路径是否启用；未采集时的零值不是“采集后没有事件”。`health` 数组与 `health_named` 是同一组健康计数。周期报告并非原子快照；最终报告前会卸载探针，但 procfs 仍可能随系统变化。

## 6. 常见问题

- **启动或加载失败**：先检查 BTF、tracefs、工具链、权限和完整 libbpf 错误；可选事件缺失时程序会警告。CO-RE 不能补出目标内核不存在的事件或 helper。
- **没有符号名**：确认 `/proc/kallsyms` 可读且地址未被隐藏；受权限或内核设置影响时仍可看到原始地址。
- **没有疑似泄漏**：确认使用了正数 `--leak-after`，并让程序运行足够久；短时间没有结果不证明不存在泄漏。
- **没有 fallback**：确认 `--page` 和 tracepoint 可用；没有观测到事件时不要把零值解读为完整兼容性验证。
- **`output/leak_test` 没有产生内核泄漏**：它只是用户态 `malloc` 示例，不能验证内核对象泄漏。

可用 `sudo sh scripts/smoke.sh` 做基本检查；跨内核记录运行 `sudo sh scripts/compat-check.sh result.txt`。已验证环境、限制和性能测试方法见[项目首页](../README.md)。
