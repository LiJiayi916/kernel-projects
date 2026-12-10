# MemSnoop 代码阅读指南

这份指南按“启动一次程序 → 内核采集 → 用户态报告”的顺序阅读。先理解主路径，再看兼容性和异常计数，不需要一开始读完整个文件。

## 1. 从一次运行看整体流程

示例：

```sh
make
sudo ./output/memsnoop --buddy --page --leak-after 30 --interval 5 --duration 60 --json report.json
```

1. `Makefile` 用 clang 将 `bpf/mem.bpf.c` 编译为 BPF 对象，再由 bpftool 生成 skeleton，最后把用户态代码与 libbpf 链接。
2. 从 `user/main.c` 的 `main()` 开始：解析参数、加载内核符号、打开 skeleton，根据内核 BTF 与可用 tracepoint 选择程序，再加载并挂载探针。
3. 内核事件触发后，`bpf/mem.bpf.c` 更新 BPF Map；需要逐条事件时才用 Ring Buffer 发送。
4. 用户态循环调用 `ring_buffer__poll()`，定期调用 `print_report()`；退出时先卸载探针，再读取最终 Map 并按需写出 JSON。

`vmlinux.h` 提供编译时的内核类型信息；BTF/CO-RE 让 libbpf 在加载时按目标内核调整可重定位字段。它不能保证不存在的 tracepoint 或 helper 自动可用。

## 2. 先认识几张 Map

`bpf/mem.bpf.c` 顶部是数据结构入口，共享值类型定义在 `include/mem_common.h`：

| Map | 类型 | 保存什么 | 为什么这样选 |
| --- | --- | --- | --- |
| `alloc_table` | Hash | 地址 → 大小、分配时间、分配者 PID、栈 ID | 地址稀疏，便于用释放地址找到原分配记录 |
| `pid_stats_map` | Hash | PID → 分配与匹配释放次数、字节数 | PID 稀疏，记录累计行为 |
| `stack_traces` | Stack Trace | 栈 ID → 一组内核指令地址 | 由 `bpf_get_stackid()` 采集并复用栈 |
| `hist_map` | Per-CPU Array | 各大小区间的分配次数 | 每 CPU 更新，用户态汇总 |
| `page_orders` | Per-CPU Array | 不同 order 的页分配次数 | 固定范围计数，减少共享写竞争 |
| `fallbacks` | Hash | 申请阶、回退阶、迁移类型、栈 ID → 次数 | 把相同 fallback 路径聚合 |
| `events` | Ring Buffer | 可选的逐条分配、释放事件 | `--verbose` 时传给用户态，默认不传输 |
| `stats` | Array | 丢事件、Map 更新失败、栈失败等健康计数 | 让使用者判断数据覆盖情况 |

## 3. 模块 A：分配与释放如何配对

沿 `tracepoint_kmalloc()` 或 `tracepoint_cache_alloc()` 进入 `trace_alloc()`：

1. 忽略空指针和零长度分配的特殊地址；对请求了非零大小但返回空指针的事件计数。
2. 根据地址查询 `alloc_table`。地址已有记录时移除旧记录、增加复用计数，避免旧生命周期一直保留；复用也可能意味着没有观察到释放。
3. 应用 PID 筛选，更新 PID 累计分配次数和字节数、大小直方图；按选项采集内核栈。
4. 将地址与 `alloc_info` 写入 `alloc_table`。更新失败会增加健康计数。
5. 只有 `--verbose` 才预留并提交 Ring Buffer 事件；空间不足时增加丢失计数。

释放从 `tracepoint_kfree()` 或 `tracepoint_cache_free()` 进入 `trace_free()`：以指针查找原分配记录，使用记录中的 PID 和大小更新匹配释放统计，然后删除记录。**释放端不按当前 PID 过滤**：对象可能由其他进程、内核线程或中断上下文释放。

`user/stats.c` 的 `print_pid_stats_top()` 从生命周期表统计当前存活对象数和字节数，而不是简单用累计分配减累计释放。Map 满、追踪开始前的对象、地址复用和并发快照都会影响观察范围；PID 计数器缺失的存活对象会单独汇总。

## 4. 模块 B：如何看 Buddy 碎片化

`user/buddy.c` 的 `buddy_read()` 分别解析 `/proc/buddyinfo` 和 `/proc/pagetypeinfo`；每行保存 Node、Zone、各 order 的空闲块数，后者还区分 migratetype。`>100000` 保留为下界标记。

`buddy_pages()` 把 order 为 `i` 的空闲块换算成 `块数 × 2^i` 页，再分别求总空闲页与指定 order 及以上的空闲页。`buddy_report()` 显示自定义指标：

```text
碎片代理指标 = 1 - 指定 order 及以上空闲块所含页数 / 总空闲页数
```

例如 order 2 及以上有 44 页、总共 49 页，指标约为 0.102。没有空闲页时显示 n/a。相邻快照的高阶页差值反映变化；可用时另显示 debugfs 的 `extfrag_index`。两者算法不同，且都不能单独证明某次分配必然失败。

## 5. 模块 C：Fallback 如何统计

阅读 `tracepoint_page_alloc()` 和 `tracepoint_extfrag()`。前者按 order 给 `page_orders` 加一；后者将申请 order、fallback order、两种 migratetype 和调用栈 ID 组成 `fallback_key`，在 `fallbacks` 中累计次数。

`user/stats.c` 的 `print_page_stats()` 汇总 per-CPU 计数，计算相邻报告窗口的增量，并按次数展示 fallback 热点及可解析的调用栈。把这些变化与 Buddy 高阶空闲页变化放在一起看，可以提出分配压力的线索；fallback 本身不等于分配失败。

## 6. 模块 D：调用栈和疑似泄漏

启用 `--stack` 或 `--leak-after` 时，分配路径调用 `bpf_get_stackid()` 并把 ID 写进 `alloc_info`。`--page` 单独为 fallback 采栈，不会让每个对象分配都采栈。

`print_leak_suspects()` 使用单调时钟计算存活时间，按年龄和单对象大小筛选，再按“分配者 PID + 栈 ID”汇总对象数、总字节和最长存活时间，按字节数输出 TopN。`user/syms.c` 加载 `/proc/kallsyms`，通过地址排序和二分查找解析符号；权限隐藏地址时显示原始地址。

长时间存活可能是正常缓存，所以输出是**疑似**热点。工具只看到启动后捕获到、仍在表中的对象，不能替代对内核代码生命周期的检查。

## 7. 模块 E：报告、开销与兼容性

- `print_report()` 组织 PID、栈、页分配和 Buddy 等终端报告；`write_json()` 输出对象、健康计数、伙伴系统、fallback 和引用栈帧。JSON 中的 `collection` 说明哪些采集路径已启用。
- 默认不逐条发送事件，也不采对象栈；`--verbose`、`--stack`、`--leak-after` 和 `--page` 按需启用相应开销。
- `main()` 根据目标内核 BTF 中的新旧类型分别选择分配与释放程序；旧内核存在独立 NUMA 分配 tracepoint 时也尝试启用。
- 周期报告遍历动态 Map，结果不是原子快照；最终报告前卸载探针并排空事件，之后读取 Map。

## 8. 建议阅读顺序和面试讲法

建议依次打开：`include/mem_common.h` → `bpf/mem.bpf.c` 的 Map、`trace_alloc()`、`trace_free()` → 页分配两个 tracepoint → `user/main.c` 的 `main()` / `print_report()` → `user/buddy.c` → `user/stats.c` → `user/syms.c`。最后再看 `write_json()` 和新旧内核程序选择。

面试时可以按“问题 → 数据来源 → 关键设计 → 结果边界”讲：先说明连续页与长期存活对象的问题，再说明 Buddy 快照和 tracepoint 分别回答什么，接着重点讲地址配对、跨上下文释放、栈聚合和按需采集，最后说明 Map 容量、快照与疑似泄漏的边界。运行命令和已验证环境以根目录 `README.md` 为准。
