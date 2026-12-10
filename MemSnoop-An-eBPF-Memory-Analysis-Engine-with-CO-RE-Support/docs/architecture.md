# 系统架构图与数据流

本文对应当前代码，重点说明数据从哪里来、在哪里处理、如何呈现。程序分为用户态控制与报告、内核 eBPF 采集、Linux 内核数据源三层。

```mermaid
flowchart TB
    subgraph U[用户态：output/memsnoop]
        CLI[命令行参数与 main.c]
        LOADER[libbpf skeleton<br/>选择程序、加载与挂载]
        POLL[Ring Buffer 消费<br/>仅 --verbose 显示事件]
        REPORT[stats.c<br/>PID / 栈 / Fallback 聚合]
        BUDDY[buddy.c<br/>伙伴系统快照与指标]
        SYM[syms.c<br/>内核符号解析]
        OUT[终端周期报告<br/>最终 JSON 快照]
        CLI --> LOADER
        POLL --> OUT
        REPORT --> OUT
        BUDDY --> OUT
        SYM --> REPORT
    end
    subgraph B[内核态：bpf/mem.bpf.c]
        ALLOC[分配与释放探针<br/>trace_alloc / trace_free]
        PAGE[页分配与 Fallback 探针]
        LIFE[(alloc_table<br/>地址到对象生命周期)]
        PID[(pid_stats_map<br/>PID 累计计数)]
        STACK[(stack_traces<br/>栈 ID 到地址)]
        HIST[(hist_map<br/>per-CPU 大小分布)]
        ORD[(page_orders<br/>per-CPU order 计数)]
        FALL[(fallbacks<br/>路径聚合计数)]
        HEALTH[(stats<br/>采集健康计数)]
        RING[(events<br/>Ring Buffer)]
        ALLOC --> LIFE & PID & HIST & HEALTH
        ALLOC -. 按需采栈 .-> STACK
        ALLOC -. --verbose .-> RING
        PAGE --> ORD & FALL & HEALTH
        PAGE -. fallback 采栈 .-> STACK
    end
    subgraph K[Linux 内核与系统接口]
        KM[kmalloc / kfree<br/>kmem_cache_alloc / free]
        PG[mm_page_alloc<br/>mm_page_alloc_extfrag]
        PROC["/proc/buddyinfo<br/>/proc/pagetypeinfo"]
        EXT[debugfs extfrag_index<br/>可选]
        KS["/proc/kallsyms"]
        BTF[内核 BTF 与 tracefs]
    end
    KM --> ALLOC
    PG --> PAGE
    BTF --> LOADER
    LOADER --> ALLOC & PAGE
    LIFE & PID & HIST & STACK & ORD & FALL & HEALTH --> REPORT
    RING --> POLL
    PROC & EXT --> BUDDY
    KS --> SYM
```

图中的实线表示主要的数据流；栈和实时事件按选项启用。`--page` 启用页分配和 fallback 采集，`--buddy` 开启伙伴系统展示。缺少可选 tracepoint 时，程序给出警告并跳过对应探针。

## 分配对象的一生

```mermaid
sequenceDiagram
    participant K as 内核分配路径
    participant B as eBPF 探针
    participant M as alloc_table
    participant U as 用户态报告
    K->>B: kmalloc / kmem_cache_alloc(ptr, size)
    B->>M: 检查旧记录，写入 ptr → size、时间、PID、stack_id
    Note over B,M: 可选采栈；Map 写入失败计入健康统计
    U->>M: 遍历存活对象，按 PID / 栈聚合
    K->>B: kfree / kmem_cache_free(ptr)
    B->>M: 按 ptr 找原分配者并删除记录
    Note over B: 释放可以发生在另一个任务上下文
```

分配者 PID 保存在对象记录中，释放不按释放时的当前 PID 过滤。若地址已经存在，程序先移除旧记录并增加复用计数；该计数也可能反映未观察到的释放，不能直接当成内存泄漏次数。

## 程序启动和退出

1. `Makefile`：clang 编译 BPF 对象，bpftool 生成 skeleton，C 编译器链接用户态程序。
2. `main()`：解析选项并加载 `/proc/kallsyms`；打开 skeleton，根据 BTF 类型和 tracepoint 可用性选择探针。
3. 加载、设置 PID 过滤并挂载后，轮询 Ring Buffer，按时间间隔读取 Map 和 procfs 输出报告。
4. 退出时先卸载探针、消费已提交的事件，再输出最终报告与可选 JSON。周期报告读取动态数据，并非原子快照；最终 Map 读取更稳定，procfs 数据仍可能变化。

## 架构中的五个模块

| 模块 | 核心位置 | 输入 | 结果 |
| --- | --- | --- | --- |
| A 对象生命周期 | `bpf/mem.bpf.c` 的 `trace_alloc()`、`trace_free()` | kmalloc/kfree、Slab Cache tracepoint | 每 PID 分配与匹配释放计数、存活对象和健康计数 |
| B Buddy 碎片化 | `user/buddy.c` | buddyinfo、pagetypeinfo、可选 extfrag_index | 按 Node、Zone、Order、Migratetype 的快照和高阶页变化 |
| C Fallback | BPF 的 `tracepoint_page_alloc()`、`tracepoint_extfrag()`；`user/stats.c` | 页分配 tracepoint | order 分布、fallback 热点和相邻窗口增量 |
| D 疑似泄漏 | `user/stats.c` 的 `print_leak_suspects()`；`user/syms.c` | 存活对象、栈 Map、kallsyms | 按 PID 和栈汇总的长寿命对象 TopN |
| E 统一报告 | `user/main.c` | Map、Ring Buffer、procfs | 终端和 JSON；暴露采集状态与失败计数 |

进一步按代码顺序学习见[小白入门](beginner-guide.md)和[代码阅读指南](code-walkthrough.md)；运行命令、字段口径见[使用说明](user-guide.md)。
