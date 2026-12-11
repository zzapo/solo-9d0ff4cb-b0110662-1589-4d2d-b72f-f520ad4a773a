# 光绘板单预检台

光绘预检员在网页按批提交板单，由随附 Linux ELF 展开器在 **128 KiB 栈上限**下
逐层递归展开子图。每单填写板号、层数，可设置某层触发坏地址访存或主动退出 139。

## 组件

| 路径 | 说明 |
| --- | --- |
| `elf/expander.c` | Linux ELF 展开器源码，启动时 `setrlimit(RLIMIT_STACK, 128KiB)` |
| `build/expander` | 编译产物（`make` 或 Docker 多阶段构建生成） |
| `app/webapp.py` | 预检页（仅 Python 标准库，含内嵌页面与 REST API） |
| `app/expander_runner.py` | 两种批跑模式的驱动 |
| `tests/smoke_test.py` | 端到端验收（标准库） |
| `Dockerfile` / `docker-compose.yml` | 容器化启动 |

## 快速开始

```bash
# 本地
make                       # 编译 ELF
make test                  # 端到端测试
make run                   # http://localhost:8080

# Docker Compose
docker compose up --build  # http://localhost:8080
```

## 板单与故障注入

页面每行一单：`板号, 层数, 坏地址层, 退出139层`（后两者填 0 表示不启用）。

- **坏地址层**：该层访问未映射的非栈地址 `0xdead0000`，触发 SIGSEGV，
  故障类别记为 `nonstack_invalid_access`（非栈非法访存）。
- **退出139层**：该层调用 `_exit(139)` 主动退出，**不是信号终止**，
  页面与状态均与 SIGSEGV 区分展示。
- **栈耗尽**：每递归层固定栈帧，120 层单在 128 KiB 栈上约第 39–40 层触守护页
  崩溃，取证模式记录的层深稳定落在 13–119 区间，类别 `stack_exhaustion`（栈耗尽）。

## 并发提交

- `POST /api/run` **不再对后到批次返回 409**：批次立即入队返回 `202`，
  由驱动在后台并发执行；网页可连续发多批，每批状态实时刷新。
- 进程内全局配额（`MAX_LIVE_EXPANDERS = 4`）跨批次、跨模式生效，
  **任一时刻存活的展开器进程不超过 4 个**。
- 所有子进程都被 `waitpid` 回收；服务退出时兜底杀掉全部存活展开器，
  批跑结束不留残余进程。
- `GET /api/batch/<id>` 在运行期间即返回每单实时状态（`running`/`cached`/`done`…）。

## 两种执行模式

### 原样批跑（plain）

单个 ELF 进程、按 `--batch` 顺序执行，**不安装 `sigaltstack`**，
**也不读写取证缓存**，每批都真实重跑：

- 第 5 层坏地址：普通栈尚有余量，处理器可运行，报层深 5 与非栈非法访存；
  进程仍以真实 SIGSEGV 终止（`waitpid` 信号 11 / 返回码 −11）。
- 120 层单栈耗尽：内核无法在已耗尽的当前栈上投递 SIGSEGV 处理器，
  直接走默认处置，`status.json` 停在 `running`、**现场为空**（无层深/无类别），
  进程同样以真实 SIGSEGV 终止。
- 唯一进程死亡，**后序板单全部停在「未执行」**，页面显示共享 PID。

### 取证续检（forensic）

每单 fork 一个独立 ELF 进程并安装 `sigaltstack`：

- 8 层、12 层等**未设故障且实跑完成**的单，按「板号 + 层数」跨批次缓存：
  同批并发或后续批次只真正跑一次，其余标记 `cached` 并**复用首次 PID 与层工件**。
  缓存文件的落盘由 flock 保护，并发批次不会重复展开。
- 两张崩溃单当次 ELF 仍因**真实 SIGSEGV** 终止（返回码 −11），分别报
  13–119 区间层深 + 栈耗尽、层深 5 + 非栈非法访存，均带现场；
  崩溃/退出单**不缓存**，每批都用全新 ELF 进程真实跑。
- 退出单报主动退出 139（返回码 139，非信号）。
- 各单独立 PID，一张单崩溃不影响其他单。

## 状态文件

每单目录 `data/<batch>/order-NNN-<board>/`：

- `status.json`：板号、PID、状态、终止原因、已达层深、故障类别、
  故障地址/栈指针/栈映射、现场标志（tmp+rename 原子写）。
- `layers.log`：逐层工件，每层 `fsync` 落盘，崩溃时已完成层不丢。
- 取证缓存位于 `data/_forensic_cache/<板号>-L<层数>-B<坏地址层>-E<退出层>/`。

## 设计要点

### 为什么原样模式栈耗尽没有现场

SIGSEGV 处理器默认需要在被中断线程的当前栈上执行。栈耗尽时当前栈已碰到
守护页，处理器本身无栈可用，内核强制默认处置（终止 + core）。取证模式通过
`sigaltstack(2)` 预分配独立备用栈并以 `SA_ONSTACK` 注册，处理器得以运行；
记录现场后恢复 `SIG_DFL`、解除信号阻塞并重新 `raise(SIGSEGV)`，
因此进程是被真实信号杀死的，而非 `_exit` 伪装。

### 为什么关闭 core 管道

ELF 启动时设 `RLIMIT_CORE=0` 并 `prctl(PR_SET_DUMPABLE, 0)`。崩溃单仍以真实
SIGSEGV 终止，但不再触发 apport/systemd-coredump 管道——该管道会让每次崩溃退出
额外等待 200 ms 以上，并在磁盘留下 core 残留。这样 8 批 × 多张崩溃单可在 2 秒内跑完。
