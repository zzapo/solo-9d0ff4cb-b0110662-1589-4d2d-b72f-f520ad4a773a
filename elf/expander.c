/*
 * expander.c - 光绘板单子图逐层展开器 (Linux ELF)
 *
 * 职责:
 *   - 启动时自行把 RLIMIT_STACK 收紧到 128 KiB
 *   - 按层数递归展开子图, 每层落一个工件行 (layers.log)
 *   - 可在指定层触发坏地址访存 (非栈非法访存 -> SIGSEGV)
 *   - 可在指定层主动 _exit(139)
 *   - 可选安装 sigaltstack 上的 SIGSEGV 取证处理器:
 *       * 安装后 (取证续检): 栈耗尽也能在备用栈上记录现场, 再恢复默认处置
 *         重新触发, 进程仍因真实 SIGSEGV 终止
 *       * 不安装 (原样批跑): 坏地址崩溃仍有现场 (普通栈尚有余量);
 *         栈耗尽时内核无法在当前栈上投递处理器, 强制默认处置, 现场为空
 *
 * 用法:
 *   单单:   expander --board B1 --layers 8 [--bad-layer 5] [--exit139-layer 3]
 *                    --order-dir DIR [--altstack] [--stack-kb 128]
 *   批跑:   expander --batch batch.tsv [--altstack] [--stack-kb 128]
 *
 * batch.tsv 每行: board \t layers \t bad_layer(0=无) \t exit139_layer(0=无) \t order_dir
 *
 * 状态文件 <order_dir>/status.json 由本程序原子写入 (tmp+rename)。
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#define ALTSTACK_BYTES   (32 * 1024)
#define FRAME_BYTES      1024          /* 每层栈帧大小, 决定 128KiB 下的耗尽层深 */
#define BAD_ADDR         0xdead0000UL  /* 未映射的非栈地址 */
#define STATUS_NAME      "status.json"
#define LAYERS_NAME      "layers.log"

/* ---- 每单上下文 ---- */
typedef struct {
    char  board[128];
    int   layers;
    int   bad_layer;
    int   exit139_layer;
    char  order_dir[4096];
    int   altstack;
    int   layers_fd;
    char  status_path[4200];
    char  status_tmp[4200];
} order_t;

/* ---- 全局/信号上下文 ---- */
static volatile sig_atomic_t g_depth       = 0;
static volatile sig_atomic_t g_in_handler  = 0;
static order_t              *g_cur         = NULL;
static int                   g_altstack    = 0;
static uintptr_t             g_stack_lo    = 0;
static uintptr_t             g_stack_hi    = 0;
static void                 *g_alt_mem     = NULL;

static volatile int g_sink = 0; /* 防止编译器优化掉栈帧访问 */

/* ---------------- 基础工具 ---------------- */

static void iso_now(char *buf, size_t n)
{
    struct timeval tv;
    struct tm tm;
    gettimeofday(&tv, NULL);
    gmtime_r(&tv.tv_sec, &tm);
    size_t k = strftime(buf, n, "%Y-%m-%dT%H:%M:%S", &tm);
    snprintf(buf + k, n - k, ".%03ldZ", tv.tv_usec / 1000);
}

static int write_all(int fd, const char *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, buf, len);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        len -= (size_t)n;
        buf += n;
    }
    return 0;
}

/* 原子写状态文件: 先写 .tmp 再 rename (二者均为 async-signal-safe 操作) */
static int atomic_write_json(const char *tmp, const char *final, const char *json)
{
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    if (write_all(fd, json, strlen(json)) != 0) { close(fd); return -1; }
    if (fsync(fd) != 0) { close(fd); return -1; }
    close(fd);
    if (rename(tmp, final) != 0) return -1;
    return 0;
}

static void status_paths(order_t *o)
{
    snprintf(o->status_path, sizeof(o->status_path), "%s/%s", o->order_dir, STATUS_NAME);
    snprintf(o->status_tmp,  sizeof(o->status_tmp),  "%s/.%s.tmp", o->order_dir, STATUS_NAME);
}

static int write_status(order_t *o, const char *json)
{
    return atomic_write_json(o->status_tmp, o->status_path, json);
}

/* ---------------- [stack] 映射区间 (启动期解析一次) ---------------- */

static void parse_stack_mapping(void)
{
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        char path[256] = "";
        unsigned long lo = 0, hi = 0;
        if (sscanf(line, "%lx-%lx %*s %*x %*s %*d %255[^\n]", &lo, &hi, path) >= 2) {
            char *p = path;
            while (*p == ' ') p++;
            if (strcmp(p, "[stack]") == 0) {
                g_stack_lo = lo;
                g_stack_hi = hi;
                break;
            }
        }
    }
    fclose(f);
}

/* ---------------- SIGSEGV 取证处理器 (跑在 sigaltstack 上) ---------------- */

static void segv_handler(int sig, siginfo_t *si, void *ctx)
{
    /* 处理器内再崩: 恢复默认, 让默认处置接管, 避免递归 */
    if (g_in_handler) {
        signal(SIGSEGV, SIG_DFL);
        sigset_t unblock;
        sigemptyset(&unblock);
        sigaddset(&unblock, SIGSEGV);
        sigprocmask(SIG_UNBLOCK, &unblock, NULL);
        raise(SIGSEGV);
        _exit(139); /* 不可达兜底 */
    }
    g_in_handler = 1;

    uintptr_t fault = (uintptr_t)si->si_addr;
    uintptr_t sp    = (uintptr_t)((ucontext_t *)ctx)->uc_mcontext.gregs[REG_RSP];

    int on_stack = 0;
    if (g_stack_lo != 0 && g_stack_hi != 0)
        on_stack = (fault >= g_stack_lo && fault < g_stack_hi);
    if (!on_stack) /* 兜底: 故障地址紧贴当前栈指针也判为栈 */
        on_stack = (fault + 65536 >= sp && fault <= sp + 4096);

    const char *fault_class = on_stack ? "stack_exhaustion"
                                       : "nonstack_invalid_access";

    char now[40];
    iso_now(now, sizeof(now));

    char json[2048];
    int n = snprintf(json, sizeof(json),
        "{"
        "\"board\":\"%s\","
        "\"pid\":%ld,"
        "\"state\":\"crashed\","
        "\"max_layers\":%d,"
        "\"depth_reached\":%d,"
        "\"altstack\":%s,"
        "\"site_present\":true,"
        "\"termination\":\"SIGSEGV\","
        "\"returncode\":-%d,"
        "\"signal\":%d,"
        "\"fault_class\":\"%s\","
        "\"fault_addr\":\"0x%lx\","
        "\"stack_pointer\":\"0x%lx\","
        "\"stack_mapping\":\"0x%lx-0x%lx\","
        "\"updated_at\":\"%s\""
        "}\n",
        g_cur ? g_cur->board : "",
        (long)getpid(),
        g_cur ? g_cur->layers : 0,
        (int)g_depth,
        g_altstack ? "true" : "false",
        sig, sig,
        fault_class,
        (unsigned long)fault,
        (unsigned long)sp,
        (unsigned long)g_stack_lo,
        (unsigned long)g_stack_hi,
        now);
    (void)n;

    if (g_cur) write_status(g_cur, json);

    /* 恢复默认处置并重新触发: 进程必须以真实 SIGSEGV 终止, 而不是 _exit 伪装。
     * 处理器执行期间 SIGSEGV 处于阻塞态, 必须先解除阻塞, raise 才会让
     * 默认处置当场生效 (waitpid 状态即信号 11, Python returncode=-11)。 */
    struct sigaction dfl;
    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    sigaction(SIGSEGV, &dfl, NULL);
    sigset_t unblock;
    sigemptyset(&unblock);
    sigaddset(&unblock, SIGSEGV);
    sigprocmask(SIG_UNBLOCK, &unblock, NULL);
    raise(SIGSEGV);
    _exit(139); /* 不可达兜底 */
}

static void install_segv_handler(int use_altstack)
{
    g_altstack = use_altstack;
    if (use_altstack) {
        g_alt_mem = mmap(NULL, ALTSTACK_BYTES, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
        if (g_alt_mem == MAP_FAILED) {
            perror("mmap altstack");
            exit(2);
        }
        stack_t ss;
        memset(&ss, 0, sizeof(ss));
        ss.ss_sp    = g_alt_mem;
        ss.ss_size  = ALTSTACK_BYTES;
        ss.ss_flags = 0;
        if (sigaltstack(&ss, NULL) != 0) {
            perror("sigaltstack");
            exit(2);
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = segv_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO;
    if (use_altstack) sa.sa_flags |= SA_ONSTACK;
    if (sigaction(SIGSEGV, &sa, NULL) != 0) {
        perror("sigaction");
        exit(2);
    }
}

/* ---------------- 128 KiB 栈上限 ---------------- */

static void clamp_stack(rlim_t kb)
{
    struct rlimit rl;
    rl.rlim_cur = rl.rlim_max = kb * 1024;
    if (setrlimit(RLIMIT_STACK, &rl) != 0) {
        perror("setrlimit(RLIMIT_STACK)");
        exit(2);
    }
}

/* 隔离 core 现场: 崩溃单仍以真实信号终止, 但不再触发 apport/systemd-coredump
 * 管道 —— 该管道会让每次 SIGSEGV 退出多等 200ms 以上, 并可能在磁盘留下
 * core 残留。RLIMIT_CORE=0 与 PR_SET_DUMPABLE=0 双保险 (后者也覆盖
 * core_pattern 为管道且 RLIMIT_CORE=0 时仍会启动 helper 的发行版)。 */
static void suppress_core_dump(void)
{
    struct rlimit rl = {0, 0};
    setrlimit(RLIMIT_CORE, &rl);
    (void)prctl(PR_SET_DUMPABLE, 0); /* 某些受限容器会拒绝, 非致命 */
}

/* ---------------- 递归展开 ---------------- */

__attribute__((noinline))
static int expand_layers(int depth, const order_t *o)
{
    /* 固定大栈帧; 触碰首尾, 保证守护页真的被碰到而不是被懒分配绕开 */
    volatile char frame[FRAME_BYTES];
    frame[0] = (char)depth;
    frame[FRAME_BYTES - 1] = (char)(depth ^ 0x5a);

    g_depth = depth;

    char line[64];
    int line_len = snprintf(line, sizeof(line), "layer-%d\n", depth);
    if (o->layers_fd >= 0) {
        /* 同步落盘: SIGSEGV 随时可能发生, 崩前层工件必须不丢 */
        if (write_all(o->layers_fd, line, (size_t)line_len) == 0)
            fsync(o->layers_fd);
    }

    if (o->bad_layer && depth == o->bad_layer) {
        /* 非栈坏地址访存: 必然落在未映射页 */
        *(volatile int *)BAD_ADDR = 0x5151;
    }
    if (o->exit139_layer && depth == o->exit139_layer) {
        char now[40];
        iso_now(now, sizeof(now));
        char json[1024];
        snprintf(json, sizeof(json),
            "{"
            "\"board\":\"%s\","
            "\"pid\":%ld,"
            "\"state\":\"exited139\","
            "\"max_layers\":%d,"
            "\"depth_reached\":%d,"
            "\"altstack\":%s,"
            "\"site_present\":true,"
            "\"termination\":\"exit(139)\","
            "\"returncode\":139,"
            "\"fault_class\":\"voluntary_exit_139\","
            "\"updated_at\":\"%s\""
            "}\n",
            o->board, (long)getpid(), o->layers, depth,
            o->altstack ? "true" : "false", now);
        write_status(g_cur, json);
        _exit(139); /* 主动退出 139, 不是信号终止 */
    }

    if (depth >= o->layers) {
        g_sink += frame[0] + frame[FRAME_BYTES - 1];
        return 0;
    }
    int rc = expand_layers(depth + 1, o);
    g_sink += frame[FRAME_BYTES - 1];
    return rc;
}

/* ---------------- 单单执行 ---------------- */

static int run_order(order_t *o)
{
    if (mkdir(o->order_dir, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "mkdir %s: %s\n", o->order_dir, strerror(errno));
        return -1;
    }
    status_paths(o);

    char layers_path[4200];
    snprintf(layers_path, sizeof(layers_path), "%s/%s", o->order_dir, LAYERS_NAME);
    o->layers_fd = open(layers_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (o->layers_fd < 0) {
        fprintf(stderr, "open %s: %s\n", layers_path, strerror(errno));
        return -1;
    }

    g_cur   = o;
    g_depth = 0;

    char now[40];
    iso_now(now, sizeof(now));
    char json[1024];
    snprintf(json, sizeof(json),
        "{"
        "\"board\":\"%s\","
        "\"pid\":%ld,"
        "\"state\":\"running\","
        "\"max_layers\":%d,"
        "\"bad_layer\":%d,"
        "\"exit139_layer\":%d,"
        "\"altstack\":%s,"
        "\"site_present\":false,"
        "\"updated_at\":\"%s\""
        "}\n",
        o->board, (long)getpid(), o->layers, o->bad_layer, o->exit139_layer,
        o->altstack ? "true" : "false", now);
    write_status(o, json);

    expand_layers(1, o);

    close(o->layers_fd);
    o->layers_fd = -1;

    iso_now(now, sizeof(now));
    snprintf(json, sizeof(json),
        "{"
        "\"board\":\"%s\","
        "\"pid\":%ld,"
        "\"state\":\"done\","
        "\"max_layers\":%d,"
        "\"bad_layer\":%d,"
        "\"exit139_layer\":%d,"
        "\"depth_reached\":%d,"
        "\"altstack\":%s,"
        "\"site_present\":true,"
        "\"termination\":\"completed\","
        "\"returncode\":0,"
        "\"fault_class\":null,"
        "\"updated_at\":\"%s\""
        "}\n",
        o->board, (long)getpid(), o->layers, o->bad_layer, o->exit139_layer,
        o->layers,
        o->altstack ? "true" : "false", now);
    write_status(o, json);
    return 0;
}

/* ---------------- 批跑 (单进程顺序) ---------------- */

static int run_batch(const char *path, int altstack)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "open batch %s: %s\n", path, strerror(errno));
        return 2;
    }
    char line[8192];
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '\0' || *p == '#') continue;

        order_t o;
        memset(&o, 0, sizeof(o));
        o.layers_fd = -1;
        o.altstack  = altstack;
        if (sscanf(line, "%127[^\t]\t%d\t%d\t%d\t%4095[^\t\n]",
                   o.board, &o.layers, &o.bad_layer, &o.exit139_layer,
                   o.order_dir) != 5) {
            fprintf(stderr, "bad batch line: %s", line);
            continue;
        }
        run_order(&o); /* 崩溃即整个进程终止, 后序单留在未执行 */
    }
    fclose(f);
    return 0;
}

/* ---------------- 参数与入口 ---------------- */

static void usage(const char *prog)
{
    fprintf(stderr,
        "用法:\n"
        "  %s --board ID --layers N [--bad-layer L] [--exit139-layer L]\n"
        "     --order-dir DIR [--altstack] [--stack-kb 128]\n"
        "  %s --batch batch.tsv [--altstack] [--stack-kb 128]\n",
        prog, prog);
}

int main(int argc, char **argv)
{
    static struct option long_opts[] = {
        {"board",          required_argument, 0, 'b'},
        {"layers",         required_argument, 0, 'n'},
        {"bad-layer",      required_argument, 0, 'B'},
        {"exit139-layer",  required_argument, 0, 'E'},
        {"order-dir",      required_argument, 0, 'd'},
        {"batch",          required_argument, 0, 'T'},
        {"altstack",       no_argument,       0, 'a'},
        {"stack-kb",       required_argument, 0, 's'},
        {"help",           no_argument,       0, 'h'},
        {0, 0, 0, 0},
    };

    order_t o;
    memset(&o, 0, sizeof(o));
    o.layers_fd = -1;
    const char *batch_path = NULL;
    int altstack = 0;
    long stack_kb = 128;

    int c;
    while ((c = getopt_long(argc, argv, "b:n:B:E:d:T:as:h", long_opts, NULL)) != -1) {
        switch (c) {
        case 'b': snprintf(o.board, sizeof(o.board), "%s", optarg); break;
        case 'n': o.layers = atoi(optarg); break;
        case 'B': o.bad_layer = atoi(optarg); break;
        case 'E': o.exit139_layer = atoi(optarg); break;
        case 'd': snprintf(o.order_dir, sizeof(o.order_dir), "%s", optarg); break;
        case 'T': batch_path = optarg; break;
        case 'a': altstack = 1; break;
        case 's': stack_kb = atol(optarg); break;
        case 'h': usage(argv[0]); return 0;
        default:  usage(argv[0]); return 2;
        }
    }

    if (stack_kb <= 0) {
        fprintf(stderr, "invalid --stack-kb\n");
        return 2;
    }
    clamp_stack((rlim_t)stack_kb);
    suppress_core_dump();
    parse_stack_mapping();
    install_segv_handler(altstack);

    if (batch_path) {
        return run_batch(batch_path, altstack);
    }

    if (o.board[0] == '\0' || o.layers <= 0 || o.order_dir[0] == '\0') {
        usage(argv[0]);
        return 2;
    }
    o.altstack = altstack;
    run_order(&o);
    return 0;
}
