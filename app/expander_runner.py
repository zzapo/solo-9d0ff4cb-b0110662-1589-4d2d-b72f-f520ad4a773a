"""
expander_runner.py - 板单批跑驱动 (仅依赖标准库)

两种执行模式:

* plain  原样批跑: 以 --batch 启动单个 ELF 进程, 进程内顺序执行所有板单。
  任一单 SIGSEGV 都会终止这个唯一进程, 后序单停在未执行; 不装 sigaltstack,
  因此栈耗尽时信号处理器无法运行, 现场为空。坏地址崩溃因普通栈尚有余量,
  处理器仍可记录层深。原样模式**不借取证缓存**, 每批都真实重跑。

* forensic 取证续检: 每单一个独立 ELF 进程 (带 --altstack), 一张单崩溃
  不影响其他单。未设故障且实跑完成的同板号/同层数单, 无论是同批并发还是
  后续批次, 只真正跑一次: 其余批次复用首次 PID 与层工件并标记 cached。
  崩溃/退出单不缓存, 每批都用全新 ELF 进程真实跑 (真实 SIGSEGV / 139)。

并发约束由进程内全局信号量保证: 任一时刻存活的展开器进程不超过
MAX_LIVE_EXPANDERS(4) 个; 批间、模式间共享同一配额。所有子进程均被
waitpid 回收, 批跑结束后无残留进程。

两种模式的崩溃单, 当次 ELF 进程都因真实 SIGSEGV 终止 (returncode == -11)。
"""
from __future__ import annotations

import atexit
import fcntl
import json
import os
import shutil
import signal
import subprocess
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_EXPANDER = os.environ.get(
    "EXPANDER_BIN",
    os.path.join(os.path.dirname(HERE), "build", "expander"),
)

# 交叉批次取证缓存根目录 (由 webapp 按 DATA_ROOT 设置)
CACHE_ROOT = os.environ.get("EXPANDER_CACHE_ROOT", "")

MAX_LIVE_EXPANDERS = 4
_worker_default = 4

TERM_LABELS = {
    "completed": "正常完成",
    "SIGSEGV": "信号 SIGSEGV 终止",
    "exit(139)": "主动退出 139",
    "not_run": "未执行",
    "running": "运行中",
}

FAULT_LABELS = {
    "stack_exhaustion": "栈耗尽",
    "nonstack_invalid_access": "非栈非法访存",
    "voluntary_exit_139": "主动退出 139",
}

# ---- 全局存活进程配额: 批间共享, 保证同一时刻 <= MAX_LIVE_EXPANDERS 个 ----
_live_sem = threading.BoundedSemaphore(MAX_LIVE_EXPANDERS)
_live_lock = threading.Lock()
_live_pids: set[int] = set()


def set_cache_root(path: str) -> None:
    global CACHE_ROOT
    CACHE_ROOT = path or ""


def active_pids() -> list[int]:
    with _live_lock:
        return sorted(_live_pids)


def terminate_all() -> None:
    """兜底清理: 杀掉所有仍在运行的展开器 (服务退出/异常路径)。"""
    with _live_lock:
        pids = list(_live_pids)
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


atexit.register(terminate_all)


def order_dir(batch_dir: str, index: int, board: str) -> str:
    safe = "".join(ch if (ch.isalnum() or ch in "-_") else "_" for ch in board)
    return os.path.join(batch_dir, f"order-{index:03d}-{safe}")


def read_status(path: str) -> dict | None:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


_write_locks: dict[str, threading.Lock] = {}
_write_locks_guard = threading.Lock()


def _lock_for(path: str) -> threading.Lock:
    with _write_locks_guard:
        lk = _write_locks.get(path)
        if lk is None:
            lk = _write_locks[path] = threading.Lock()
        return lk


def write_status(path: str, data: dict) -> None:
    # 唯一临时名 + 每路径互斥: 并发批次/线程写同一状态文件也不会互相覆盖 tmp
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.web.tmp"
    with _lock_for(path):
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
            f.write("\n")
        os.replace(tmp, path)


def base_result(order: dict) -> dict:
    return {
        "board": order["board"],
        "layers": order["layers"],
        "bad_layer": order.get("bad_layer", 0),
        "exit139_layer": order.get("exit139_layer", 0),
        "pid": None,
        "state": "not_run",
        "termination": "not_run",
        "termination_label": TERM_LABELS["not_run"],
        "depth_reached": None,
        "fault_class": None,
        "fault_label": None,
        "site_present": False,
        "returncode": None,
        "cached": False,
        "detail": "",
    }


# 兼容旧名
_base_result = base_result


def _annotate(r: dict, st: dict) -> dict:
    r["pid"] = st.get("pid")
    r["state"] = st.get("state", r["state"])
    r["depth_reached"] = st.get("depth_reached")
    r["fault_class"] = st.get("fault_class")
    r["fault_label"] = FAULT_LABELS.get(st.get("fault_class") or "", "")
    r["site_present"] = bool(st.get("site_present"))
    r["returncode"] = st.get("returncode")
    term = st.get("termination", "")
    r["termination"] = term
    r["termination_label"] = TERM_LABELS.get(term, term)
    if st.get("fault_addr"):
        r["detail"] = (
            f"故障地址 {st['fault_addr']}, 栈指针 {st.get('stack_pointer','-')}, "
            f"栈映射 {st.get('stack_mapping','-')}"
        )
    return r


def _done_status(st: dict | None, order: dict) -> bool:
    """实跑完成且规格一致才算可复用结果。"""
    return bool(
        st
        and st.get("state") == "done"
        and st.get("depth_reached") == order["layers"]
        and st.get("max_layers", order["layers"]) == order["layers"]
    )


def _cacheable(order: dict) -> bool:
    return not order.get("bad_layer") and not order.get("exit139_layer")


def _cache_dir(order: dict) -> str:
    base = CACHE_ROOT or os.path.join(os.path.dirname(HERE), "data", "_forensic_cache")
    safe = "".join(ch if (ch.isalnum() or ch in "-_") else "_"
                   for ch in order["board"])
    return os.path.join(
        base, f"{safe}-L{order['layers']}"
              f"-B{order.get('bad_layer', 0)}-E{order.get('exit139_layer', 0)}")


def _read_cache(cdir: str, order: dict) -> dict | None:
    st = read_status(os.path.join(cdir, "status.json"))
    return st if _done_status(st, order) else None


def _copy_cache_artifacts(cdir: str, od: str) -> None:
    os.makedirs(od, exist_ok=True)
    layers = os.path.join(cdir, "layers.log")
    if os.path.isfile(layers):
        with open(layers, "rb") as src, open(os.path.join(od, ".layers.tmp"), "wb") as dst:
            shutil.copyfileobj(src, dst)
        os.replace(os.path.join(od, ".layers.tmp"), os.path.join(od, "layers.log"))
    src = os.path.join(cdir, "status.json")
    if os.path.isfile(src):
        shutil.copyfile(src, os.path.join(od, ".status.tmp"))
        os.replace(os.path.join(od, ".status.tmp"), os.path.join(od, "status.json"))


def _store_cache_artifacts(od: str, cdir: str) -> None:
    """成功完成单落缓存: 先层工件后状态, 状态文件是可用性标志。"""
    os.makedirs(cdir, exist_ok=True)
    layers = os.path.join(od, "layers.log")
    if os.path.isfile(layers):
        shutil.copyfile(layers, os.path.join(cdir, "layers.log.tmp"))
        os.replace(os.path.join(cdir, "layers.log.tmp"),
                   os.path.join(cdir, "layers.log"))
    src = os.path.join(od, "status.json")
    tmp = os.path.join(cdir, "status.json.tmp")
    shutil.copyfile(src, tmp)
    os.replace(tmp, os.path.join(cdir, "status.json"))


def _spawn(expander: str, args: list[str],
           on_spawn=None) -> tuple[int, int, bytes]:
    """在全局配额内启动并等待一个展开器进程, 返回 (pid, rc, stderr)。"""
    with _live_sem:
        proc = subprocess.Popen(
            [expander] + args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        with _live_lock:
            _live_pids.add(proc.pid)
        if on_spawn:
            on_spawn(proc.pid)
        try:
            _, err = proc.communicate()
        finally:
            with _live_lock:
                _live_pids.discard(proc.pid)
        return proc.pid, proc.returncode, err or b""


def _forensic_args(expander: str, o: dict, od: str) -> list[str]:
    return [
        "--altstack",
        "--board", str(o["board"]),
        "--layers", str(o["layers"]),
        "--bad-layer", str(o.get("bad_layer", 0)),
        "--exit139-layer", str(o.get("exit139_layer", 0)),
        "--order-dir", od,
    ]


def _finalize(r: dict, st: dict, rc: int) -> dict:
    """把 ELF 落盘状态归并进结果; 处理未捕获的兜底情况。"""
    _annotate(r, st)
    if r["state"] == "running":
        # 进程已死但状态停在 running: 无 altstack 的栈耗尽兜底
        r["state"] = "crashed"
        r["termination"] = "SIGSEGV"
        r["termination_label"] = TERM_LABELS["SIGSEGV"]
        r["fault_class"] = "stack_exhaustion"
        r["fault_label"] = FAULT_LABELS["stack_exhaustion"]
        r["returncode"] = rc
        r["site_present"] = False
    elif r["state"] == "crashed":
        r["returncode"] = rc if r["returncode"] is None else r["returncode"]
        if rc != -11:
            r["detail"] = (r["detail"] + " " if r["detail"] else "") + \
                f"警告: 崩溃单返回码 {rc}, 非 SIGSEGV"
    return r


# ---------------------------------------------------------------- plain 模式


def run_plain(batch_dir: str, orders: list[dict],
              expander: str = DEFAULT_EXPANDER,
              on_update=None) -> list[dict]:
    """原样批跑: 单进程顺序执行, 崩溃即整体中断; 不使用取证缓存。"""
    results = [base_result(o) for o in orders]
    os.makedirs(batch_dir, exist_ok=True)
    tsv = os.path.join(batch_dir, "batch.tsv")
    # 新批跑前清掉本批各单目录里的旧工件, 避免读到上一轮残留状态。
    # (ELF 以 O_TRUNC 写 layers.log, 这里的清理进一步保证跨进程可见性。)
    for i, o in enumerate(orders, 1):
        od = order_dir(batch_dir, i, o["board"])
        os.makedirs(od, exist_ok=True)
        for name in ("status.json", "layers.log"):
            try:
                os.unlink(os.path.join(od, name))
            except FileNotFoundError:
                pass
    with open(tsv, "w", encoding="utf-8") as f:
        for i, o in enumerate(orders, 1):
            od = order_dir(batch_dir, i, o["board"])
            f.write(
                f"{o['board']}\t{o['layers']}\t{o.get('bad_layer', 0)}\t"
                f"{o.get('exit139_layer', 0)}\t{od}\n"
            )

    # 运行期轻量轮询各单 status.json, 让页面在单进程执行过程中也能看到
    # 逐单实时状态; 不改变执行语义 (仍是一个 ELF 进程顺序跑)。
    stop_monitor = threading.Event()
    spawned_pid: list[int] = []

    def on_spawn(pid: int) -> None:
        spawned_pid.append(pid)
        threading.Thread(target=monitor, args=(pid,), daemon=True).start()

    def monitor(pid: int) -> None:
        while not stop_monitor.is_set():
            for i, o in enumerate(orders, 1):
                od = order_dir(batch_dir, i, o["board"])
                st = read_status(os.path.join(od, "status.json"))
                if st is None:
                    continue
                r = results[i - 1]
                if r["state"] not in ("not_run", "running"):
                    continue
                r["pid"] = pid
                _annotate(r, st)
                if on_update:
                    on_update(i - 1, r)
            stop_monitor.wait(0.05)

    try:
        pid, rc, err = _spawn(expander, ["--batch", tsv], on_spawn=on_spawn)
    finally:
        stop_monitor.set()
    # 用 on_spawn 记录的 PID, 避免读-改-写竞态导致 PID 丢失
    if spawned_pid:
        pid = spawned_pid[0]

    crashed = False
    for i, (o, r) in enumerate(zip(orders, results), 1):
        od = order_dir(batch_dir, i, o["board"])
        st = read_status(os.path.join(od, "status.json"))
        if st is None:
            r["pid"] = pid
            continue  # 从未启动: 保持 not_run
        r["pid"] = pid
        _annotate(r, st)
        if st.get("state") == "running":
            # 进程已死但状态停在 running: 未捕获的现场 (无 altstack 的栈耗尽)
            crashed = True
            r["state"] = "crashed"
            r["termination"] = "SIGSEGV"
            r["termination_label"] = TERM_LABELS["SIGSEGV"]
            r["returncode"] = rc
            r["fault_class"] = "stack_exhaustion"
            r["fault_label"] = FAULT_LABELS["stack_exhaustion"]
            r["site_present"] = False
            r["detail"] = (
                "单进程栈耗尽, SIGSEGV 无法在当前栈上投递处理器, 无现场; "
                f"ELF 真实返回码 {rc} (信号 {-rc}); 后序板单未执行"
            )
            write_status(os.path.join(od, "status.json"),
                         _driver_status(r, st))
        elif st.get("state") == "crashed":
            crashed = True
        elif st.get("state") == "exited139":
            pass
        if on_update:
            on_update(i - 1, r)

    if crashed and rc != -11:
        # 理论上不会发生: 崩溃单必须是真实 SIGSEGV
        results[-1]["detail"] += f" (意外返回码 {rc})"
    if err:
        results[0]["driver_stderr"] = err.decode("utf-8", "replace")[:2000]
    return results


# -------------------------------------------------------------- forensic 模式


def _reset_order_artifacts(od: str) -> None:
    """真实重跑前清掉旧工件, 避免进程未启动时误读上一轮状态。"""
    for name in ("status.json", "layers.log"):
        try:
            os.unlink(os.path.join(od, name))
        except FileNotFoundError:
            pass


def _run_forensic_order(expander: str, o: dict, od: str,
                        on_start, on_update, emit) -> dict:
    r = base_result(o)
    status_path = os.path.join(od, "status.json")
    os.makedirs(od, exist_ok=True)

    # 1) 同批次目录内的既有完成结果
    st = read_status(status_path)
    if _done_status(st, o):
        r["pid"] = st.get("pid")
        r["cached"] = True
        _annotate(r, st)
        emit(r)
        return r

    # 2) 无故障单: 走交叉批次缓存 (并发批次只真正跑一次)
    if _cacheable(o) and CACHE_ROOT:
        cdir = _cache_dir(o)
        os.makedirs(cdir, exist_ok=True)
        cached = _read_cache(cdir, o)
        if cached:
            _copy_cache_artifacts(cdir, od)
            r["pid"] = cached.get("pid")
            r["cached"] = True
            _annotate(r, cached)
            emit(r)
            return r

        lock_path = os.path.join(cdir, ".claim.lock")
        lf = open(lock_path, "a+")
        try:
            # 同一规格的并发批次在此排队; 展开器进程崩溃/退出后锁自动释放
            fcntl.flock(lf, fcntl.LOCK_EX)
            cached = _read_cache(cdir, o)  # 等锁期间别人可能已完成
            if cached:
                _copy_cache_artifacts(cdir, od)
                r["pid"] = cached.get("pid")
                r["cached"] = True
                _annotate(r, cached)
                emit(r)
                return r
            if on_start:
                on_start(r)
            _reset_order_artifacts(od)  # 真实重跑, 先清旧工件
            pid, rc, err = _spawn(expander, _forensic_args(expander, o, od))
            r["pid"] = pid
            st = read_status(status_path) or {}
            _finalize(r, st, rc)
            if err:
                r["driver_stderr"] = err.decode("utf-8", "replace")[:2000]
            if r["state"] == "done":
                _store_cache_artifacts(od, cdir)
            emit(r)
            return r
        finally:
            fcntl.flock(lf, fcntl.LOCK_UN)
            lf.close()

    # 3) 故障单 (坏地址/主动退出): 每批独立真实跑, 不入缓存
    if on_start:
        on_start(r)
    _reset_order_artifacts(od)  # 真实重跑, 先清旧工件
    pid, rc, err = _spawn(expander, _forensic_args(expander, o, od))
    r["pid"] = pid
    st = read_status(status_path) or {}
    _finalize(r, st, rc)
    if err:
        r["driver_stderr"] = err.decode("utf-8", "replace")[:2000]
    emit(r)
    return r


def run_forensic(batch_dir: str, orders: list[dict],
                 expander: str = DEFAULT_EXPANDER,
                 max_workers: int = _worker_default,
                 on_start=None, on_update=None) -> list[dict]:
    """取证续检: 每单独立 ELF 进程 + sigaltstack; 完成单交叉批次复用不重算。"""
    os.makedirs(batch_dir, exist_ok=True)
    results: list[dict | None] = [None] * len(orders)
    lock = threading.Lock()

    def emit(index: int, r: dict) -> None:
        with lock:
            results[index] = r
        if on_update:
            on_update(index, r)

    def start(index: int, r: dict) -> None:
        if on_start:
            on_start(index, r)

    cursor = iter(range(len(orders)))
    cursor_lock = threading.Lock()

    def worker() -> None:
        while True:
            with cursor_lock:
                try:
                    idx = next(cursor)
                except StopIteration:
                    return
            o = orders[idx]
            od = order_dir(batch_dir, idx + 1, o["board"])
            try:
                _run_forensic_order(
                    expander, o, od,
                    lambda r, i=idx: start(i, r),
                    emit,
                    lambda r, i=idx: emit(i, r),
                )
            except Exception as exc:  # 单张单驱动异常不拖垮整批
                r = base_result(o)
                r["state"] = "error"
                r["detail"] = f"驱动异常: {exc!r}"
                emit(idx, r)

    workers = max(1, min(int(max_workers or 1), len(orders) or 1))
    threads = [threading.Thread(target=worker, daemon=True) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return [r if r is not None else base_result(o)
            for r, o in zip(results, orders)]


def _driver_status(r: dict, original: dict) -> dict:
    st = dict(original)
    st.update({
        "state": r["state"],
        "termination": r["termination"],
        "returncode": r["returncode"],
        "fault_class": r["fault_class"],
        "site_present": r["site_present"],
        "depth_reached": r["depth_reached"],
        "driver_finalized_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    })
    return st
