"""
expander_runner.py - 板单批跑驱动 (仅依赖标准库)

两种执行模式:

* plain  原样批跑: 以 --batch 启动单个 ELF 进程, 进程内顺序执行所有板单。
  任一单 SIGSEGV 都会终止这个唯一进程, 后序单停在未执行; 不装 sigaltstack,
  因此栈耗尽时信号处理器无法运行, 现场为空。坏地址崩溃因普通栈尚有余量,
  处理器仍可记录层深。

* forensic 取证续检: 每单 fork 一个独立 ELF 进程 (带 --altstack),
  一张单崩溃不影响其他单; 已完成的单 (state=done) 直接复用既有工件,
  崩前结果不丢、不重算。

两种模式的崩溃单, 当次 ELF 进程都因真实 SIGSEGV 终止 (returncode == -11)。
"""
from __future__ import annotations

import json
import os
import subprocess
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_EXPANDER = os.environ.get(
    "EXPANDER_BIN",
    os.path.join(os.path.dirname(HERE), "build", "expander"),
)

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


def order_dir(batch_dir: str, index: int, board: str) -> str:
    safe = "".join(ch if (ch.isalnum() or ch in "-_") else "_" for ch in board)
    return os.path.join(batch_dir, f"order-{index:03d}-{safe}")


def read_status(path: str) -> dict | None:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def write_status(path: str, data: dict) -> None:
    tmp = path + ".web.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)


def _base_result(order: dict) -> dict:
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


def _expander_args(expander: str, altstack: bool) -> list[str]:
    args = [expander]
    if altstack:
        args.append("--altstack")
    return args


def run_plain(batch_dir: str, orders: list[dict],
              expander: str = DEFAULT_EXPANDER) -> list[dict]:
    """原样批跑: 单进程顺序执行, 崩溃即整体中断。"""
    results = [_base_result(o) for o in orders]
    os.makedirs(batch_dir, exist_ok=True)
    tsv = os.path.join(batch_dir, "batch.tsv")
    with open(tsv, "w", encoding="utf-8") as f:
        for i, o in enumerate(orders, 1):
            od = order_dir(batch_dir, i, o["board"])
            os.makedirs(od, exist_ok=True)
            f.write(
                f"{o['board']}\t{o['layers']}\t{o.get('bad_layer', 0)}\t"
                f"{o.get('exit139_layer', 0)}\t{od}\n"
            )

    args = _expander_args(expander, False) + ["--batch", tsv]
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    pid = proc.pid
    _, err = proc.communicate()
    rc = proc.returncode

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

    if crashed and rc != -11:
        # 理论上不会发生: 崩溃单必须是真实 SIGSEGV
        results[-1]["detail"] += f" (意外返回码 {rc})"
    if err:
        results[0]["driver_stderr"] = err.decode("utf-8", "replace")[:2000]
    return results


def run_forensic(batch_dir: str, orders: list[dict],
                 expander: str = DEFAULT_EXPANDER) -> list[dict]:
    """取证续检: 每单独立 ELF 进程 + sigaltstack; 已完成单复用不重算。"""
    os.makedirs(batch_dir, exist_ok=True)
    results = []
    for i, o in enumerate(orders, 1):
        r = _base_result(o)
        od = order_dir(batch_dir, i, o["board"])
        os.makedirs(od, exist_ok=True)
        status_path = os.path.join(od, "status.json")
        st = read_status(status_path)

        if st and st.get("state") == "done" and st.get("depth_reached") == o["layers"]:
            # 取证续检: 已完成单的工件不丢、不重算
            r["pid"] = st.get("pid")
            r["cached"] = True
            results.append(_annotate(r, st))
            continue

        args = _expander_args(expander, True) + [
            "--board", str(o["board"]),
            "--layers", str(o["layers"]),
            "--bad-layer", str(o.get("bad_layer", 0)),
            "--exit139-layer", str(o.get("exit139_layer", 0)),
            "--order-dir", od,
        ]
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        r["pid"] = proc.pid
        _, err = proc.communicate()
        rc = proc.returncode

        st = read_status(status_path) or {}
        _annotate(r, st)
        if r["state"] == "running":
            # altstack 下理论上不会走到这里, 兜底仍按栈耗尽处理
            r["state"] = "crashed"
            r["termination"] = "SIGSEGV"
            r["termination_label"] = TERM_LABELS["SIGSEGV"]
            r["fault_class"] = "stack_exhaustion"
            r["fault_label"] = FAULT_LABELS["stack_exhaustion"]
            r["returncode"] = rc
        if r["state"] == "crashed":
            assert rc == -11, f"崩溃单必须真实 SIGSEGV, 实际返回码 {rc}"
        if err:
            r["driver_stderr"] = err.decode("utf-8", "replace")[:2000]
        results.append(r)
    return results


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
