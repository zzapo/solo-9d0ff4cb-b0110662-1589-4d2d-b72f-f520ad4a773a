#!/usr/bin/env python3
"""smoke_test.py - 端到端验收 (仅标准库; 数据全部落在临时目录)

覆盖题面要求:
  A. ELF 基础: 正常完成、坏地址(层深5/非栈)、主动退出139、
     无 altstack 栈耗尽无现场、有 altstack 栈耗尽层深 13..119 且真实 SIGSEGV
  B. 原样批跑: 单进程顺序, 栈耗尽后后序单未执行
  C. 取证续检: 独立进程互不影响; 已完成单二次提交不重算 (PID 不变, 工件不丢)
  D. Web API: /api/run + 轮询 + 历史列表
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "app"))
import expander_runner as runner  # noqa: E402

ELF = os.path.join(ROOT, "build", "expander")
PASS, FAIL = 0, 0


def check(name: str, cond: bool, extra: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {name}")
    else:
        FAIL += 1
        print(f"  FAIL  {name}  {extra}")


def elf_run(tmp: str, od: str, **kw) -> subprocess.CompletedProcess:
    args = [ELF, "--order-dir", os.path.join(tmp, od)]
    for k, v in kw.items():
        args += ["--" + k.replace("_", "-"), str(v)]
    return subprocess.run(args, capture_output=True, text=True)


def status(tmp: str, od: str) -> dict:
    with open(os.path.join(tmp, od, "status.json"), encoding="utf-8") as f:
        return json.load(f)


def test_elf_basics(tmp: str) -> None:
    print("[A] ELF 基础行为")
    p = elf_run(tmp, "a1", board="B8", layers=8, altstack="")
    st = status(tmp, "a1")
    check("8层正常完成 rc=0", p.returncode == 0 and st["state"] == "done")
    check("完成单层深=8", st["depth_reached"] == 8)
    check("layers.log 8 行",
          sum(1 for _ in open(os.path.join(tmp, "a1", "layers.log"))) == 8)

    p = elf_run(tmp, "a2", board="BAD", layers=8, bad_layer=5)
    st = status(tmp, "a2")
    check("无altstack坏地址 rc=-11 真实SIGSEGV", p.returncode == -11)
    check("坏地址记下层深5", st["depth_reached"] == 5)
    check("故障类别=非栈非法访存", st["fault_class"] == "nonstack_invalid_access")
    check("坏地址现场存在", st["site_present"] is True)

    p = elf_run(tmp, "a3", board="EX", layers=8, exit139_layer=3, altstack="")
    st = status(tmp, "a3")
    check("主动退出 rc=139 非信号", p.returncode == 139 and st["state"] == "exited139")
    check("退出单层深=3", st["depth_reached"] == 3)

    p = elf_run(tmp, "a4", board="DEEP-P", layers=120)
    st = status(tmp, "a4")
    check("无altstack深单 rc=-11 真实SIGSEGV", p.returncode == -11)
    check("无altstack深单现场为空",
          st["state"] == "running" and st.get("site_present") is False)
    check("无altstack深单无层深记录", "depth_reached" not in st)

    p = elf_run(tmp, "a5", board="DEEP-F", layers=120, altstack="")
    st = status(tmp, "a5")
    check("有altstack深单 rc=-11 真实SIGSEGV", p.returncode == -11)
    check("有altstack深单层深在13..119",
          13 <= st["depth_reached"] <= 119, str(st.get("depth_reached")))
    check("故障类别=栈耗尽", st["fault_class"] == "stack_exhaustion")
    check("有altstack深单现场存在", st["site_present"] is True)
    check("崩前工件不丢 (layers.log 保留至崩溃层前一层)",
          st["depth_reached"] - 1 <=
          sum(1 for _ in open(os.path.join(tmp, "a5", "layers.log")))
          <= st["depth_reached"])


def test_plain_batch(tmp: str) -> None:
    print("[B] 原样批跑: 单进程顺序, 崩溃中断后序")
    orders = [
        {"board": "P1", "layers": 120},                        # 栈耗尽
        {"board": "P2", "layers": 8, "bad_layer": 5},          # 不应执行
        {"board": "P3", "layers": 8, "exit139_layer": 3},      # 不应执行
        {"board": "P4", "layers": 8},                          # 不应执行
    ]
    bdir = os.path.join(tmp, "plain")
    os.makedirs(bdir, exist_ok=True)
    results = runner.run_plain(bdir, orders, ELF)
    r0 = results[0]
    check("首单状态 crashed/SIGSEGV",
          r0["state"] == "crashed" and r0["termination"] == "SIGSEGV")
    check("首单现场为空", r0["site_present"] is False)
    check("首单故障类别=栈耗尽", r0["fault_class"] == "stack_exhaustion")
    pids = {r["pid"] for r in results if r["pid"] is not None}
    check("全部单同一 PID (单进程)", len(pids) == 1)
    check("后序三单未执行", all(r["state"] == "not_run" for r in results[1:]))
    check("后序单无目录工件",
          not os.path.exists(os.path.join(bdir, "order-002-P2", "status.json")))

    # 另一批: 第5层坏地址在前, 验证层深5/非栈类别也能在原样模式记录
    orders2 = [
        {"board": "Q1", "layers": 8, "bad_layer": 5},
        {"board": "Q2", "layers": 8},
    ]
    bdir2 = os.path.join(tmp, "plain2")
    os.makedirs(bdir2, exist_ok=True)
    results2 = runner.run_plain(bdir2, orders2, ELF)
    check("原样坏地址单记层深5", results2[0]["depth_reached"] == 5)
    check("原样坏地址=非栈非法访存",
          results2[0]["fault_class"] == "nonstack_invalid_access")
    check("坏地址后序单未执行", results2[1]["state"] == "not_run")


def test_forensic(tmp: str) -> None:
    print("[C] 取证续检: 独立进程/不重算/五单全出结果")
    orders = [
        {"board": "F8",  "layers": 8},
        {"board": "F120", "layers": 120},
        {"board": "F12", "layers": 12},
        {"board": "FBAD", "layers": 8, "bad_layer": 5},
        {"board": "FEX",  "layers": 8, "exit139_layer": 3},
    ]
    bdir = os.path.join(tmp, "forensic")
    os.makedirs(bdir, exist_ok=True)
    results = runner.run_forensic(bdir, orders, ELF)
    by = {r["board"]: r for r in results}
    check("五单全部有结果 (无未执行)",
          all(r["state"] != "not_run" for r in results))
    check("8层单完成层深8", by["F8"]["state"] == "done"
          and by["F8"]["depth_reached"] == 8)
    check("120层单栈耗尽层深13..119",
          by["F120"]["state"] == "crashed"
          and 13 <= by["F120"]["depth_reached"] <= 119
          and by["F120"]["fault_class"] == "stack_exhaustion",
          str(by["F120"]))
    check("12层单完成层深12", by["F12"]["state"] == "done"
          and by["F12"]["depth_reached"] == 12)
    check("坏地址单层深5/非栈/SIGSEGV",
          by["FBAD"]["state"] == "crashed"
          and by["FBAD"]["depth_reached"] == 5
          and by["FBAD"]["fault_class"] == "nonstack_invalid_access"
          and by["FBAD"]["returncode"] == -11)
    check("退出单=主动退出139",
          by["FEX"]["state"] == "exited139"
          and by["FEX"]["returncode"] == 139
          and by["FEX"]["depth_reached"] == 3)
    check("每张单 PID 不同 (独立进程)",
          len({r["pid"] for r in results}) == 5)
    check("两崩溃单都有现场",
          by["F120"]["site_present"] and by["FBAD"]["site_present"])

    # 续检: 再来一轮, 已完成单必须命中缓存不重算
    done_pid_8 = by["F8"]["pid"]
    done_pid_12 = by["F12"]["pid"]
    results2 = runner.run_forensic(bdir, orders, ELF)
    by2 = {r["board"]: r for r in results2}
    check("续检8层单命中缓存", by2["F8"]["cached"] is True
          and by2["F8"]["pid"] == done_pid_8)
    check("续检12层单命中缓存", by2["F12"]["cached"] is True
          and by2["F12"]["pid"] == done_pid_12)
    check("续检崩溃单仍真实重跑为crashed",
          by2["F120"]["state"] == "crashed" and by2["FBAD"]["state"] == "crashed")
    check("续检崩溃单新PID (真实ELF重新终止)",
          by2["F120"]["pid"] != by["F120"]["pid"])
    check("续检退出单仍为exited139", by2["FEX"]["state"] == "exited139")


def test_web(tmp: str) -> None:
    print("[D] Web API")
    port = 18080 + (os.getpid() % 2000)
    env = dict(os.environ,
               EXPANDER_BIN=ELF,
               DATA_ROOT=os.path.join(tmp, "webdata"),
               PORT=str(port))
    # -I 隔离模式: 以 app/ 为 cwd 直接跑脚本, 脚本目录自动进入 sys.path,
    # 且不读取环境中的 PYTHONPATH, 防止工作目录里的同名模块被植入加载
    proc = subprocess.Popen(
        [sys.executable, "-I", "webapp.py"],
        cwd=os.path.join(ROOT, "app"), env=env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/batches",
                                       timeout=1).read()
                break
            except (urllib.error.URLError, ConnectionError):
                time.sleep(0.2)
        else:
            raise RuntimeError("webapp 未启动: " + proc.stderr.read())

        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/run",
            data=json.dumps({"mode": "forensic", "orders": [
                {"board": "W1", "layers": 8},
                {"board": "W2", "layers": 120},
                {"board": "W3", "layers": 8, "bad_layer": 5},
            ]}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        bid = json.loads(urllib.request.urlopen(req, timeout=5).read())["batch_id"]
        meta = None
        for _ in range(80):
            meta = json.loads(urllib.request.urlopen(
                f"http://127.0.0.1:{port}/api/batch/{bid}", timeout=5).read())
            if meta["state"] not in ("running", "queued"):
                break
            time.sleep(0.25)
        check("Web 批次跑完", meta and meta["state"] == "finished", str(meta))
        states = [r["state"] for r in meta["results"]]
        check("Web 三单 done/crashed/crashed",
              states == ["done", "crashed", "crashed"], str(states))
        listing = json.loads(urllib.request.urlopen(
            f"http://127.0.0.1:{port}/api/batches", timeout=5).read())
        check("历史批次列出新批次", any(b["id"] == bid for b in listing))
        page = urllib.request.urlopen(f"http://127.0.0.1:{port}/",
                                      timeout=5).read().decode()
        check("预检页 HTML 可访问", "光绘板单预检台" in page)
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def main() -> int:
    if not os.path.isfile(ELF):
        print("先执行 make 编译 ELF"); return 2
    tmp = tempfile.mkdtemp(prefix="preflight-test-")
    try:
        test_elf_basics(tmp)
        test_plain_batch(tmp)
        test_forensic(tmp)
        test_web(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n结果: {PASS} 通过, {FAIL} 失败")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
