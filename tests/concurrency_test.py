#!/usr/bin/env python3
"""concurrency_test.py - 并发/缓存验收 (仅标准库)

模拟题面最终场景:
  6 批取证 + 2 批原样并发提交, 每批取证含 16 张异号 20 层、1 张 120 层、
  1 张第 5 层坏地址 8 层; 原样批次含同首单、120 层、8 层单。
校验:
  - 全部 8 批在 2 秒内跑完
  - 6 批 × 16 = 96 行 20 层单共 16 个不同 PID (跨批次只真跑一次), 查层满 20 行
  - 12 张崩溃单 (120 层) 为 12 个新 PID (每批独立真实 SIGSEGV)
  - 存活展开器始终 <= 4, 跑完无残留进程
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ELF = os.path.join(ROOT, "build", "expander")


def req(port, path, payload=None):
    url = f"http://127.0.0.1:{port}{path}"
    if payload is None:
        return json.loads(urllib.request.urlopen(url, timeout=10).read())
    r = urllib.request.Request(url, data=json.dumps(payload).encode(),
                               headers={"Content-Type": "application/json"},
                               method="POST")
    return json.loads(urllib.request.urlopen(r, timeout=10).read())


def count_children(pid: int) -> int:
    """展开器由不同工作线程 fork, /proc/<pid>/children 是按线程统计的, 需汇总。"""
    total = 0
    try:
        tasks = os.listdir(f"/proc/{pid}/task")
    except OSError:
        return 0
    for t in tasks:
        try:
            with open(f"/proc/{pid}/task/{t}/children") as f:
                total += len(f.read().split())
        except OSError:
            pass
    return total


def main() -> int:
    if not os.path.isfile(ELF):
        print("先 make"); return 2
    tmp = tempfile.mkdtemp(prefix="conc-")
    port = 18800 + (os.getpid() % 500)
    env = dict(os.environ, EXPANDER_BIN=ELF,
               DATA_ROOT=os.path.join(tmp, "data"), PORT=str(port))
    proc = subprocess.Popen([sys.executable, "-I", "webapp.py"],
                            cwd=os.path.join(ROOT, "app"), env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    max_live = 0
    stop = threading.Event()

    def watch():
        nonlocal max_live
        while not stop.is_set():
            n = count_children(proc.pid)
            # 每个存活展开器是 webapp 的直接子进程
            max_live = max(max_live, n)
            time.sleep(0.005)

    try:
        for _ in range(50):
            try:
                req(port, "/api/batches"); break
            except (urllib.error.URLError, ConnectionError):
                time.sleep(0.1)
        else:
            raise RuntimeError("webapp 未启动")

        orders20 = [{"board": f"S{i:02d}", "layers": 20} for i in range(16)]
        deep = {"board": "DEEP", "layers": 120}
        bad = {"board": "BAD", "layers": 8, "bad_layer": 5}

        t0 = time.time()
        ids = []
        for _ in range(6):
            ids.append(req(port, "/api/run",
                           {"mode": "forensic",
                            "orders": orders20 + [deep, bad]})["batch_id"])
        for _ in range(2):
            ids.append(req(port, "/api/run",
                           {"mode": "plain",
                            "orders": [dict(orders20[0]), dict(deep),
                                       dict(bad)]})["batch_id"])

        watcher = threading.Thread(target=watch, daemon=True)
        watcher.start()
        deadline = t0 + 2.0
        metas = {}
        while time.time() < deadline:
            done = 0
            for bid in ids:
                m = req(port, f"/api/batch/{bid}")
                metas[bid] = m
                if m["state"] in ("finished", "error"):
                    done += 1
            if done == len(ids):
                break
            time.sleep(0.02)
        elapsed = time.time() - t0
        stop.set(); watcher.join()

        ok = True
        def check(name, cond, extra=""):
            nonlocal ok
            print(("  PASS  " if cond else "  FAIL  ") + name + ("  " + extra if not cond else ""))
            ok = ok and cond

        check("8 批 2 秒内跑完", elapsed <= 2.0, f"{elapsed:.3f}s")
        check("全部 finished", all(m["state"] == "finished" for m in metas.values()),
              str([m["state"] for m in metas.values()]))

        f_metas = [metas[b] for b in ids[:6]]
        p_metas = [metas[b] for b in ids[6:]]

        # 20 层单: 96 条, 16 个 PID, 全部 done, 查层满 20 行
        rows = [r for m in f_metas for r in m["results"] if r["layers"] == 20]
        check("96 条 20 层单", len(rows) == 96, str(len(rows)))
        check("20 层单全部 done", all(r["state"] == "done" for r in rows))
        pids20 = {r["pid"] for r in rows}
        check("20 层单共 16 个 PID", len(pids20) == 16, str(len(pids20)))
        check("20 层单 16 个首跑 + 80 缓存",
              sum(1 for r in rows if not r["cached"]) == 16)

        layer_counts = []
        for b in ids[:6]:
            for i, r in enumerate(metas[b]["results"], 1):
                if r["layers"] == 20:
                    txt = urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/api/batch/{b}/order/{i}/layers",
                        timeout=5).read().decode()
                    layer_counts.append(len(txt.splitlines()))
        check("20 层单查层均满 20 行",
              len(layer_counts) == 96 and all(c == 20 for c in layer_counts),
              str(sorted(set(layer_counts))))

        crashes = [r for m in f_metas for r in m["results"]
                   if r["state"] == "crashed"]
        check("12 行崩溃单 (6×120层 + 6×坏地址)", len(crashes) == 12,
              str(len(crashes)))
        check("12 行崩溃单=12 个新 PID", len({r["pid"] for r in crashes}) == 12)
        check("崩溃单全部真实 SIGSEGV 返回码 -11",
              all(r["returncode"] == -11 for r in crashes))
        check("120 层崩溃单层深均在 13..119",
              all(13 <= r["depth_reached"] <= 119
                  for r in crashes if r["layers"] == 120))
        check("120 层单与坏地址单均各自独立 PID",
              len({r["pid"] for r in crashes if r["layers"] == 120}) == 6)

        bads = [r for m in f_metas for r in m["results"] if r["bad_layer"] == 5]
        check("坏地址单全部非栈非法访存",
              len(bads) == 6 and all(r["fault_class"] == "nonstack_invalid_access"
                                     for r in bads))

        # 原样: 每批独立重跑, 不借取证缓存
        check("原样 2 批完成", len(p_metas) == 2)
        check("原样首单真实重跑未命中缓存",
              all(m["results"][0]["cached"] is False for m in p_metas))
        check("原样 120 层单两批 PID 不同 (各自进程)",
              len({m["results"][1]["pid"] for m in p_metas}) == 2)

        check("存活展开器峰值 <= 4", max_live <= 4, str(max_live))
        time.sleep(0.2)
        check("跑完无残留子进程", count_children(proc.pid) == 0,
              str(count_children(proc.pid)))
        print(f"\n耗时 {elapsed:.3f}s, 存活展开器峰值 {max_live}")
        return 0 if ok else 1
    finally:
        stop.set()
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    sys.exit(main())
