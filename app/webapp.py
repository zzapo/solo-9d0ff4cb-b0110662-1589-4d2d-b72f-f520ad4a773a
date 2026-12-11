"""
webapp.py - 光绘预检页 (Python 标准库实现, 无需第三方依赖)

路由:
  GET  /                 预检页面
  GET  /api/batches      批次列表
  POST /api/run          提交批单 {mode: plain|forensic, orders: [...]}
  GET  /api/batch/<id>   批次状态与每单结果
  GET  /api/batch/<id>/order/<n>/layers  某单已落层工件
"""
from __future__ import annotations

import copy
import json
import os
import signal
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

# -I 隔离模式下部分 Python 构建不自动把脚本目录加入 sys.path, 显式补入;
# 仍不读取 PYTHONPATH/当前工作目录, 避免被植入的同名模块劫持
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from . import expander_runner as runner
except ImportError:  # 脚本方式直接运行
    import expander_runner as runner

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_ROOT = os.environ.get("DATA_ROOT", os.path.join(os.path.dirname(HERE), "data"))
EXPANDER_BIN = os.environ.get(
    "EXPANDER_BIN", os.path.join(os.path.dirname(HERE), "build", "expander")
)
PORT = int(os.environ.get("PORT", "8080"))
FORENSIC_CACHE_ROOT = os.environ.get(
    "FORENSIC_CACHE_ROOT", os.path.join(DATA_ROOT, "_forensic_cache")
)
runner.set_cache_root(FORENSIC_CACHE_ROOT)

_batches_lock = threading.Lock()
# 批跑并发执行: 后到批次不再 409, 由 runner 的全局配额 (<=4 存活展开器)
# 统一限流, 保证同一时刻存活展开器不超上限。
_active_batches: dict[str, dict] = {}


def _load_batch_meta(batch_id: str) -> dict | None:
    path = os.path.join(DATA_ROOT, batch_id, "batch.json")
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _list_batches() -> list[dict]:
    if not os.path.isdir(DATA_ROOT):
        return []
    out = []
    seen = set()
    for name in sorted(os.listdir(DATA_ROOT), reverse=True):
        if name.startswith("_"):
            continue
        meta = _load_batch_meta(name)
        if meta:
            seen.add(name)
            out.append({
                "id": name,
                "mode": meta.get("mode"),
                "created_at": meta.get("created_at"),
                "state": meta.get("state"),
                "order_count": len(meta.get("orders", [])),
            })
    with _batches_lock:
        active = {k: copy.deepcopy(v["meta"]) for k, v in _active_batches.items()}
    for name, meta in active.items():
        if name not in seen:
            out.insert(0, {
                "id": name,
                "mode": meta.get("mode"),
                "created_at": meta.get("created_at"),
                "state": meta.get("state"),
                "order_count": len(meta.get("orders", [])),
            })
    return out


def _lookup_batch(batch_id: str) -> dict | None:
    """读批次元数据; 运行中的批次以内存最新状态为准 (磁盘为异步快照)。"""
    with _batches_lock:
        active = _active_batches.get(batch_id)
        if active is not None:
            return copy.deepcopy(active["meta"])
    return _load_batch_meta(batch_id)


def _execute(batch_id: str, mode: str, orders: list[dict]) -> None:
    batch_dir = os.path.join(DATA_ROOT, batch_id)
    meta_path = os.path.join(batch_dir, "batch.json")
    results: list[dict] = [runner.base_result(o) for o in orders]

    def snapshot(state: str) -> dict:
        with _batches_lock:
            return {
                "id": batch_id,
                "mode": mode,
                "orders": orders,
                "state": state,
                "results": copy.deepcopy(results),
                "created_at": _active_batches.get(batch_id, {})
                .get("meta", {}).get("created_at"),
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }

    def save_meta(state: str) -> None:
        meta = snapshot(state)
        with _batches_lock:
            current = _active_batches.get(batch_id)
            if current:
                current["meta"] = meta
        runner.write_status(meta_path, meta)

    def on_update(index: int, r: dict) -> None:
        with _batches_lock:
            results[index] = copy.deepcopy(r)
        save_meta("running")

    def on_start(index: int, r: dict) -> None:
        with _batches_lock:
            r = dict(r)
            r["state"] = "running"
            r["termination"] = "running"
            r["termination_label"] = "运行中"
            results[index] = r
        save_meta("running")

    try:
        save_meta("running")
        if mode == "plain":
            final = runner.run_plain(batch_dir, orders, EXPANDER_BIN,
                                     on_update=on_update)
        else:
            final = runner.run_forensic(batch_dir, orders, EXPANDER_BIN,
                                        max_workers=4, on_start=on_start,
                                        on_update=on_update)
        with _batches_lock:
            results[:] = final
        save_meta("finished")
    except Exception as exc:  # 驱动本身异常也要在页面可见
        err_meta = snapshot("error")
        err_meta["error"] = repr(exc)
        with _batches_lock:
            current = _active_batches.get(batch_id)
            if current:
                current["meta"] = err_meta
        runner.write_status(meta_path, err_meta)
    finally:
        with _batches_lock:
            _active_batches.pop(batch_id, None)


PAGE = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>光绘板单预检台</title>
<style>
  :root { --bd:#d0d7de; --bg:#f6f8fa; --accent:#1f6feb; --red:#cf222e; --green:#1a7f37; --amber:#9a6700; }
  * { box-sizing: border-box; }
  body { font-family: -apple-system, "Segoe UI", "Noto Sans CJK SC", sans-serif; margin:0; color:#1f2328; }
  header { background:#0d1117; color:#fff; padding:14px 24px; }
  header h1 { margin:0; font-size:18px; }
  header p { margin:4px 0 0; font-size:12px; color:#9da7b3; }
  main { padding:20px 24px; max-width:1280px; margin:0 auto; }
  .card { border:1px solid var(--bd); border-radius:8px; padding:16px; margin-bottom:18px; background:#fff; }
  h2 { font-size:15px; margin:0 0 12px; }
  textarea { width:100%; min-height:150px; font-family:ui-monospace,Menlo,Consolas,monospace;
             font-size:13px; border:1px solid var(--bd); border-radius:6px; padding:10px; }
  .row { display:flex; gap:12px; align-items:center; flex-wrap:wrap; margin-top:12px; }
  label { font-size:13px; }
  select, button { font-size:13px; padding:6px 10px; border-radius:6px; border:1px solid var(--bd); background:#fff; }
  button.primary { background:var(--accent); color:#fff; border-color:var(--accent); cursor:pointer; }
  button.primary:disabled { opacity:.5; cursor:default; }
  table { border-collapse:collapse; width:100%; font-size:13px; }
  th, td { border:1px solid var(--bd); padding:7px 9px; text-align:left; vertical-align:top; }
  th { background:var(--bg); }
  .pill { display:inline-block; padding:2px 8px; border-radius:999px; font-size:12px; font-weight:600; }
  .s-done { background:#dafbe1; color:var(--green); }
  .s-crashed { background:#ffebe9; color:var(--red); }
  .s-exited139 { background:#fff8c5; color:var(--amber); }
  .s-not_run { background:var(--bg); color:#656d76; }
  .s-running { background:#ddf4ff; color:var(--accent); }
  .muted { color:#656d76; font-size:12px; }
  code { background:var(--bg); padding:1px 5px; border-radius:4px; }
  .hint { font-size:12px; color:#656d76; margin-top:6px; line-height:1.6; }
  #batches a { margin-right:14px; font-size:13px; }
  .cached { font-size:11px; color:var(--green); }
</style>
</head>
<body>
<header>
  <h1>光绘板单预检台 · 128 KiB 栈子图展开</h1>
  <p>ELF 展开器自设 RLIMIT_STACK=128KiB · 原样批跑为单进程顺序执行 · 取证续检每单独立进程并带 sigaltstack</p>
</header>
<main>
  <div class="card">
    <h2>批单（每行：板号, 层数, 坏地址层[0=无], 退出139层[0=无]）</h2>
    <textarea id="orders">B-001,8,0,0
B-002,120,0,0
B-003,12,0,0
B-004,8,5,0
B-005,8,0,3</textarea>
    <div class="row">
      <label>模式
        <select id="mode">
          <option value="plain">原样批跑（单进程 · 崩溃中断后序单）</option>
          <option value="forensic">取证续检（独立进程 · 续检不重算）</option>
        </select>
      </label>
      <button class="primary" id="go">提交批跑</button>
      <span class="muted" id="runmsg"></span>
    </div>
    <div class="hint">
      坏地址层：该层访问未映射的非栈地址（SIGSEGV · 非栈非法访存）；
      退出139层：该层主动 <code>_exit(139)</code>（非信号）。
      120 层单在 128 KiB 栈上约第 40 层耗尽，取证模式报 13–119 区间层深与“栈耗尽”。
    </div>
  </div>

  <div class="card">
    <h2>本批结果 <span class="muted" id="batchmeta"></span></h2>
    <table>
      <thead><tr>
        <th>#</th><th>板号</th><th>状态</th><th>PID</th><th>终止原因</th>
        <th>已达层深</th><th>故障类别</th><th>现场</th><th>说明</th>
      </tr></thead>
      <tbody id="rows"><tr><td colspan="9" class="muted">尚未运行</td></tr></tbody>
    </table>
  </div>

  <div class="card">
    <h2>历史批次</h2>
    <div id="batches" class="muted">加载中…</div>
  </div>
</main>

<script>
let currentBatch = null;
let known = [];      // 最近提交的批次 id (可连续发批)
let polling = null;  // 全局轮询计时器

function esc(s){ return String(s ?? '').replace(/[&<>"]/g, c =>
  ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }

function parseOrders(text){
  return text.split('\\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'))
    .map(l => {
      const [board, layers, bad=0, ex=0] = l.split(',').map(x => x.trim());
      if (!board || !Number.isInteger(+layers) || +layers <= 0)
        throw new Error('无效行: ' + l);
      return { board, layers:+layers, bad_layer:+bad||0, exit139_layer:+ex||0 };
    });
}

function statePill(s){
  const map = {done:'正常完成', crashed:'SIGSEGV 崩溃', exited139:'主动退出 139',
               not_run:'未执行', running:'运行中', queued:'排队中', error:'异常'};
  return `<span class="pill s-${esc(s)}">${esc(map[s] || s)}</span>`;
}

function render(meta){
  document.getElementById('batchmeta').textContent =
    meta ? `批次 ${esc(meta.id)} · ${meta.mode==='plain'?'原样批跑':'取证续检'} · ${esc(meta.state)}` : '';
  const tb = document.getElementById('rows');
  if (!meta || !meta.results){
    tb.innerHTML = '<tr><td colspan="9" class="muted">尚未运行</td></tr>';
    return;
  }
  tb.innerHTML = meta.results.map((r, i) => `
    <tr>
      <td>${i+1}</td>
      <td><code>${esc(r.board)}</code><br><span class="muted">目标 ${r.layers} 层</span></td>
      <td>${statePill(r.state)}</td>
      <td>${r.pid ?? '—'}</td>
      <td>${esc(r.termination_label || r.termination || '—')}</td>
      <td>${r.depth_reached ?? '—'}</td>
      <td>${esc(r.fault_label || '—')}</td>
      <td>${r.site_present ? '有' : '<b>空</b>'}</td>
      <td class="muted">${esc(r.detail || '')}
        ${r.cached ? '<br><span class="cached">续检命中既有结果, 未重算</span>' : ''}</td>
    </tr>`).join('');
}

function batchLine(b){
  const active = b.state === 'running' || b.state === 'queued';
  const mark = b.id === currentBatch ? '▶ ' : '';
  return `<a href="#" onclick="load('${b.id}');return false;">${mark}${b.id}</a>`
    + `<span class="muted">[${b.mode==='plain'?'原样':'取证'} · ${b.state} · ${b.order_count}单]</span>`;
}

async function refreshOnce(){
  try {
    const list = await (await fetch('/api/batches')).json();
    const live = list.filter(b => b.state === 'running' || b.state === 'queued');
    document.getElementById('batches').innerHTML = list.length
      ? list.map(batchLine).join('<br>') : '<span>暂无</span>';
    document.getElementById('runmsg').textContent = live.length
      ? `并发批次 ${live.length} 个运行中 (存活展开器上限 4)` : '';
    for (const id of known){
      const r = await fetch('/api/batch/' + id);
      if (!r.ok) continue;
      const m = await r.json();
      if (id === currentBatch) render(m);
    }
  } catch (e) { /* 网络抖动: 下轮重试 */ }
}

function startPolling(){
  if (polling) return;
  polling = setInterval(refreshOnce, 400);
}

async function load(id){
  currentBatch = id;
  const r = await fetch('/api/batch/' + id);
  if (r.ok) render(await r.json());
  startPolling();
}

document.getElementById('go').onclick = async () => {
  let orders;
  try { orders = parseOrders(document.getElementById('orders').value); }
  catch(e){ alert(e.message); return; }
  if (!orders.length){ alert('至少一单'); return; }
  const mode = document.getElementById('mode').value;
  document.getElementById('runmsg').textContent = '提交中…';
  const res = await fetch('/api/run', {method:'POST',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify({mode, orders})});
  const j = await res.json();
  if (!res.ok){ alert(j.error || '提交失败'); return; }
  currentBatch = j.batch_id;
  if (!known.includes(j.batch_id)) known.push(j.batch_id);
  document.getElementById('runmsg').textContent = '批次 ' + j.batch_id + ' 已提交';
  // 提交后立即可继续发下一批; 按钮不禁用
  startPolling();
};
startPolling();
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "Preflight/1.0"

    def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj) -> None:
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def log_message(self, fmt, *args):  # 安静一点
        pass

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/":
            return self._send(200, PAGE.encode("utf-8"), "text/html")
        if url.path == "/api/batches":
            return self._json(200, _list_batches())
        parts = [p for p in url.path.split("/") if p]
        if len(parts) == 3 and parts[:2] == ["api", "batch"]:
            meta = _lookup_batch(parts[2])
            if not meta:
                return self._json(404, {"error": "batch not found"})
            meta["id"] = parts[2]
            return self._json(200, meta)
        if (len(parts) in (5, 6) and parts[:2] == ["api", "batch"]
                and parts[3] == "order"
                and (len(parts) == 5 or parts[5] == "layers")):
            batch_id, order_no = parts[2], parts[4]
            meta = _lookup_batch(batch_id)
            if not meta:
                return self._json(404, {"error": "batch not found"})
            try:
                idx = int(order_no) - 1
                order = meta["orders"][idx]
            except (ValueError, IndexError):
                return self._json(404, {"error": "order not found"})
            od = runner.order_dir(os.path.join(DATA_ROOT, batch_id), idx + 1,
                                  order["board"])
            lp = os.path.join(od, "layers.log")
            try:
                with open(lp, "r", encoding="utf-8") as f:
                    return self._send(200, f.read().encode("utf-8"), "text/plain")
            except OSError:
                return self._json(404, {"error": "no layers artifact"})
        self._json(404, {"error": "not found"})

    def do_POST(self):
        url = urlparse(self.path)
        if url.path != "/api/run":
            return self._json(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length) or b"{}")
            mode = payload.get("mode")
            orders = payload.get("orders", [])
            if mode not in ("plain", "forensic"):
                raise ValueError("mode 必须为 plain 或 forensic")
            if not isinstance(orders, list) or not orders:
                raise ValueError("orders 不能为空")
            for o in orders:
                if not o.get("board") or int(o.get("layers", 0)) <= 0:
                    raise ValueError("板单字段非法")
                o["bad_layer"] = int(o.get("bad_layer", 0))
                o["exit139_layer"] = int(o.get("exit139_layer", 0))
        except (ValueError, KeyError, json.JSONDecodeError) as exc:
            return self._json(400, {"error": str(exc)})

        batch_id = time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + "-" + uuid.uuid4().hex[:8]
        batch_dir = os.path.join(DATA_ROOT, batch_id)
        os.makedirs(batch_dir, exist_ok=True)
        meta = {
            "id": batch_id, "mode": mode, "orders": orders,
            "state": "queued",
            "results": [runner.base_result(o) for o in orders],
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        runner.write_status(os.path.join(batch_dir, "batch.json"), meta)
        with _batches_lock:
            _active_batches[batch_id] = {"meta": meta}
        threading.Thread(target=_execute, args=(batch_id, mode, orders),
                         daemon=True).start()
        self._json(202, {"batch_id": batch_id})


def main() -> None:
    os.makedirs(DATA_ROOT, exist_ok=True)
    if not os.path.isfile(EXPANDER_BIN):
        raise SystemExit(f"找不到 ELF 展开器: {EXPANDER_BIN} (先 make)")

    def _shutdown(signum, frame):
        runner.terminate_all()
        os._exit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    httpd = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"预检页监听 http://0.0.0.0:{PORT} (data={DATA_ROOT}, elf={EXPANDER_BIN})")
    httpd.serve_forever()


if __name__ == "__main__":
    main()
