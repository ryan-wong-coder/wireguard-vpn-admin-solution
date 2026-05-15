#!/usr/bin/env python3
import base64
import datetime as _dt
import hashlib
import hmac
import http.cookies
import http.server
import ipaddress
import json
import os
import posixpath
import re
import secrets
import shutil
import socketserver
import subprocess
import tempfile
import threading
import time
import urllib.parse
import uuid

APP_ROOT = os.environ.get("WG_ADMIN_ROOT", "/opt/wg-admin")
DATA_DIR = os.path.join(APP_ROOT, "data")
CLIENTS_FILE = os.path.join(DATA_DIR, "clients.json")
AUTH_FILE = os.path.join(APP_ROOT, "auth.json")
BASE_CONF = os.path.join(APP_ROOT, "base-wg0.conf")
WG_CONF = os.environ.get("WG_CONF", "/etc/wireguard/wg0.conf")
WG_INTERFACE = os.environ.get("WG_INTERFACE", "wg0")
ENDPOINT = os.environ.get("WG_ENDPOINT", "YOUR_PUBLIC_IP_OR_DOMAIN:51820")
VPN_CIDR = os.environ.get("WG_VPN_CIDR", "10.88.0.0/24")
LAN_CIDR = os.environ.get("WG_LAN_CIDR", "192.168.110.0/24")
MTU = os.environ.get("WG_MTU", "1380")
CLIENT_START_OFFSET = int(os.environ.get("WG_CLIENT_START_OFFSET", "10"))
LISTEN_HOST = os.environ.get("WG_ADMIN_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("WG_ADMIN_PORT", "8088"))
SESSION_TTL_SECONDS = 12 * 60 * 60

_lock = threading.RLock()
_sessions = {}


def utcnow():
    return _dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def read_json(path, default):
    if not os.path.exists(path):
        return default
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def write_json(path, value):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(value, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def run_cmd(args, input_text=None):
    data = None if input_text is None else input_text.encode("utf-8")
    out = subprocess.check_output(args, input=data, stderr=subprocess.STDOUT)
    return out.decode("utf-8").strip()


def gen_keypair():
    private_key = run_cmd(["wg", "genkey"])
    public_key = run_cmd(["wg", "pubkey"], private_key + "\n")
    return private_key, public_key


def gen_psk():
    return run_cmd(["wg", "genpsk"])


def server_public_key():
    return run_cmd(["wg", "show", WG_INTERFACE, "public-key"])


def auth_config():
    return read_json(AUTH_FILE, {})


def verify_password(username, password):
    cfg = auth_config()
    if username != cfg.get("username"):
        return False
    salt = bytes.fromhex(cfg.get("salt", ""))
    expected = bytes.fromhex(cfg.get("password_hash", ""))
    iterations = int(cfg.get("iterations", 200000))
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


def set_password(username, password):
    salt = os.urandom(16)
    iterations = 200000
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    write_json(AUTH_FILE, {
        "username": username,
        "salt": salt.hex(),
        "password_hash": digest.hex(),
        "iterations": iterations,
        "updated_at": utcnow(),
    })


def load_clients():
    data = read_json(CLIENTS_FILE, {"clients": []})
    clients = data.get("clients", [])
    for client in clients:
        client.setdefault("revoked", False)
        client.setdefault("created_at", utcnow())
    return clients


def save_clients(clients):
    write_json(CLIENTS_FILE, {"clients": clients, "updated_at": utcnow()})


def next_address(clients):
    network = ipaddress.ip_network(VPN_CIDR, strict=False)
    used = set()
    for client in clients:
        try:
            used.add(ipaddress.ip_interface(client["address"]).ip)
        except Exception:
            pass
    for offset, ip in enumerate(network.hosts(), start=1):
        if offset < CLIENT_START_OFFSET:
            continue
        if ip not in used:
            return "%s/32" % ip
    raise ValueError("VPN 地址池已满")


def slugify(value):
    raw = value.strip().lower()
    raw = re.sub(r"[^a-z0-9\u4e00-\u9fff]+", "-", raw, flags=re.I)
    raw = raw.strip("-")
    return raw or "client"


def ascii_download_filename(client):
    address = client.get("address", "").split("/", 1)[0].replace(".", "-")
    device = re.sub(r"[^A-Za-z0-9._-]+", "-", client.get("device", "")).strip("-")
    parts = ["wireguard"]
    if device:
        parts.append(device.lower())
    if address:
        parts.append(address)
    return "-".join(parts) + ".conf"


def content_disposition(filename, fallback):
    quoted = urllib.parse.quote(filename, safe="")
    return "attachment; filename=\"%s\"; filename*=UTF-8''%s" % (fallback, quoted)


def public_client(client, runtime=None):
    runtime = runtime or {}
    item = {
        "id": client["id"],
        "person": client.get("person", ""),
        "device": client.get("device", ""),
        "address": client.get("address", ""),
        "public_key": client.get("public_key", ""),
        "note": client.get("note", ""),
        "created_at": client.get("created_at", ""),
        "revoked": bool(client.get("revoked", False)),
        "has_private_key": bool(client.get("private_key")),
    }
    item.update(runtime.get(client.get("public_key", ""), {}))
    return item


def runtime_status():
    status = {}
    try:
        latest = run_cmd(["wg", "show", WG_INTERFACE, "latest-handshakes"])
        for line in latest.splitlines():
            parts = line.split()
            if len(parts) == 2:
                ts = int(parts[1])
                status.setdefault(parts[0], {})["latest_handshake"] = ts
                status[parts[0]]["latest_handshake_text"] = (
                    "从未连接" if ts == 0 else _dt.datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S UTC")
                )
    except Exception:
        pass
    try:
        endpoints = run_cmd(["wg", "show", WG_INTERFACE, "endpoints"])
        for line in endpoints.splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2:
                status.setdefault(parts[0], {})["endpoint"] = parts[1]
    except Exception:
        pass
    try:
        transfers = run_cmd(["wg", "show", WG_INTERFACE, "transfer"])
        for line in transfers.splitlines():
            parts = line.split()
            if len(parts) == 3:
                status.setdefault(parts[0], {})["rx_bytes"] = int(parts[1])
                status[parts[0]]["tx_bytes"] = int(parts[2])
    except Exception:
        pass
    return status


def client_config(client):
    if client.get("revoked"):
        raise ValueError("配置已吊销")
    if not client.get("private_key") or not client.get("preshared_key"):
        raise ValueError("该记录缺少私钥，无法导出配置")
    return """[Interface]
PrivateKey = {private_key}
Address = {address}
MTU = {mtu}

[Peer]
PublicKey = {server_public_key}
PresharedKey = {preshared_key}
AllowedIPs = {vpn_cidr}, {lan_cidr}
Endpoint = {endpoint}
PersistentKeepalive = 25
""".format(
        private_key=client["private_key"],
        address=client["address"],
        mtu=MTU,
        server_public_key=server_public_key(),
        preshared_key=client["preshared_key"],
        vpn_cidr=VPN_CIDR,
        lan_cidr=LAN_CIDR,
        endpoint=ENDPOINT,
    )


def render_peer(client):
    return """# WG-Admin Client: {person} / {device} / {id}
[Peer]
PublicKey = {public_key}
PresharedKey = {preshared_key}
AllowedIPs = {address}
""".format(
        person=client.get("person", "").replace("\n", " "),
        device=client.get("device", "").replace("\n", " "),
        id=client["id"],
        public_key=client["public_key"],
        preshared_key=client["preshared_key"],
        address=client["address"],
    )


def rebuild_wg_config(clients):
    with open(BASE_CONF, "r", encoding="utf-8") as f:
        base = f.read().rstrip() + "\n\n"
    managed = ["# WG-ADMIN-BEGIN managed client peers"]
    for client in clients:
        if not client.get("revoked"):
            managed.append(render_peer(client).rstrip())
    managed.append("# WG-ADMIN-END")
    return base + "\n\n".join(managed) + "\n"


def apply_wireguard_config(clients):
    new_conf = rebuild_wg_config(clients)
    backup = "%s.bak.%s" % (WG_CONF, time.strftime("%Y%m%d%H%M%S"))
    shutil.copy2(WG_CONF, backup)
    fd, tmp = tempfile.mkstemp(prefix=".wg0-", dir=os.path.dirname(WG_CONF))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(new_conf)
        os.chmod(tmp, 0o600)
        os.replace(tmp, WG_CONF)
        subprocess.check_call(["systemctl", "restart", "wg-quick@%s" % WG_INTERFACE])
    except Exception:
        shutil.copy2(backup, WG_CONF)
        try:
            subprocess.check_call(["systemctl", "restart", "wg-quick@%s" % WG_INTERFACE])
        finally:
            raise
    return backup


def login_html(error=""):
    return LOGIN_HTML.replace("__LOGIN_ERROR__", error)


def html_page(logged_in=False):
    if not logged_in:
        return login_html("")
    return ADMIN_HTML


LOGIN_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>VPN 管理员登录</title>
  <style>
    :root { --ink:#101216; --paper:#f6f2ec; --lime:#d9ff5a; --line:#ded8cf; --muted:#666b74; }
    *{box-sizing:border-box}
    body{margin:0;min-height:100vh;display:grid;place-items:center;background:radial-gradient(circle at 70% 20%,rgba(217,255,90,.42),transparent 28%),var(--paper);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei","PingFang SC",Arial,sans-serif;color:var(--ink)}
    .box{width:min(440px,calc(100% - 28px));padding:30px;border:2px solid var(--ink);border-radius:8px;background:white;box-shadow:8px 8px 0 var(--ink)}
    .mark{display:inline-grid;place-items:center;width:42px;height:42px;border:2px solid var(--ink);border-radius:8px;background:var(--lime);font-weight:900;box-shadow:4px 4px 0 var(--ink)}
    h1{margin:22px 0 8px;font-size:34px;line-height:1;letter-spacing:0}
    p{margin:0 0 22px;color:var(--muted)}
    label{display:block;margin:14px 0 6px;font-weight:800}
    input{width:100%;height:48px;border:2px solid var(--ink);border-radius:8px;padding:0 12px;font:inherit;background:#fbfaf7}
    button{width:100%;height:50px;margin-top:20px;border:2px solid var(--ink);border-radius:8px;background:var(--lime);font-weight:900;font:inherit;box-shadow:5px 5px 0 var(--ink);cursor:pointer}
    .err{min-height:24px;color:#b42318;font-weight:700}
  </style>
</head>
<body>
  <form class="box" method="post" action="/admin/login">
    <div class="mark">WG</div>
    <h1>VPN 管理后台</h1>
    <p>请先连接 WireGuard VPN，再使用管理员账号登录。</p>
    <div class="err">__LOGIN_ERROR__</div>
    <label for="username">用户名</label>
    <input id="username" name="username" autocomplete="username" required autofocus>
    <label for="password">密码</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required>
    <button type="submit">登录</button>
  </form>
</body>
</html>"""


ADMIN_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>VPN 人员与配置管理</title>
  <style>
    :root{--ink:#101216;--paper:#f6f2ec;--white:#fff;--muted:#656a73;--line:#ded8cf;--lime:#d9ff5a;--green:#0f7a61;--blue:#335cff;--red:#b42318;--soft:#e9f7f1}
    *{box-sizing:border-box}
    body{margin:0;background:var(--paper);color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei","PingFang SC",Arial,sans-serif;line-height:1.6}
    a{color:inherit}
    .page{width:min(1220px,calc(100% - 32px));margin:0 auto}
    header{position:sticky;top:0;z-index:5;background:rgba(246,242,236,.86);backdrop-filter:blur(16px);border-bottom:1px solid rgba(16,18,22,.12)}
    .nav{display:flex;align-items:center;justify-content:space-between;gap:18px;min-height:72px}
    .brand{display:flex;align-items:center;gap:12px;font-weight:900}
    .mark{display:grid;place-items:center;width:40px;height:40px;border:2px solid var(--ink);border-radius:8px;background:var(--lime);box-shadow:4px 4px 0 var(--ink)}
    .hero{display:grid;grid-template-columns:1fr auto;gap:18px;align-items:end;padding:42px 0 26px}
    h1{margin:0;font-size:clamp(36px,6vw,74px);line-height:.95;letter-spacing:0}
    .lead{max-width:650px;margin:16px 0 0;color:#4c515a}
    .top-actions{display:flex;gap:10px;flex-wrap:wrap;justify-content:flex-end}
    button,.btn{display:inline-flex;align-items:center;justify-content:center;min-height:42px;padding:0 14px;border:2px solid var(--ink);border-radius:8px;background:var(--white);box-shadow:4px 4px 0 var(--ink);font-weight:900;cursor:pointer;text-decoration:none;font:inherit}
    button.primary,.btn.primary{background:var(--lime)}
    button.danger{background:#ffe5df;color:var(--red)}
    button:disabled{opacity:.55;cursor:not-allowed}
    .grid{display:grid;grid-template-columns:350px 1fr;gap:18px;padding-bottom:50px}
    .panel{border:2px solid var(--ink);border-radius:8px;background:var(--white);box-shadow:7px 7px 0 rgba(16,18,22,.94);padding:20px}
    h2{margin:0 0 14px;font-size:24px;letter-spacing:0}
    label{display:block;margin:12px 0 6px;font-weight:900}
    input,textarea{width:100%;border:2px solid var(--ink);border-radius:8px;padding:11px 12px;font:inherit;background:#fbfaf7}
    textarea{min-height:74px;resize:vertical}
    .muted{color:var(--muted);font-size:14px}
    .stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:16px}
    .stat{padding:16px;border:2px solid var(--ink);border-radius:8px;background:var(--soft)}
    .stat b{display:block;font-size:28px;line-height:1}
    .toolbar{display:flex;gap:10px;justify-content:space-between;align-items:center;margin:0 0 14px}
    .toolbar input{max-width:340px}
    .people{display:grid;gap:14px}
    .person{border:2px solid var(--ink);border-radius:8px;background:var(--white);overflow:hidden}
    .person-head{display:flex;justify-content:space-between;gap:10px;padding:14px 16px;background:#191b20;color:white}
    .person-head small{color:#cfd5df}
    table{width:100%;border-collapse:collapse}
    th,td{padding:12px 14px;border-top:1px solid var(--line);text-align:left;vertical-align:top;font-size:14px}
    th{color:#4a4f58;background:#fbfaf7}
    .key{max-width:230px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
    .pill{display:inline-flex;align-items:center;min-height:26px;padding:0 8px;border-radius:999px;font-weight:900;font-size:12px;background:var(--lime);border:1px solid var(--ink)}
    .pill.off{background:#eee;color:#5b616a}
    .row-actions{display:flex;gap:8px;flex-wrap:wrap}
    .row-actions button,.row-actions .btn{min-height:34px;padding:0 10px;box-shadow:none}
    .notice{margin-top:14px;padding:14px;border-radius:8px;background:#fff7d9;border:1px solid #e4ca73;color:#4b3d12}
    .toast{position:fixed;right:18px;bottom:18px;max-width:420px;padding:14px 16px;border:2px solid var(--ink);border-radius:8px;background:var(--lime);box-shadow:6px 6px 0 var(--ink);font-weight:800;display:none}
    .toast.err{background:#ffe5df;color:var(--red)}
    @media(max-width:900px){.hero,.grid{grid-template-columns:1fr}.stats{grid-template-columns:repeat(2,1fr)}.top-actions{justify-content:flex-start}table{display:block;overflow-x:auto}}
  </style>
</head>
<body>
  <header>
    <div class="page nav">
      <div class="brand"><span class="mark">WG</span><span>VPN 管理后台</span></div>
      <div class="top-actions">
        <a class="btn" href="/" target="_blank">下载页</a>
        <button id="logoutBtn">退出</button>
      </div>
    </div>
  </header>
  <main class="page">
    <section class="hero">
      <div>
        <h1>人员、设备、密钥，一处监管。</h1>
        <p class="lead">按人员创建 WireGuard 客户端，自动分配 VPN 地址、生成密钥对、写入服务端 peer，并提供专属配置文件下载。</p>
      </div>
    </section>
    <section class="stats" id="stats"></section>
    <section class="grid">
      <aside class="panel">
        <h2>新增人员配置</h2>
        <form id="createForm">
          <label>人员姓名</label>
          <input name="person" placeholder="例如：张三" required>
          <label>设备 / 用途</label>
          <input name="device" placeholder="例如：Windows 笔记本 / iPhone" required>
          <label>备注</label>
          <textarea name="note" placeholder="可填部门、到期时间、工单号等"></textarea>
          <button class="primary" type="submit">生成配置</button>
        </form>
        <div class="notice">生成后会立即写入 `/etc/wireguard/wg0.conf` 并重启 `wg-quick@wg0`。配置文件只在登录后可下载。</div>
        <hr>
        <h2>修改管理员密码</h2>
        <form id="passwordForm">
          <label>当前密码</label>
          <input name="old_password" type="password" required>
          <label>新密码</label>
          <input name="new_password" type="password" minlength="12" required>
          <button type="submit">更新密码</button>
        </form>
      </aside>
      <section class="panel">
        <div class="toolbar">
          <h2>配置清单</h2>
          <input id="search" placeholder="搜索人员、设备、地址、公钥">
        </div>
        <div class="people" id="people"></div>
      </section>
    </section>
  </main>
  <div id="toast" class="toast"></div>
  <script>
    const state = { clients: [], query: "" };
    const $ = (sel) => document.querySelector(sel);
    function toast(msg, bad=false){ const el=$("#toast"); el.textContent=msg; el.className="toast"+(bad?" err":""); el.style.display="block"; setTimeout(()=>el.style.display="none",3600); }
    async function api(path, opts={}){
      const res = await fetch(path, Object.assign({headers:{"Content-Type":"application/json"}}, opts));
      if(res.status === 401){ location.href="/admin/"; return; }
      const text = await res.text();
      const data = text ? JSON.parse(text) : {};
      if(!res.ok) throw new Error(data.error || "请求失败");
      return data;
    }
    function fmtBytes(n){ if(!n) return "0 B"; const units=["B","KiB","MiB","GiB"]; let i=0; while(n>=1024&&i<units.length-1){n/=1024;i++;} return n.toFixed(i?1:0)+" "+units[i]; }
    function escapeHtml(s){ return String(s||"").replace(/[&<>"']/g, c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
    function clientMatchesQuery(c, q){ return !q || [c.person,c.device,c.address,c.public_key,c.note].join(" ").toLowerCase().includes(q); }
    function upsertClient(client){
      const idx = state.clients.findIndex(c => c.id === client.id);
      if(idx >= 0) state.clients.splice(idx, 1, client);
      else state.clients.push(client);
      render();
    }
    function refreshInBackground(){
      load().catch(err => toast("后台同步失败：" + err.message, true));
    }
    function render(){
      const active = state.clients.filter(c=>!c.revoked);
      const revoked = state.clients.filter(c=>c.revoked);
      const connected = state.clients.filter(c=>c.latest_handshake && !c.revoked);
      $("#stats").innerHTML = [
        ["总配置", state.clients.length],
        ["有效", active.length],
        ["已连接过", connected.length],
        ["已吊销", revoked.length]
      ].map(x=>`<div class="stat"><b>${x[1]}</b><span>${x[0]}</span></div>`).join("");
      const q = state.query.trim().toLowerCase();
      const filtered = state.clients.filter(c => clientMatchesQuery(c, q));
      const groups = {};
      filtered.forEach(c => { (groups[c.person || "未命名人员"] ||= []).push(c); });
      const html = Object.keys(groups).sort().map(person => {
        const rows = groups[person].map(c => `
          <tr>
            <td><b>${escapeHtml(c.device)}</b><br><span class="muted">${escapeHtml(c.note||"")}</span></td>
            <td><code>${escapeHtml(c.address)}</code></td>
            <td><div class="key" title="${escapeHtml(c.public_key)}">${escapeHtml(c.public_key)}</div></td>
            <td>${c.revoked ? '<span class="pill off">已吊销</span>' : '<span class="pill">有效</span>'}<br><span class="muted">${escapeHtml(c.latest_handshake_text || "从未连接")}</span><br><span class="muted">${escapeHtml(c.endpoint || "")}</span></td>
            <td><span class="muted">收 ${fmtBytes(c.rx_bytes)}<br>发 ${fmtBytes(c.tx_bytes)}</span></td>
            <td><div class="row-actions">
              ${!c.revoked && c.has_private_key ? `<a class="btn" href="/admin/api/clients/${c.id}/download">下载</a>` : ""}
              ${!c.revoked ? `<button class="danger" data-revoke="${c.id}">吊销</button>` : `<button data-restore="${c.id}">恢复</button>`}
            </div></td>
          </tr>`).join("");
        return `<article class="person"><div class="person-head"><strong>${escapeHtml(person)}</strong><small>${groups[person].length} 个配置</small></div><table><thead><tr><th>设备</th><th>地址</th><th>公钥</th><th>状态</th><th>流量</th><th>操作</th></tr></thead><tbody>${rows}</tbody></table></article>`;
      }).join("");
      $("#people").innerHTML = html || '<p class="muted">暂无配置。</p>';
    }
    async function load(){
      const data = await api("/admin/api/clients");
      state.clients = data.clients;
      render();
    }
    $("#createForm").addEventListener("submit", async e => {
      e.preventDefault();
      const button = e.submitter || e.target.querySelector('button[type="submit"]');
      const originalText = button ? button.textContent : "";
      const body = Object.fromEntries(new FormData(e.target).entries());
      if(button){ button.disabled = true; button.textContent = "生成中..."; }
      try {
        const result = await api("/admin/api/clients", {method:"POST", body:JSON.stringify(body)});
        e.target.reset();
        if(result.client){
          const q = state.query.trim().toLowerCase();
          if(q && !clientMatchesQuery(result.client, q)){
            state.query = "";
            $("#search").value = "";
          }
          upsertClient(result.client);
        }
        toast("已生成并应用配置");
        refreshInBackground();
      }
      catch(err){ toast(err.message, true); }
      finally {
        if(button){ button.disabled = false; button.textContent = originalText; }
      }
    });
    $("#passwordForm").addEventListener("submit", async e => {
      e.preventDefault();
      const body = Object.fromEntries(new FormData(e.target).entries());
      try { await api("/admin/api/password", {method:"POST", body:JSON.stringify(body)}); e.target.reset(); toast("管理员密码已更新"); }
      catch(err){ toast(err.message, true); }
    });
    $("#people").addEventListener("click", async e => {
      const revoke = e.target.getAttribute("data-revoke");
      const restore = e.target.getAttribute("data-restore");
      if(revoke && confirm("确定吊销这个配置吗？")) {
        const button = e.target;
        button.disabled = true;
        try {
          await api(`/admin/api/clients/${revoke}/revoke`, {method:"POST"});
          state.clients = state.clients.map(c => c.id === revoke ? {...c, revoked: true} : c);
          render();
          toast("已吊销并应用");
          refreshInBackground();
        } catch(err){ toast(err.message, true); }
        finally { button.disabled = false; }
      }
      if(restore && confirm("确定恢复这个配置吗？")) {
        const button = e.target;
        button.disabled = true;
        try {
          await api(`/admin/api/clients/${restore}/restore`, {method:"POST"});
          state.clients = state.clients.map(c => c.id === restore ? {...c, revoked: false} : c);
          render();
          toast("已恢复并应用");
          refreshInBackground();
        } catch(err){ toast(err.message, true); }
        finally { button.disabled = false; }
      }
    });
    $("#search").addEventListener("input", e => { state.query = e.target.value; render(); });
    $("#logoutBtn").addEventListener("click", async () => { await fetch("/admin/logout", {method:"POST"}); location.href="/admin/"; });
    load().catch(err => toast(err.message, true));
    setInterval(load, 15000);
  </script>
</body>
</html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "WGAdmin/1.0"

    def log_message(self, fmt, *args):
        print("%s - - [%s] %s" % (self.address_string(), self.log_date_time_string(), fmt % args))

    def send_bytes(self, code, body, content_type="text/html; charset=utf-8", headers=None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        if headers:
            for key, value in headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body if isinstance(body, bytes) else body.encode("utf-8"))

    def send_json(self, code, value):
        self.send_bytes(code, json.dumps(value, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def send_empty(self, code, content_type="text/html; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def read_body(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        return self.rfile.read(length).decode("utf-8") if length else ""

    def read_json_body(self):
        raw = self.read_body()
        if not raw:
            return {}
        return json.loads(raw)

    def session_user(self):
        cookie = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
        morsel = cookie.get("wgadmin_session")
        if not morsel:
            return None
        token = morsel.value
        session = _sessions.get(token)
        if not session:
            return None
        if session["expires"] < time.time():
            _sessions.pop(token, None)
            return None
        session["expires"] = time.time() + SESSION_TTL_SECONDS
        return session["username"]

    def require_auth(self):
        if self.session_user():
            return True
        self.send_json(401, {"error": "未登录"})
        return False

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path in ("/admin", "/admin/"):
            user = self.session_user()
            self.send_bytes(200, html_page(bool(user)) if user else login_html(""))
            return
        if path == "/admin/api/clients":
            if not self.require_auth():
                return
            with _lock:
                status = runtime_status()
                clients = [public_client(c, status) for c in load_clients()]
            self.send_json(200, {"clients": clients, "endpoint": ENDPOINT, "vpn_cidr": VPN_CIDR, "lan_cidr": LAN_CIDR})
            return
        m = re.match(r"^/admin/api/clients/([^/]+)/download$", path)
        if m:
            if not self.require_auth():
                return
            with _lock:
                client = find_client(m.group(1))
                if not client:
                    self.send_json(404, {"error": "配置不存在"})
                    return
                try:
                    conf = client_config(client)
                except Exception as exc:
                    self.send_json(400, {"error": str(exc)})
                    return
            filename = "%s-%s.conf" % (slugify(client.get("person", "")), slugify(client.get("device", "")))
            fallback = ascii_download_filename(client)
            self.send_bytes(200, conf, "application/octet-stream", {
                "Content-Disposition": content_disposition(filename, fallback)
            })
            return
        self.send_bytes(404, "Not found", "text/plain; charset=utf-8")

    def do_HEAD(self):
        path = urllib.parse.urlparse(self.path).path
        if path in ("/admin", "/admin/"):
            self.send_empty(200)
            return
        if path.startswith("/admin/api/"):
            self.send_empty(401 if not self.session_user() else 200, "application/json; charset=utf-8")
            return
        self.send_empty(404, "text/plain; charset=utf-8")

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/admin/login":
            params = urllib.parse.parse_qs(self.read_body())
            username = params.get("username", [""])[0]
            password = params.get("password", [""])[0]
            if verify_password(username, password):
                token = secrets.token_urlsafe(32)
                _sessions[token] = {"username": username, "expires": time.time() + SESSION_TTL_SECONDS}
                self.send_response(303)
                self.send_header("Location", "/admin/")
                self.send_header("Set-Cookie", "wgadmin_session=%s; HttpOnly; SameSite=Lax; Path=/admin/" % token)
                self.end_headers()
            else:
                self.send_bytes(403, login_html("用户名或密码错误"))
            return
        if path == "/admin/logout":
            cookie = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
            morsel = cookie.get("wgadmin_session")
            if morsel:
                _sessions.pop(morsel.value, None)
            self.send_response(204)
            self.send_header("Set-Cookie", "wgadmin_session=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/admin/")
            self.end_headers()
            return
        if not self.require_auth():
            return
        if path == "/admin/api/clients":
            try:
                body = self.read_json_body()
                person = body.get("person", "").strip()
                device = body.get("device", "").strip()
                note = body.get("note", "").strip()
                if not person or not device:
                    raise ValueError("人员姓名和设备不能为空")
                with _lock:
                    clients = load_clients()
                    private_key, public_key = gen_keypair()
                    client = {
                        "id": uuid.uuid4().hex,
                        "person": person,
                        "device": device,
                        "note": note,
                        "address": next_address(clients),
                        "private_key": private_key,
                        "public_key": public_key,
                        "preshared_key": gen_psk(),
                        "created_at": utcnow(),
                        "revoked": False,
                    }
                    clients.append(client)
                    apply_wireguard_config(clients)
                    save_clients(clients)
                self.send_json(201, {"client": public_client(client)})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
            return
        if path == "/admin/api/password":
            try:
                body = self.read_json_body()
                old_password = body.get("old_password", "")
                new_password = body.get("new_password", "")
                if len(new_password) < 12:
                    raise ValueError("新密码至少 12 位")
                if not verify_password(self.session_user(), old_password):
                    raise ValueError("当前密码不正确")
                set_password(self.session_user(), new_password)
                self.send_json(200, {"ok": True})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
            return
        m = re.match(r"^/admin/api/clients/([^/]+)/(revoke|restore)$", path)
        if m:
            client_id, action = m.group(1), m.group(2)
            try:
                with _lock:
                    clients = load_clients()
                    client = None
                    for item in clients:
                        if item.get("id") == client_id:
                            client = item
                            break
                    if not client:
                        raise ValueError("配置不存在")
                    client["revoked"] = action == "revoke"
                    client["updated_at"] = utcnow()
                    apply_wireguard_config(clients)
                    save_clients(clients)
                self.send_json(200, {"ok": True})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
            return
        self.send_bytes(404, "Not found", "text/plain; charset=utf-8")


class ReusableThreadingTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


def find_client(client_id):
    for client in load_clients():
        if client.get("id") == client_id:
            return client
    return None


def main():
    os.makedirs(DATA_DIR, exist_ok=True)
    if not os.path.exists(AUTH_FILE):
        raise RuntimeError("missing auth file: %s" % AUTH_FILE)
    if not os.path.exists(BASE_CONF):
        raise RuntimeError("missing base config: %s" % BASE_CONF)
    with ReusableThreadingTCPServer((LISTEN_HOST, LISTEN_PORT), Handler) as httpd:
        print("WG admin listening on %s:%s" % (LISTEN_HOST, LISTEN_PORT), flush=True)
        httpd.serve_forever()


if __name__ == "__main__":
    main()
