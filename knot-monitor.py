#!/usr/bin/env python3
import hashlib, hmac, http.cookies, json, os, re, secrets, shutil, socket, subprocess, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import os

ENV_FILE = "/etc/default/knot-monitor"
AUTH_USER = os.environ.get("KNOT_MON_USER", "admin")
AUTH_PASS = os.environ.get("KNOT_MON_PASS", "changeme")
SECRET_KEY = os.environ.get("KNOT_MON_SECRET", os.urandom(24).hex())
BIND_HOST = os.environ.get("KNOT_BIND_HOST", "127.0.0.1")
BIND_PORT = int(os.environ.get("KNOT_BIND_PORT", "8088"))

def load_node_cfg():
    cfg = {
        "node_title": os.environ.get("KNOT_NODE_TITLE", "Knot Resolver (kresd@1)"),
        "peer_label": os.environ.get("KNOT_PEER_LABEL", "Upstream Peer"),
        "peer_ip": os.environ.get("KNOT_PEER_IP", "1.1.1.1"),
        "peer_desc": os.environ.get("KNOT_PEER_DESC", "ICMP Latency Check"),
        "tmpfs_mb": int(os.environ.get("KNOT_TMPFS_MAX_MB", "1024")),
    }
    if os.path.exists(ENV_FILE):
        with open(ENV_FILE, "r", encoding="utf-8") as ef:
            for line in ef:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k, v = k.strip(), v.strip().strip('"').strip("'")
                if k == "KNOT_NODE_TITLE": cfg["node_title"] = v
                elif k == "KNOT_PEER_LABEL": cfg["peer_label"] = v
                elif k == "KNOT_PEER_IP": cfg["peer_ip"] = v
                elif k == "KNOT_PEER_DESC": cfg["peer_desc"] = v
                elif k == "KNOT_TMPFS_MAX_MB" and v.isdigit(): cfg["tmpfs_mb"] = int(v)
    return cfg

def save_node_cfg(data):
    lines = []
    if os.path.exists(ENV_FILE):
        with open(ENV_FILE, "r", encoding="utf-8") as ef:
            lines = ef.readlines()
    mapping = {
        "KNOT_NODE_TITLE": str(data.get("node_title", "Knot Resolver (kresd@1)")),
        "KNOT_PEER_LABEL": str(data.get("peer_label", "Upstream Peer")),
        "KNOT_PEER_IP": str(data.get("peer_ip", "1.1.1.1")),
        "KNOT_PEER_DESC": str(data.get("peer_desc", "ICMP Latency Check")),
        "KNOT_TMPFS_MAX_MB": str(int(data.get("tmpfs_mb", 1024))),
    }
    seen = set()
    out = []
    for line in lines:
        s = line.strip()
        if "=" in s and not s.startswith("#"):
            k = s.split("=", 1)[0].strip()
            if k in mapping:
                out.append(f'{k}="{mapping[k]}"\n')
                seen.add(k)
                continue
        out.append(line)
    for k, v in mapping.items():
        if k not in seen:
            out.append(f'{k}="{v}"\n')
    with open(ENV_FILE, "w", encoding="utf-8") as ef:
        ef.writelines(out)


SOCK_PATH = "/run/knot-resolver/control/1"
API2_HOST = load_node_cfg()["peer_ip"]



SESSION_TTL = 86400
LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 8088

def make_token(user):
    exp = int(time.time()) + SESSION_TTL
    sig = hmac.new(SECRET_KEY, f"{user}:{exp}".encode(), hashlib.sha256).hexdigest()
    return f"{user}:{exp}:{sig}"

def verify_token(token):
    try:
        user, exp_str, sig = token.split(":")
        if int(exp_str) < int(time.time()): return False
        exp_sig = hmac.new(SECRET_KEY, f"{user}:{exp_str}".encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, exp_sig)
    except Exception: return False

def query_kresd(cmd):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(3.0); s.connect(SOCK_PATH)
            s.sendall((cmd + "\n").encode()); s.shutdown(socket.SHUT_WR)
            chunks = []
            while True:
                d = s.recv(4096)
                if not d: break
                chunks.append(d)
        return b"".join(chunks).decode(errors="ignore")
    except Exception as e: return f"ERROR: {e}"

def measure_api2():
    try:
        out = subprocess.check_output(["ping", "-c", "2", "-i", "0.2", "-W", "1", API2_HOST], stderr=subprocess.DEVNULL, timeout=2.5).decode()
        m = re.search(r"rtt min/avg/max/mdev = [0-9.]+/([0-9.]+)/", out)
        return round(float(m.group(1)), 2) if m else None
    except Exception: return None

def get_svc():
    res = {}
    for svc in ["kresd@1.service", "kres-cache-gc.service", "warm-tranco.timer"]:
        try: res[svc] = subprocess.check_output(["systemctl", "is-active", svc], stderr=subprocess.DEVNULL, timeout=1.5).decode().strip()
        except Exception: res[svc] = "inactive"
    return res

def get_sys():
    l1, l5, _ = os.getloadavg()
    mt = ma = 0
    with open("/proc/meminfo") as f:
        for line in f:
            if line.startswith("MemTotal:"): mt = int(line.split()[1])
            elif line.startswith("MemAvailable:"): ma = int(line.split()[1])
    used, tot = round((mt - ma) / 1024), round(mt / 1024)
    return {"load1": round(l1, 2), "load5": round(l5, 2), "mem_used_mb": used, "mem_total_mb": tot, "mem_pct": round((mt - ma) / mt * 100, 1) if mt else 0}

def parse_metrics():
    raw = query_kresd("cache.stats()\nstats.list()")
    num = lambda k: float(m.group(1)) if (m := re.search(rf"\['{re.escape(k)}'\]\s*=\s*([0-9.]+)", raw)) else 0.0
    total, cached = int(num("answer.total")), int(num("answer.cached"))
    a1, a10, a50, a250 = int(num("answer.1ms")), int(num("answer.10ms")), int(num("answer.50ms")), int(num("answer.250ms"))
    du = shutil.disk_usage("/var/cache/knot-resolver")
    with open("/proc/uptime") as f: up = int(float(f.read().split()[0]))
    return {
        "entries": int(num("count_entries")), "usage_pct": round(num("usage_percent"), 3),
        "total": total, "cached": cached, "hit_ratio": round(cached / total * 100, 2) if total else 0.0,
        "noerror": int(num("answer.noerror")), "nxdomain": int(num("answer.nxdomain")),
        "servfail": int(num("answer.servfail")), "ad": int(num("answer.ad")),
        "ans_1ms": a1, "ans_10ms": a10, "ans_50ms": a50, "ans_250ms": a250,
        "ans_slow": max(0, total - (a1 + a10 + a50 + a250)),
        "fast_pct": round((a1 + a10) / total * 100, 1) if total else 0.0,
        "req_udp": int(num("request.udp")), "req_tcp": int(num("request.tcp")),
        "tmpfs_used_mb": round(du.used / 1048576, 1), "tmpfs_total_mb": round(du.total / 1048576, 1),
        "tmpfs_pct": round(du.used / du.total * 100, 1),
        "uptime": f"{up // 86400}d {(up % 86400) // 3600}h {(up % 3600) // 60}m",
        "api2_rtt": measure_api2(), "sys": get_sys(), "svc": get_svc()
    }

LOGIN_PAGE = """<!DOCTYPE html><html lang="id"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Login — Knot Monitor</title><style>
*{box-sizing:border-box}body{font-family:system-ui,sans-serif;background:#0f172a;color:#f8fafc;margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.box{width:100%;max-width:380px;background:#1e293b;padding:28px;border-radius:14px;border:1px solid rgba(255,255,255,.08)}
h1{font-size:1.25rem;margin:0 0 6px}p{color:#94a3b8;font-size:.85rem;margin:0 0 20px}
label{display:block;font-size:.82rem;color:#94a3b8;margin-bottom:6px}
input{width:100%;padding:11px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#f8fafc;margin-bottom:16px}
button{width:100%;background:#2563eb;color:#fff;border:none;padding:11px;border-radius:8px;font-weight:600;cursor:pointer}
.err{background:rgba(248,113,113,.15);color:#f87171;padding:10px;border-radius:8px;font-size:.85rem;margin-bottom:16px}
</style></head><body><div class="box"><h1>Knot Resolver Monitor</h1><p>{NODE_TITLE}</p>{ERR}
<form method="POST" action="login"><label>Username</label><input name="username" required autofocus>
<label>Password</label><input name="password" type="password" required><button type="submit">Masuk ke Dashboard</button></form></div></body></html>"""

DASH_PAGE = """<!DOCTYPE html><html lang="id"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Knot Monitor — Biznet Gio</title><style>
:root{--bg:#0f172a;--card:#1e293b;--text:#f8fafc;--muted:#94a3b8;--accent:#38bdf8;--ok:#4ade80;--warn:#fbbf24;--err:#f87171}
body{font-family:system-ui,sans-serif;background:var(--bg);color:var(--text);margin:0;padding:24px}
.wrap{max-width:1040px;margin:0 auto}header{display:flex;justify-content:space-between;align-items:center;margin-bottom:20px;flex-wrap:wrap;gap:12px}
h1{font-size:1.35rem;margin:0}.rh{display:flex;align-items:center;gap:10px}
.badge{background:rgba(74,222,128,.15);color:var(--ok);padding:5px 12px;border-radius:999px;font-size:.82rem;font-weight:600}
.logout{background:#334155;color:#f8fafc;text-decoration:none;padding:6px 12px;border-radius:8px;font-size:.82rem;font-weight:600}
.bar{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:20px}
.pill{background:var(--card);border:1px solid rgba(255,255,255,.06);padding:6px 12px;border-radius:8px;font-size:.8rem;color:var(--muted)}
.pill b{color:var(--ok)}.pill.down b{color:var(--err)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:16px;margin-bottom:24px}
.card{background:var(--card);padding:18px;border-radius:12px;border:1px solid rgba(255,255,255,.06)}
.lbl{color:var(--muted);font-size:.85rem;margin-bottom:8px}.val{font-size:1.75rem;font-weight:700;color:var(--accent)}
.sub{color:var(--muted);font-size:.8rem;margin-top:6px;line-height:1.4}
.act{display:flex;gap:12px;flex-wrap:wrap}
button{background:#2563eb;color:#fff;border:none;padding:10px 16px;border-radius:8px;font-weight:600;cursor:pointer}
button.sec{background:#334155}button.danger{background:#dc2626}#msg{margin-top:12px;font-size:.9rem;color:var(--ok)}
</style></head><body><div class="wrap">
<header><div><h1>{NODE_TITLE}</h1><div class="sub">RAM Disk (tmpfs) • RFC 8806 Prefill • DNSSEC Enabled</div></div>
<div class="rh"><span class="badge" id="st">● LIVE (Auto 3s)</span><a class="logout" href="logout">Logout</a></div></header>
<div class="bar"><div class="pill" id="pk">kresd@1: <b>-</b></div><div class="pill" id="pg">cache-gc: <b>-</b></div><div class="pill" id="pw">warm-timer: <b>-</b></div>
<div class="pill">Protocol: <b style="color:var(--accent)" id="pr">-</b></div></div>
<div class="grid">
<div class="card"><div class="lbl">Total Queries</div><div class="val" id="tot">-</div><div class="sub">NOERROR: <span id="no">-</span> | NXDOMAIN: <span id="nx">-</span></div></div>
<div class="card"><div class="lbl">Cache Hit Ratio</div><div class="val" style="color:var(--ok)" id="hit">-</div><div class="sub">Cached: <span id="cac">-</span> queries</div></div>
<div class="card"><div class="lbl">Fast Internal (&le; 10 ms)</div><div class="val" style="color:var(--ok)" id="fp">-</div><div class="sub">&le;1ms: <span id="a1">-</span> | 1–10ms: <span id="a10">-</span> | &gt;10ms: <span id="as">-</span></div></div>
<div class="card"><div class="lbl">Cached DNS Records</div><div class="val" id="ent">-</div><div class="sub">LMDB Usage: <span id="usg">-</span>% of 650 MB</div></div>
<div class="card"><div class="lbl">DNSSEC Validated (AD)</div><div class="val" id="ad">-</div><div class="sub">SERVFAIL: <span id="sf" style="color:var(--ok)">-</span></div></div>
<div class="card"><div class="lbl">Latency to {PEER_LABEL}</div><div class="val" id="rtt">-</div><div class="sub">{PEER_IP} ({PEER_DESC})</div></div>
<div class="card"><div class="lbl">tmpfs RAM Disk</div><div class="val" id="tmp">-</div><div class="sub"><span id="tmb">-</span> MB allocated</div></div>
<div class="card"><div class="lbl">System Load &amp; RAM</div><div class="val" style="font-size:1.35rem" id="ram">-</div><div class="sub">Load: <span id="ld">-</span> • Up: <span id="up">-</span></div></div>
</div>
<div class="act"><button onclick="warm()">Warm Cache (Top 15k)</button><button class="sec" onclick="ref()">Refresh Now</button><button class="danger" onclick="fls()">Flush Cache</button><button class="sec" onclick="openSettings()">Settings</button></div>
<div id="msg"></div></div><script>
const sp=(i,l,s)=>{const e=document.getElementById(i);e.innerHTML=l+': <b>'+s+'</b>';e.className=s==='active'?'pill':'pill down'};
async function ref(){try{const r=await fetch('api/stats');if(r.status===401){location.href='login';return}const d=await r.json();
sp('pk','kresd@1',d.svc['kresd@1.service']);sp('pg','cache-gc',d.svc['kres-cache-gc.service']);sp('pw','warm-timer',d.svc['warm-tranco.timer']);
document.getElementById('pr').textContent='UDP '+d.req_udp.toLocaleString()+' / TCP '+d.req_tcp.toLocaleString();
document.getElementById('tot').textContent=d.total.toLocaleString();document.getElementById('no').textContent=d.noerror.toLocaleString();
document.getElementById('nx').textContent=d.nxdomain.toLocaleString();document.getElementById('hit').textContent=d.hit_ratio+'%';
document.getElementById('cac').textContent=d.cached.toLocaleString();document.getElementById('fp').textContent=d.fast_pct+'%';
document.getElementById('a1').textContent=d.ans_1ms.toLocaleString();document.getElementById('a10').textContent=d.ans_10ms.toLocaleString();
document.getElementById('as').textContent=(d.ans_50ms+d.ans_250ms+d.ans_slow).toLocaleString();
document.getElementById('ent').textContent=d.entries.toLocaleString();document.getElementById('usg').textContent=d.usage_pct;
document.getElementById('ad').textContent=d.ad.toLocaleString();document.getElementById('sf').textContent=d.servfail;
const re=document.getElementById('rtt');if(d.api2_rtt!==null){re.textContent=d.api2_rtt+' ms';re.style.color=d.api2_rtt<30?'var(--ok)':(d.api2_rtt<=60?'var(--warn)':'var(--err)')}else{re.textContent='Timeout';re.style.color='var(--err)'}
document.getElementById('tmp').textContent=d.tmpfs_pct+'%';document.getElementById('tmb').textContent=d.tmpfs_used_mb+' / '+d.tmpfs_total_mb;
document.getElementById('ram').textContent=d.sys.mem_used_mb+' / '+d.sys.mem_total_mb+' MB ('+d.sys.mem_pct+'%)';
document.getElementById('ld').textContent=d.sys.load1+' / '+d.sys.load5;document.getElementById('up').textContent=d.uptime;
}catch(e){document.getElementById('st').textContent='● DISCONNECTED'}}
async function warm(){const m=document.getElementById('msg');m.style.color='var(--ok)';m.textContent='Memulai pemanasan 25.001 domain...';const r=await fetch('api/warm',{method:'POST'});const d=await r.json();m.textContent=d.status}
async function fls(){if(!confirm('Kosongkan seluruh cache DNS di RAM?'))return;const m=document.getElementById('msg');const r=await fetch('api/flush',{method:'POST'});const d=await r.json();m.style.color=d.ok?'var(--ok)':'var(--err)';m.textContent=d.status;ref()}
ref();setInterval(ref,3000);
function switchTab(t){document.getElementById('tabNode').style.display=t==='node'?'block':'none';document.getElementById('tabNodeBtn').className=t==='node'?'':'sec';
  document.getElementById('tabForm').style.display=t==='form'?'block':'none';
  document.getElementById('tabRaw').style.display=t==='raw'?'block':'none';
  document.getElementById('tabFormBtn').className=t==='form'?'':'sec';
  document.getElementById('tabRawBtn').className=t==='raw'?'':'sec';
}
async function openSettings(){
  const st=document.getElementById('cfgStatus');
  st.textContent='Loading configuration...';
  document.getElementById('cfgModal').style.display='flex';
  const r=await fetch('api/config');
  if(r.status===401){location.href='login';return;}
  const d=await r.json();
  document.getElementById('cfgCache').value=d.cache_mb;
  document.getElementById('cfgTimeout').value=d.ns_tout;
  document.getElementById('cfgMinTtl').value=d.min_ttl;
  document.getElementById('cfgMaxTtl').value=d.max_ttl;
  document.getElementById('cfgIpv6').checked=d.ipv6;
  document.getElementById('cfgRaw').value=d.raw;document.getElementById('cfgNodeTitle').value=d.node_title||'';document.getElementById('cfgPeerLabel').value=d.peer_label||'';document.getElementById('cfgPeerIp').value=d.peer_ip||'';document.getElementById('cfgPeerDesc').value=d.peer_desc||'';document.getElementById('cfgTmpfsMb').value=d.tmpfs_mb||1024;
  st.textContent='';
}
function closeSettings(){document.getElementById('cfgModal').style.display='none';}
async function saveConfig(mode){
  const st=document.getElementById('cfgStatus');
  st.style.color='#d29922';
  st.textContent='Validating syntax & restarting kresd@1...';
  const payload=mode==='form'?{
    mode:'form',
    cache_mb:parseInt(document.getElementById('cfgCache').value,10),
    ns_tout:parseInt(document.getElementById('cfgTimeout').value,10),
    min_ttl:parseInt(document.getElementById('cfgMinTtl').value,10),
    max_ttl:parseInt(document.getElementById('cfgMaxTtl').value,10),
    ipv6:document.getElementById('cfgIpv6').checked
  }:mode==='node'?{mode:'node',node_title:document.getElementById('cfgNodeTitle').value,peer_label:document.getElementById('cfgPeerLabel').value,peer_ip:document.getElementById('cfgPeerIp').value,peer_desc:document.getElementById('cfgPeerDesc').value,tmpfs_mb:parseInt(document.getElementById('cfgTmpfsMb').value,10)}:{mode:'raw',raw:document.getElementById('cfgRaw').value};
  const r=await fetch('api/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
  const d=await r.json();
  st.style.color=d.ok?'#3fb950':'#f85149';
  st.textContent=d.status;
  if(d.ok){if(d.raw)document.getElementById('cfgRaw').value=d.raw;document.getElementById('cfgNodeTitle').value=d.node_title||'';document.getElementById('cfgPeerLabel').value=d.peer_label||'';document.getElementById('cfgPeerIp').value=d.peer_ip||'';document.getElementById('cfgPeerDesc').value=d.peer_desc||'';document.getElementById('cfgTmpfsMb').value=d.tmpfs_mb||1024;ref();}
}
</script>
<div id="cfgModal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.75);z-index:999;align-items:center;justify-content:center;padding:16px">
  <div style="background:#161b22;border:1px solid #30363d;border-radius:12px;max-width:680px;width:100%;padding:20px;color:#e6edf3;box-shadow:0 12px 32px rgba(0,0,0,.6)">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px">
      <h3 style="margin:0;font-size:17px">Knot Resolver Settings</h3>
      <button class="sec" onclick="closeSettings()" style="padding:4px 10px">✕</button>
    </div>
    <div style="display:flex;gap:8px;margin-bottom:14px;border-bottom:1px solid #30363d;padding-bottom:10px">
      <button id="tabFormBtn" onclick="switchTab('form')" style="padding:6px 12px">Core Parameters</button>
      <button id="tabNodeBtn" class="sec" onclick="switchTab('node')" style="padding:6px 12px">Node &amp; Peer</button>
      <button id="tabRawBtn" class="sec" onclick="switchTab('raw')" style="padding:6px 12px">Raw Lua Editor</button>
    </div>
    <div id="tabForm">
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:14px">
        <div>
          <label style="display:block;font-size:12px;color:#8b949e;margin-bottom:4px">Cache Size LMDB (MB)</label>
          <input id="cfgCache" type="number" min="64" max="4096" style="width:100%;box-sizing:border-box;padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3">
        </div>
        <div>
          <label style="display:block;font-size:12px;color:#8b949e;margin-bottom:4px">Upstream NS Timeout (ms)</label>
          <input id="cfgTimeout" type="number" min="200" max="10000" style="width:100%;box-sizing:border-box;padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3">
        </div>
        <div>
          <label style="display:block;font-size:12px;color:#8b949e;margin-bottom:4px">Min TTL (sec)</label>
          <input id="cfgMinTtl" type="number" min="0" max="86400" style="width:100%;box-sizing:border-box;padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3">
        </div>
        <div>
          <label style="display:block;font-size:12px;color:#8b949e;margin-bottom:4px">Max TTL (sec)</label>
          <input id="cfgMaxTtl" type="number" min="60" max="604800" style="width:100%;box-sizing:border-box;padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3">
        </div>
      </div>
      <div style="margin-bottom:14px">
        <label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer">
          <input id="cfgIpv6" type="checkbox"> Enable Outbound IPv6 Resolution (net.ipv6)
        </label>
      </div>
      <div style="display:flex;justify-content:flex-end;gap:8px">
        <button class="sec" onclick="closeSettings()">Cancel</button>
        <button onclick="saveConfig('form')">Save & Restart kresd@1</button>
      </div>
    </div>
    
    <div id="tabNode" style="display:none">
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:14px">
        <div style="grid-column:1 / -1">
          <label style="display:block;font-size:12px;color:#8b949e;margin-bottom:4px">Dashboard Node Title</label>
          <input id="cfgNodeTitle" type="text" placeholder="Knot Resolver (kresd@1) — My VPS" style="width:100%;box-sizing:border-box;padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3">
        </div>
        <div>
          <label style="display:block;font-size:12px;color:#8b949e;margin-bottom:4px">Peer Monitoring Label</label>
          <input id="cfgPeerLabel" type="text" placeholder="Upstream Peer" style="width:100%;box-sizing:border-box;padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3">
        </div>
        <div>
          <label style="display:block;font-size:12px;color:#8b949e;margin-bottom:4px">Peer Ping Target IP</label>
          <input id="cfgPeerIp" type="text" placeholder="1.1.1.1" style="width:100%;box-sizing:border-box;padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3">
        </div>
        <div>
          <label style="display:block;font-size:12px;color:#8b949e;margin-bottom:4px">Peer Location Description</label>
          <input id="cfgPeerDesc" type="text" placeholder="ICMP Latency Check" style="width:100%;box-sizing:border-box;padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3">
        </div>
        <div>
          <label style="display:block;font-size:12px;color:#8b949e;margin-bottom:4px">tmpfs Allocation Size (MB)</label>
          <input id="cfgTmpfsMb" type="number" min="128" max="65536" style="width:100%;box-sizing:border-box;padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3">
        </div>
      </div>
      <div style="display:flex;justify-content:flex-end;gap:8px">
        <button class="sec" onclick="closeSettings()">Cancel</button>
        <button onclick="saveConfig('node')">Save Node Settings</button>
      </div>
    </div>

    <div id="tabRaw" style="display:none">
      <textarea id="cfgRaw" rows="15" spellcheck="false" style="width:100%;box-sizing:border-box;padding:10px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#79c0ff;font-family:monospace;font-size:12px;line-height:1.45;margin-bottom:12px"></textarea>
      <div style="display:flex;justify-content:flex-end;gap:8px">
        <button class="sec" onclick="closeSettings()">Cancel</button>
        <button onclick="saveConfig('raw')">Save Raw & Restart</button>
      </div>
    </div>
    <div id="cfgStatus" style="margin-top:10px;font-size:13px"></div>
  </div>
</div>
</body></html>"""

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def send_b(self, code, ct, data, hdrs=None):
        self.send_response(code); self.send_header("Content-Type", ct); self.send_header("Content-Length", str(len(data))); self.send_header("Connection", "close")
        for k, v in (hdrs or []): self.send_header(k, v)
        self.end_headers(); self.wfile.write(data); self.close_connection = True
    def redir(self, loc, ck=None):
        self.send_response(302); self.send_header("Location", loc); self.send_header("Content-Length", "0"); self.send_header("Connection", "close")
        if ck: self.send_header("Set-Cookie", ck)
        self.end_headers(); self.close_connection = True
    def auth(self):
        c = http.cookies.SimpleCookie(); c.load(self.headers.get("Cookie", ""))
        return verify_token(c["knot_session"].value) if "knot_session" in c else False
    def do_GET(self):
        if self.path.endswith("/logout"): return self.redir("login", "knot_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
        if self.path.endswith("/login"):
            return self.redir("./") if self.auth() else self.send_b(200, "text/html; charset=utf-8", LOGIN_PAGE.replace("{NODE_TITLE}", load_node_cfg()["node_title"]).replace("{ERR}", "").encode())
        if not self.auth():
            return self.send_b(401, "application/json", b'{"error":"unauthorized"}') if "api/" in self.path else self.redir("login")
        if self.path.endswith("api/config"):
            import re
            with open("/etc/knot-resolver/kresd.conf", "r", encoding="utf-8") as cf:
                raw = cf.read()
            def grab(pat, default):
                m = re.search(pat, raw)
                return int(m.group(1)) if m else default
            ipv6_m = re.search(r"net\.ipv6\s*=\s*(true|false)", raw)
            data = {
                "cache_mb": grab(r"cache\.size\s*=\s*(\d+)\s*\*\s*MB", 650),
                "min_ttl": grab(r"cache\.min_ttl\((\d+)\)", 900),
                "max_ttl": grab(r"cache\.max_ttl\((\d+)\)", 86400),
                "ns_tout": grab(r"cache\.ns_tout\((\d+)\)", 1200),
                "ipv6": (ipv6_m.group(1) == "true") if ipv6_m else False,
                "raw": raw,
                **load_node_cfg(),
            }
            return self.send_b(200, "application/json", json.dumps(data).encode())
        if self.path.endswith("api/stats"): return self.send_b(200, "application/json", json.dumps(parse_metrics()).encode())
        self.send_b(200, "text/html; charset=utf-8", (lambda c: DASH_PAGE.replace('{NODE_TITLE}', c['node_title']).replace('{PEER_LABEL}', c['peer_label']).replace('{PEER_IP}', c['peer_ip']).replace('{PEER_DESC}', c['peer_desc']).replace('{TMPFS_MAX_MB}', str(c['tmpfs_mb'])).encode())(load_node_cfg()))
    def do_POST(self):
        if self.path.endswith("/login"):
            p = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="ignore"))
            if hmac.compare_digest(p.get("username", [""])[0], AUTH_USER) and hmac.compare_digest(p.get("password", [""])[0], AUTH_PASS):
                return self.redir("./", f"knot_session={make_token(AUTH_USER)}; Path=/; Max-Age={SESSION_TTL}; HttpOnly; SameSite=Lax")
            return self.send_b(200, "text/html; charset=utf-8", LOGIN_PAGE.replace("{NODE_TITLE}", load_node_cfg()["node_title"]).replace("{ERR}", '<div class="err">Invalid username or password.</div>').encode())
        if self.auth() and self.path.endswith("api/config"):
            import re, shutil
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            conf_path = "/etc/knot-resolver/kresd.conf"
            bak_path = "/etc/knot-resolver/kresd.conf.bak"
            shutil.copy2(conf_path, bak_path)
            with open(conf_path, "r", encoding="utf-8") as cf:
                raw = cf.read()
            if body.get("mode") == "node":
                save_node_cfg(body)
                return self.send_b(200, "application/json", json.dumps({"ok": True, "reload": True, "status": "Node identity & peer target saved!"}).encode())
            if body.get("mode") == "form":
                c_mb = max(64, min(int(body['cache_mb']), load_node_cfg()['tmpfs_mb']))
                raw = re.sub(r"cache\.size\s*=\s*\d+\s*\*\s*MB", f"cache.size = {c_mb} * MB", raw)
                raw = re.sub(r"cache\.min_ttl\(\d+\)", f"cache.min_ttl({int(body['min_ttl'])})", raw)
                raw = re.sub(r"cache\.max_ttl\(\d+\)", f"cache.max_ttl({int(body['max_ttl'])})", raw)
                raw = re.sub(r"cache\.ns_tout\(\d+\)", f"cache.ns_tout({int(body['ns_tout'])})", raw)
                v6 = "true" if body.get("ipv6") else "false"
                raw = re.sub(r"net\.ipv6\s*=\s*(true|false)", f"net.ipv6 = {v6}", raw)
            else:
                raw = body.get("raw", raw)
            with open(conf_path, "w", encoding="utf-8") as cf:
                cf.write(raw)
            res = subprocess.run(["systemctl", "restart", "kresd@1.service"], capture_output=True, text=True)
            chk = subprocess.run(["systemctl", "is-active", "kresd@1.service"], capture_output=True, text=True)
            if res.returncode != 0 or chk.stdout.strip() != "active":
                shutil.copy2(bak_path, conf_path)
                subprocess.run(["systemctl", "restart", "kresd@1.service"])
                msg = "Failed to load new config (invalid Lua syntax). Rolled back to backup!"
                return self.send_b(200, "application/json", json.dumps({"ok": False, "status": msg}).encode())
            msg = "Configuration saved & kresd@1 restarted!"
            return self.send_b(200, "application/json", json.dumps({"ok": True, "status": msg, "raw": raw}).encode())
        if not self.auth(): return self.send_b(401, "application/json", b'{"error":"unauthorized"}')
        if self.path.endswith("api/warm"):
            subprocess.Popen(["/usr/local/bin/warm-tranco.sh"])
            return self.send_b(200, "application/json", b'{"status":"Proses warm-tranco.sh berjalan di latar belakang!"}')
        if self.path.endswith("api/flush"):
            out = query_kresd("cache.clear()"); ok = not out.startswith("ERROR:")
            return self.send_b(200, "application/json", json.dumps({"ok": ok, "status": "Cache DNS dikosongkan!" if ok else out}).encode())
    def log_message(self, *a): return

if __name__ == "__main__":
    ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), Handler).serve_forever()
