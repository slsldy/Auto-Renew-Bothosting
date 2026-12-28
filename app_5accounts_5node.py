#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os, re, sys, time, random, requests, subprocess,ctypes, json, base64, zipfile, io, urllib.parse, socket
from seleniumbase import SB

# 环境变量配置(可以直接私库在双引号里填写)
EMAIL         = os.environ.get("EMAIL") or ""           # 邮箱必填，登录和通知使用
PASSWORD      = os.environ.get("PASSWORD") or ""        # 主用密码登录方式, 失败时才使用,必须填写
TG_CHAT_ID    = os.environ.get("TG_CHAT_ID") or ""      # TG chat id,不填写不通知，需和bot token一起填写生效
TG_BOT_TOKEN  = os.environ.get("TG_BOT_TOKEN") or ""    # TG bot token 

BASE_URL = "https://bot-hosting.net"

# 多账号: 返回 (序号, 邮箱, 密码)。序号必须保留, 这样 EMAIL_3 永远配 NODE_LINK_3,
# 中间某个账号没填也不会让后面的账号错位去用别人的节点。
def mask_email(e):
    if "@" in e:
        n,d=e.split("@",1); return (n[:2]+"****"+n[-2:] if len(n)>4 else n[:1]+"****")+"@"+d
    return "****"

def load_accounts():
    raw = os.environ.get("ACCOUNTS", "").strip()
    accounts = []
    if raw:
        for line in raw.replace(";", "\n").splitlines():
            line = line.strip()
            if not line:
                continue
            if "," in line:
                e, pw = line.split(",", 1)
            elif ":" in line:
                e, pw = line.split(":", 1)
            else:
                continue
            accounts.append((len(accounts) + 1, e.strip(), pw.strip()))
    if not accounts:
        for i in range(1, 6):
            e = os.environ.get(f"EMAIL_{i}", "").strip()
            pw = os.environ.get(f"PASSWORD_{i}", "").strip()
            if e and pw:
                accounts.append((i, e, pw))
            elif e or pw:
                print(f"⚠️ 账号{i}的 EMAIL_{i}/PASSWORD_{i} 只填了一个, 跳过这个账号")
    if not accounts and EMAIL and PASSWORD:
        accounts = [(1, EMAIL, PASSWORD)]
    return accounts[:5]


# ---------- vmess/vless/trojan/ss 节点链接 -> 本地 socks5 (xray) ----------
def _ensure_xray():
    exe = os.path.join(os.getcwd(), "xray")
    if os.path.exists(exe):
        return exe
    url = "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip"
    print("⬇️ 下载 xray 内核...")
    r = requests.get(url, timeout=120); r.raise_for_status(); data = r.content
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        member = next((m for m in z.namelist() if os.path.basename(m)=="xray"), None)
        if not member: raise RuntimeError("xray 压缩包里没有 xray 程序")
        with z.open(member) as src, open(exe,"wb") as dst: dst.write(src.read())
    os.chmod(exe, 0o755)
    return exe

def _stream_settings(network, security, sni, host, path, q):
    network = (network or "tcp").lower()
    if network == "h2":
        network = "http"
    stream = {"network": network}
    if security in ("tls", "reality"):
        stream["security"] = security
        key = "tlsSettings" if security == "tls" else "realitySettings"
        stream[key] = {"serverName": sni or host or ""}
        if q.get("fp"):
            stream[key]["fingerprint"] = q["fp"]
        if security == "tls" and q.get("alpn"):
            stream[key]["alpn"] = [a for a in q["alpn"].split(",") if a]
        if security == "reality":
            stream[key].update({"publicKey": q.get("pbk", ""), "shortId": q.get("sid", ""),
                                "spiderX": q.get("spx", "/")})
            if not stream[key].get("fingerprint"):
                stream[key]["fingerprint"] = "chrome"
    if network == "ws":
        stream["wsSettings"] = {"path": path or "/", "headers": {"Host": host or sni or ""}}
    elif network == "grpc":
        stream["grpcSettings"] = {"serviceName": (q.get("serviceName") or path or "").lstrip("/"),
                                  "multiMode": q.get("mode") == "multi"}
    elif network == "http":
        stream["httpSettings"] = {"path": path or "/",
                                  "host": [h for h in (host or "").split(",") if h]}
    elif network in ("xhttp", "splithttp"):
        stream["network"] = "xhttp"
        stream["xhttpSettings"] = {"path": path or "/", "host": host or sni or "",
                                   "mode": q.get("mode", "auto")}
    elif network == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": path or "/", "host": host or sni or ""}
    return stream

def _outbound_from_link(link):
    # Secret 里粘贴时可能带换行/空格, 链接本身不含空白, 全部去掉
    link = "".join(link.split())
    if link.startswith("vmess://"):
        raw = link[8:].split("#", 1)[0]
        raw += "=" * (-len(raw) % 4)
        cfg = json.loads(base64.b64decode(raw))
        q = {}
        stream = _stream_settings(cfg.get("net", "tcp"),
                                  "tls" if cfg.get("tls") == "tls" else "",
                                  cfg.get("sni") or cfg.get("host") or cfg.get("add"),
                                  cfg.get("host", ""), cfg.get("path", "/"), q)
        return {"protocol": "vmess", "settings": {"vnext": [{"address": cfg["add"], "port": int(cfg["port"]),
                "users": [{"id": cfg["id"], "alterId": int(cfg.get("aid", 0)), "security": cfg.get("scy", "auto")}]}]},
                "streamSettings": stream}
    u = urllib.parse.urlparse(link)
    q = dict(urllib.parse.parse_qsl(u.query))
    stream = _stream_settings(q.get("type", "tcp"), q.get("security", ""),
                              q.get("sni") or u.hostname, q.get("host", ""),
                              q.get("path", "/"), q)
    if u.scheme == "vless":
        user = {"id": urllib.parse.unquote(u.username or ""),
                "encryption": q.get("encryption", "none")}
        if q.get("flow"):
            user["flow"] = q["flow"]
        return {"protocol": "vless", "settings": {"vnext": [{"address": u.hostname, "port": u.port,
                "users": [user]}]}, "streamSettings": stream}
    if u.scheme == "trojan":
        if "security" not in stream:
            stream = _stream_settings(q.get("type", "tcp"), "tls",
                                      q.get("sni") or u.hostname, q.get("host", ""),
                                      q.get("path", "/"), q)
        return {"protocol": "trojan", "settings": {"servers": [{"address": u.hostname, "port": u.port,
                "password": urllib.parse.unquote(u.username or "")}]}, "streamSettings": stream}
    if u.scheme == "ss":
        userinfo = urllib.parse.unquote(u.username or "")
        if ":" not in userinfo:
            pad = userinfo + "=" * (-len(userinfo) % 4)
            userinfo = base64.urlsafe_b64decode(pad).decode()
        method, password = userinfo.split(":", 1)
        return {"protocol": "shadowsocks", "settings": {"servers": [{"address": u.hostname, "port": u.port,
                "method": method, "password": password}]}}
    raise ValueError(f"不支持的节点链接类型: {link[:12]}")

def start_node_proxy(index, link):
    """把 NODE_LINK_index 转成本地 socks5, 返回 (proxy_url, 进程)。
    xray 起不来就直接报错, 不让浏览器对着一个死代理白跑。"""
    port = 10800 + index
    config = {"log": {"loglevel": "warning"},
              "inbounds": [{"port": port, "listen": "127.0.0.1", "protocol": "socks",
                            "settings": {"udp": True}}],
              "outbounds": [_outbound_from_link(link)]}
    cfg_path = os.path.join(os.getcwd(), f"xray_{index}.json")
    with open(cfg_path, "w") as f:
        json.dump(config, f)
    log_path = os.path.join(os.getcwd(), f"xray_{index}.log")
    log = open(log_path, "w+")
    proc = subprocess.Popen([_ensure_xray(), "run", "-c", cfg_path],
                            stdout=log, stderr=log)
    for _ in range(30):
        if proc.poll() is not None:
            log.seek(0)
            tail = log.read().strip().splitlines()[-3:]
            log.close()
            raise RuntimeError("xray 启动失败: " + " | ".join(tail)[:300])
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                log.close()
                return f"socks5://127.0.0.1:{port}", proc
        except OSError:
            time.sleep(0.5)
    proc.terminate()
    log.close()
    raise RuntimeError(f"xray 本地端口 {port} 15 秒没起来, 节点链接可能填错")

# 发送tg通知
def send_telegram_message(message: str):
    if not TG_BOT_TOKEN or not TG_CHAT_ID:
        print("⚠️ Telegram 未配置，跳过通知")
        return
    url = f"https://api.telegram.org/bot{TG_BOT_TOKEN}/sendMessage"
    try:
        requests.post(url, json={"chat_id": TG_CHAT_ID, "text": message}, timeout=10)
        print("✅ Telegram 通知已发送")
    except Exception as e:
        print(f"❌ Telegram 发送失败: {e}")

# 通知格式
def format_notification(status: str, extra: str = "", error: str = "", expiry_date: str = "") -> str:
    local_time = time.gmtime(time.time() + 8 * 3600)
    now = time.strftime("%Y-%m-%d %H:%M:%S", local_time)
    if '@' in EMAIL:
        name, domain = EMAIL.split('@', 1)
        if len(name) > 4:
            masked_email = f"{name[:2]}****{name[-2:]}@{domain}"
        else:
            masked_email = f"{name}@{domain}"
    else:
        masked_email = EMAIL[:2] + '****' 
    
    lines = [
        "🇫🇮 Bot-hosting 续期通知",
        "",
        f"{status}",
        f"👤 登录账户: {masked_email}",
    ]
    if expiry_date:
        lines.append(f"📅 到期时间: {expiry_date}")
    if extra:
        lines.append(extra)
    if error:
        lines.append(f"⚠️ 错误信息: {error}")
    lines.append(f"⏱️ 登录时间: {now}")
    return "\n".join(lines)

# ---------- 基础工具 ----------
def js(sb, script, default=None, errors=None):
    try:
        result = sb.execute_script(script)
        return default if result is None else result
    except Exception as e:
        if errors is not None:
            errors.append(f"execute_script: {type(e).__name__}: {e}")
        try:
            result = sb.cdp.evaluate("(function(){ " + script + " })()")
            return default if result is None else result
        except Exception as e2:
            if errors is not None:
                errors.append(f"cdp.evaluate: {type(e2).__name__}: {e2}")
            return default

# Turnstile 定位失败时的现场诊断快照
def diag_turnstile_dom(sb, errors=None):
    snap = js(sb, """
        var out = [];
        var ifr = document.querySelectorAll('iframe');
        out.push('top-doc iframes: ' + ifr.length);
        for (var i = 0; i < ifr.length; i++) {
            var r = ifr[i].getBoundingClientRect();
            out.push('iframe w=' + Math.round(r.width) + ' h=' + Math.round(r.height) + ' src=' + (ifr[i].src || '').slice(0, 90));
        }
        var ts = document.querySelectorAll('[class*="turnstile"], [id*="turnstile"], input[name="cf-turnstile-response"]');
        out.push('turnstile-ish elements: ' + ts.length);
        for (var j = 0; j < ts.length; j++) {
            var rr = ts[j].getBoundingClientRect();
            var cls = (typeof ts[j].className === 'string') ? ts[j].className : (ts[j].getAttribute('class') || '');
            out.push(' - ' + ts[j].tagName + ' class=' + cls + ' w=' + Math.round(rr.width) + ' h=' + Math.round(rr.height));
        }
        out.push('window.turnstile=' + (typeof window.turnstile) + ' readyState=' + document.readyState);
        return out.join('\\n');
    """, "")
    for line in str(snap).splitlines():
        print("   [diag] " + line)
    if errors:
        for err in errors:
            print("   [diag][exec-error] " + str(err)[:200])

#  页面注入脚本
# Turnstile token（官方 JS 接口 或 表单隐藏域），未通过时为空串
TURNSTILE_TOKEN_JS = """
try { if (window.turnstile && window.turnstile.getResponse) {
        var t = window.turnstile.getResponse(); if (t) return t; } } catch (e) {}
var el = document.querySelector('input[name="cf-turnstile-response"]');
return el ? (el.value || '') : '';
"""

TURNSTILE_EXISTS_JS = """
return document.querySelector(
    'input[name="cf-turnstile-response"], iframe[src*="challenges.cloudflare.com"], .cf-turnstile'
) !== null;
"""
TS_COORDS_JS = """
function findWidget(root) {
    var els = root.querySelectorAll(
        'iframe[src*="challenges.cloudflare.com"], .cf-turnstile, [id*="cf-chl"]');
    for (var i = 0; i < els.length; i++) {
        var r = els[i].getBoundingClientRect();
        if (r.width > 50 && r.height > 20) return els[i];
    }
    var all = root.querySelectorAll('*');
    for (var j = 0; j < all.length; j++) {
        if (all[j].shadowRoot) {
            var f = findWidget(all[j].shadowRoot);
            if (f) return f;
        }
    }
    return null;
}
function boxFromTokenInput() {
    var el = document.querySelector('input[name="cf-turnstile-response"]');
    var cur = el ? el.parentElement : null;
    for (var k = 0; k < 6 && cur; k++) {
        var r = cur.getBoundingClientRect();
        if (r.width > 100 && r.width < 600 && r.height > 30 && r.height < 140) return cur;
        cur = cur.parentElement;
    }
    return null;
}
var hit = findWidget(document) || boxFromTokenInput();
if (!hit) return null;
var hr = hit.getBoundingClientRect();
return {cx: Math.round(hr.x + 30), cy: Math.round(hr.y + hr.height / 2)};
"""

# Turnstile 脚本异步渲染，轮询等待组件出现
def wait_turnstile_present(sb, timeout=12):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if js(sb, TURNSTILE_EXISTS_JS, False):
            return True
        time.sleep(1)
    return False

def _activate_window():
    if os.name == "nt":
        return

    for cls in ["chrome", "chromium", "Chromium", "Chrome", "google-chrome"]:
        try:
            r = subprocess.run(["xdotool", "search", "--onlyvisible", "--class", cls], capture_output=True, text=True, timeout=3)
            wids = [w for w in r.stdout.strip().split("\n") if w.strip()]
            if wids:
                subprocess.run(["xdotool", "windowactivate", "--sync", wids[0]], timeout=3, stderr=subprocess.DEVNULL)
                time.sleep(0.2)
                return
        except Exception:
            pass
    try:
        subprocess.run(["xdotool", "getactivewindow", "windowactivate"], timeout=3, stderr=subprocess.DEVNULL)
    except Exception:
        pass

def _windows_mouse_click(x: int, y: int):
    try:
        user32 = ctypes.windll.user32
        user32.SetCursorPos(int(x), int(y))
        time.sleep(0.08)
        user32.mouse_event(0x0002, 0, 0, 0, 0)
        time.sleep(0.03)
        user32.mouse_event(0x0004, 0, 0, 0, 0)
    except Exception:
        pass

def _xdotool_click(x: int, y: int):
    if os.name == "nt":
        _windows_mouse_click(x, y)
        return

    _activate_window()
    try:
        subprocess.run(["xdotool", "mousemove", "--sync", str(x), str(y)], timeout=3, stderr=subprocess.DEVNULL)
        time.sleep(0.15)
        subprocess.run(["xdotool", "click", "1"], timeout=2, stderr=subprocess.DEVNULL)
    except Exception:
        os.system(f"xdotool mousemove {x} {y} click 1 2>/dev/null")

def turnstile_token(sb) -> str:
    token = js(sb, TURNSTILE_TOKEN_JS, "")
    return token if isinstance(token, str) else ""

def _click_turnstile(sb, locate_timeout=10) -> bool:
    coords = None
    errors = []
    deadline = time.time() + locate_timeout
    while time.time() < deadline:
        coords = js(sb, TS_COORDS_JS, None, errors)
        if coords:
            break
        time.sleep(1)
    if not coords:
        print("⚠️ 无法定位 Turnstile 坐标, 打印现场诊断:")
        diag_turnstile_dom(sb, errors)
        return False

    try:
        wi = js(sb, "return '' + (window.screenX || 0) + '|' + (window.screenY || 0) + '|' +"
                    " window.outerHeight + '|' + window.innerHeight;", "")
        parts = str(wi).split("|")
        sx, sy = int(parts[0] or 0), int(parts[1] or 0)
        bar = int(parts[2] or 800) - int(parts[3] or 768)
        ax = int(coords["cx"]) + sx
        ay = int(coords["cy"]) + sy + bar
        print(f"🖱️ 底层点击 Turnstile ({ax}, {ay})")
        _xdotool_click(ax, ay)
        time.sleep(3)
        return True
    except Exception as e:
        print(f"⚠️ 底层点击失败: {e}")
        return False

def click_turnstile(sb) -> bool:
    for name in ("uc_gui_click_captcha", "uc_gui_handle_captcha"):
        fn = getattr(sb, name, None)
        if fn:
            try:
                print(f"🖱️ 官方方法 {name} 点击 Turnstile")
                fn(); time.sleep(4)
                if turnstile_token(sb): return True
                if not js(sb, TURNSTILE_EXISTS_JS, False):
                    print("✅ Turnstile 组件已消失, 按已通过处理, 提交后以账单页为准")
                    return True
                break
            except Exception as e:
                print(f"⚠️ {name} 失败: {type(e).__name__}: {str(e)[:120]}")
    if _click_turnstile(sb):
        return True
    coords = js(sb, TS_COORDS_JS)
    if coords:
        try:
            if hasattr(sb, "cdp") and hasattr(sb.cdp, "gui_click_x_y"):
                print(f"🖱️ 坐标点击 Turnstile ({coords['cx']},{coords['cy']})")
                sb.cdp.gui_click_x_y(int(coords["cx"]), int(coords["cy"]))
                return True
        except Exception as e:
            print(f"⚠️ 坐标点击失败: {e}")
    try:
        if hasattr(sb, "cdp") and hasattr(sb.cdp, "click_captcha"):
            print("🖱️ 兜底调用cdp点击 ...")
            sb.cdp.click_captcha()
            return True
        print("⚠️ 当前 SeleniumBase 版本无 sb.cdp.click_captcha")
    except Exception as e:
        print(f"⚠️ click_captcha 出错: {e}")
    return False

def solve_turnstile(sb, timeout=90, tag="Turnstile", first_wait=8) -> bool:
    if turnstile_token(sb):
        return True

    deadline = time.time() + timeout
    next_click = time.time() + first_wait
    clicks = 0
    while time.time() < deadline:
        if turnstile_token(sb):
            print(f"✅ {tag}已通过(已获取 token)")
            return True
        if time.time() >= next_click:
            clicks += 1
            print(f"🖱️ 第 {clicks} 次点击 Turnstile 验证框...")
            click_turnstile(sb)
            if turnstile_token(sb) or not js(sb, TURNSTILE_EXISTS_JS, False):
                print(f"✅ {tag}已通过(组件消失或已获取 token)")
                return True
            next_click = time.time() + 10 + random.uniform(0, 3)
        time.sleep(2)
    ok = bool(turnstile_token(sb))
    print(f"{'✅' if ok else '❌'} {tag}{'已通过' if ok else '未通过'}")
    return ok

def handle_turnstile(sb) -> bool:
    print("🛡️ 处理 Turnstile 验证...")
    return solve_turnstile(sb, timeout=90, tag="Turnstile", first_wait=8)
    
# 获取当前出口ip
def get_current_ip(proxy_server: str = "") -> str:
    proxies = None
    if proxy_server:
        p = proxy_server.replace("socks5://", "socks5h://", 1)
        proxies = {"http": p, "https": p}
    response = requests.get("https://api.ip.sb/ip", proxies=proxies, timeout=15)
    response.raise_for_status()
    return response.text.strip()

# 时间格式化
def format_countdown(countdown_str: str) -> str:
    try:
        h, m, _ = countdown_str.split(':')
        h = int(h)
        m = int(m)
        if h > 0:
            return f"{h}h{m}min"
        else:
            return f"{m}min"
    except:
        return countdown_str

# 归一化日期为 YYYY/MM/DD
def normalize_date(date_str: str) -> str:
    parts = date_str.split('/')
    if len(parts) == 3:
        if len(parts[2]) == 4:   # MM/DD/YYYY
            return f"{parts[2]}/{int(parts[0]):02d}/{int(parts[1]):02d}"
        if len(parts[0]) == 4:   # YYYY/MM/DD
            return f"{parts[0]}/{int(parts[1]):02d}/{int(parts[2]):02d}"
    return date_str

DATE_RE = r"(\d{4}/\d{1,2}/\d{1,2}|\d{1,2}/\d{1,2}/\d{4})"

# 获取过期日期
DATE_RE = r"(\d{1,2}\s+[A-Za-z]{3,9}\s+\d{4}|\d{1,2}/\d{1,2}/\d{4}|\d{4}-\d{2}-\d{2})"
def extract_expiry_date(page_source: str) -> str:
    patterns = [
        r"[Ee]xpires\s*[:\-]?\s*" + DATE_RE,   # 优先匹配包含 "Expires" 的
        DATE_RE,                                # 兜底匹配
    ]
    
    for pattern in patterns:
        match = re.search(pattern, page_source)
        if match:
            # match.group(1) 现在能准确拿到完整的日期字符串
            return normalize_date(match.group(1))
            
    return None

# 优先从 DOM 的 st-meta 元素提取到期日期 (不依赖页面语言)
def get_expiry_from_dom(sb) -> str:
    for selector in ['span.st-meta', '.st-meta', '[class*="st-meta"]']:
        try:
            if sb.is_element_present(selector):
                match = re.search(DATE_RE, sb.get_text(selector))
                if match:
                    return normalize_date(match.group(1))
        except Exception:
            pass
    return None

# 主流程
def run_one(proxy_server=''):
    print("#" * 25)
    print("   Bot-hosting 自动续期")
    print("#" * 25)

    PROXY_SERVER = (proxy_server or os.environ.get("PROXY_SERVER", "")).strip()
    IS_PROXY = bool(PROXY_SERVER)
    HEADLESS = os.environ.get("HEADLESS", "false").lower() == "true" 

    sb_kwargs = {"uc": True, "test": True, "incognito": True, "xvfb": True, "locale_code": "en-US"}

    if IS_PROXY:
        print(f"🔗 挂载代理: {PROXY_SERVER}")
        sb_kwargs["proxy"] = PROXY_SERVER
    else:
        print("🍭 未使用代理，直连访问")

    with SB(**sb_kwargs) as sb:
        try:
            ip = get_current_ip(PROXY_SERVER if IS_PROXY else "")
            print(f"📍 当前出口IP: {ip}")
        except Exception as e:
            print(f"❌ 获取出口 IP 失败, 代理不通, 这个账号判失败: {e}")
            return False

        login_ok = False

        # 账号密码登录（密码不过期，唯一登录方式；整段兜异常，失败只标记 login_ok=False 走统一失败通知）
        if EMAIL and PASSWORD:
            print("🚀 启动浏览器...")
            try:
                print(f"🌐 访问 {BASE_URL}/login")
                try:
                    sb.uc_open_with_reconnect(f"{BASE_URL}/login", reconnect_time=4)
                except Exception:
                    sb.open(f"{BASE_URL}/login")
                sb.wait_for_ready_state_complete()
                sb.sleep(3)
                sb.click('button[type="submit"]') # 点击 Continue with email 按钮
                sb.sleep(12)  # 等待页面加载
                print(f"📧 填写邮箱...")
                sb.input('input[type="email"]', EMAIL)
                sb.sleep(1)
                print(f"🔑 填写密码...")
                sb.input('input[type="password"]', PASSWORD)
                sb.sleep(3)

                if wait_turnstile_present(sb):
                    if not handle_turnstile(sb):
                        print("❌ 登录界面的 Turnstile 验证失败，尝试兜底点击...")
                        try:
                            sb.cdp.click_captcha()  # 再次尝试点击 Turnstile 验证
                            sb.sleep(4)
                        except Exception as e:
                            print(f"⚠️ 兜底点击失败: {e}")
                        if not turnstile_token(sb):
                            print("❌ Turnstile 没通过, 不提交登录")
                            send_telegram_message(format_notification("❌ 登录失败", error="Turnstile 验证未通过"))
                            return False
                else:
                    print("ℹ️ 未检测到 Turnstile")
                sb.sleep(1)
                sb.click('button[type="submit"]') # 点击登录按钮
                print("🖱️ 提交登录按钮")
                sb.sleep(6)  # 等待页面加载
                sb.wait_for_ready_state_complete()
                sb.open(f"{BASE_URL}/dash/billings")
                sb.wait_for_ready_state_complete()
                sb.sleep(3)
                current_url = sb.get_current_url()
                current_title = sb.get_title()
                print(f"📝 当前URL: {current_url}, Title: {current_title}")

                if "/dash/billings" in current_url and "/login" not in current_url and "error=" not in current_url:
                    login_ok = True
                    print("✅ Password 登录成功,当前已到达账单页")
                else:
                    print(f"❌ Password 登录后仍未到达账单页，当前URL: {current_url}")
            except Exception as e:
                    print(f"❌ Password 登录过程异常: {type(e).__name__}: {str(e)[:150]}")

        if not login_ok:
            send_telegram_message(format_notification("❌ 登录失败", error="Password 登录失败"))
            return False

        # 提取当前到期日期
        sb.sleep(3)
        try:
            page_source = sb.get_page_text() + "\n" + sb.get_page_source()
        except Exception:
            page_source = sb.get_page_source()
        current_expiry = get_expiry_from_dom(sb) or extract_expiry_date(page_source)
        if current_expiry:
            print(f"📅 当前到期日期: {current_expiry}")
        else:
            print("⚠️ 未能提取当前到期日期")

        # 寻找外部续期按钮
        outer_renew_selector = None
        countdown_text = None
        possible_selectors = [
            'type:button("Renew free plan")',
            'button:contains("Renew free plan")',
            '[class*="btn btn-primary btn-sm"]',
        ]

        for selector in possible_selectors:
            try:
                if sb.is_element_visible(selector):
                    button_text = sb.get_text(selector)
                    # "Renew in HH:MM:SS" / "Renewal cooldown HH:MM:SS" 都表示冷却中, 时间为距可续期的剩余时长
                    match = re.search(r"(?:Renew in|Renewal cooldown)\s+(\d{1,2}:\d{2}:\d{2})", button_text, re.I)
                    if match:
                        countdown_text = match.group(1)
                        print(f"⏳ 续期冷却中, 未到续期时间: '{button_text}'")
                        break
                    elif "Renew" in button_text:
                        outer_renew_selector = selector
                        print(f"✅ 续期按钮可用: '{button_text}'")
                        break
            except Exception as e:
                pass

        # 点击外部续期按钮等待弹窗
        if outer_renew_selector:
            print("🔄 点击外部续期按钮，等待验证窗口...")
            try:
                sb.sleep(2)
                sb.click(outer_renew_selector)
                sb.sleep(15)  # 等待模态框加载，可能因网络因素加载慢
            except Exception as e:
                print(f"❌ 点击外部按钮失败: {e}")
                send_telegram_message(format_notification("❌ 续期失败", error="点击外部续期按钮出错"))
                return False

            # 处理弹窗中的 Turnstile
            turnstile_passed = True  # 未检测到 Turnstile 时视为无需验证
            if wait_turnstile_present(sb):
                turnstile_passed = handle_turnstile(sb)
                if not turnstile_passed:
                    print("❌ Turnstile 验证失败，尝试兜底点击...")
                    try:
                        sb.cdp.click_captcha()  # 再次尝试点击 Turnstile 验证
                        sb.sleep(4)
                        turnstile_passed = bool(turnstile_token(sb))
                    except Exception as e:
                        print(f"⚠️ 兜底点击失败: {e}")
                    # sb.save_screenshot("turnstile_failed.png")
            else:
                print("ℹ️ 未检测到 Turnstile")

            if not turnstile_passed:
                print("❌ Turnstile 验证最终未通过，脚本退出")
                send_telegram_message(format_notification("❌ 续期失败", error="Turnstile 验证未通过"))
                return False

            # 点击续期按钮
            print("⏳ 等待续期按钮可用并点击...")
            time.sleep(5) 

            modal_button_clicked = False
            try:
                selector = 'div[role="dialog"] button.btn-primary' 
                sb.click(selector, timeout=8)
                modal_button_clicked = True
                print("✅ 已点击续期按钮")
            except Exception as e:
                print(f"续期按钮点击失败: {e}")

            if not modal_button_clicked:
                print("❌ 续期按钮没点上")
                return False
            sb.sleep(5)
            sb.refresh()
            print("⏳ 等待新的过期时间...")
            sb.wait_for_ready_state_complete()
            sb.sleep(3)

            # 提取新的到期日期和倒计时
            try:
                new_page_text = sb.get_page_text() + "\n" + sb.get_page_source()
            except Exception:
                new_page_text = sb.get_page_source()
            new_expiry = get_expiry_from_dom(sb) or extract_expiry_date(new_page_text)
            new_match = re.search(r"(?:Renewal cooldown|Renew in)\s+(\d{1,2}:\d{2}:\d{2})", new_page_text)
            if new_match:
                new_countdown = new_match.group(1)
                print(f"✅ 续期成功！新的倒计时: {new_countdown}")
                if new_expiry:
                    print(f"📅 新的到期日期: {new_expiry}")
                send_telegram_message(
                    format_notification(
                        "✅ 续期成功",
                        extra=f"⏱️ 可续期时间: {format_countdown(new_countdown)}后",
                        expiry_date=new_expiry or "（未获取到）"
                    )
                )
            else:
                if new_expiry and new_expiry != current_expiry:
                    print(f"✅ 续期成功，到期日期已更新为: {new_expiry}")
                    send_telegram_message(
                        format_notification(
                            "✅ 续期成功",
                            extra="到期日期已更新",
                            expiry_date=new_expiry
                        )
                    )
                else:
                    print("⚠️ 续期结果未知，到期日期未变化，请手动检查")
                    send_telegram_message(
                        format_notification(
                            "⚠️ 续期可能未成功",
                            extra="请登录后台检查",
                            expiry_date=current_expiry or "（未获取到）"
                        )
                    )
                    return False

        else:
            if countdown_text:
                friendly = format_countdown(countdown_text)
                print(f"⏳ 未到续期时间，倒计时: {countdown_text} ({friendly})")
                send_telegram_message(
                    format_notification(
                        "⏳ 未到续期时间",
                        extra=f"⏱️ 可续期时间: {friendly}后",
                        expiry_date=current_expiry or "（未获取到）"
                    )
                )
            else:
                print("ℹ️ 未找到续期按钮或倒计时，状态未知")
                send_telegram_message(
                    format_notification(
                        "ℹ️ 无需续期",
                        extra="当前状态未知，请手动检查",
                        expiry_date=current_expiry or "（未获取到）"
                    )
                )
                return False

        print("🏁 脚本执行完毕")
        return True

def main():
    global EMAIL, PASSWORD
    accounts = load_accounts()
    if not accounts:
        print("ℹ️ 未配置账号(EMAIL_1..5/PASSWORD_1..5),脚本终止。")
        sys.exit(1)
    # 只要填了任何一个节点, 就说明打算每个账号走自己的节点:
    # 某个账号没填节点时跳过它, 绝不直连, 免得几个账号共用 GitHub 出口 IP。
    node_mode = any(os.environ.get(f"NODE_LINK_{i}", "").strip() for i in range(1, 6))
    print(f"👥 共 {len(accounts)} 个账号,逐个保活")
    failures = 0
    if len(accounts) != 5:
        print(f"❌ 应有 5 个账号, 实际只读到 {len(accounts)} 个, Secrets 没填全")
        failures += 5 - len(accounts)
    for pos, (i, EMAIL, PASSWORD) in enumerate(accounts, 1):
        proxy = os.environ.get(f"PROXY_{i}", "").strip()
        node_link = os.environ.get(f"NODE_LINK_{i}", "").strip()
        if node_mode and not node_link and not proxy:
            print(f"\n===== [{pos}/{len(accounts)}] 账号{i} 没填 NODE_LINK_{i}, 跳过(不直连) =====")
            failures += 1
            continue
        proc = None
        if node_link:
            try:
                proxy, proc = start_node_proxy(i, node_link)
            except Exception as e:
                print(f"❌ 节点{i}启动失败, 跳过这个账号: {type(e).__name__}: {str(e)[:300]}")
                failures += 1
                continue
        print(f"\n===== [{pos}/{len(accounts)}] 账号{i} {mask_email(EMAIL)} 代理:{proxy or '直连'} =====")
        try:
            if run_one(proxy) is False:
                failures += 1
        except Exception as e:
            print(f"❌ 该账号出错,继续下一个: {type(e).__name__}: {str(e)[:150]}")
            failures += 1
        finally:
            if proc:
                proc.terminate()
                try: proc.wait(timeout=5)
                except Exception: proc.kill()
            try: os.remove(os.path.join(os.getcwd(), f"xray_{i}.json"))
            except OSError: pass
        if pos < len(accounts):
            time.sleep(random.uniform(5, 15))
    if failures:
        print(f"❌ 本次有 {failures} 个账号失败")
        sys.exit(1)

if __name__ == "__main__":
    main()
