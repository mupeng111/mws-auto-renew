#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MWS all-project auto-renew.

Flow:
  1. If NODE_LINK is set, start a local sing-box client from the node
     link(s) and route the browser through it (proxy first, direct as
     fallback). Supports vless/vmess/trojan/hysteria2/tuic/anytls/socks5.
  2. Open https://cloud.m-ws.cc/dash and log in through Discord OAuth
     with DISCORD_EMAIL / DISCORD_PASSWORD.
  3. Discover every project link on the dashboard (/sites/<id> and
     /bots/<id>), read each timer, and renew every project whose
     remaining time is within RENEW_THRESHOLD_HOURS (default 48h), or
     all projects when FORCE_RENEW=true.
  4. Verify success from the timer itself: after renewal it must read
     at least 6 days, or have grown by more than a day. A green exit
     code alone is never treated as proof.

Secrets: DISCORD_EMAIL, DISCORD_PASSWORD, NODE_LINK
Optional: TG_BOT_TOKEN, TG_CHAT_ID, PROJECT_URLS (comma-separated
override), RENEW_THRESHOLD_HOURS, FORCE_RENEW
"""
import os, re, sys, time, json, random, subprocess, tarfile, urllib.request

from seleniumbase import SB

EMAIL = os.environ.get("DISCORD_EMAIL") or ""
PASSWORD = os.environ.get("DISCORD_PASSWORD") or ""
TG_BOT_TOKEN = os.environ.get("TG_BOT_TOKEN") or ""
TG_CHAT_ID = os.environ.get("TG_CHAT_ID") or ""
FORCE_RENEW = (os.environ.get("FORCE_RENEW") or "").lower() == "true"
THRESHOLD_HOURS = float(os.environ.get("RENEW_THRESHOLD_HOURS") or "48")
PROJECT_URLS = [s.strip() for s in (os.environ.get("PROJECT_URLS") or "").split(",") if s.strip()]
# The dashboard is a SPA whose project cards expose no anchor hrefs, so
# discovery can come up empty; fall back to the known project pages.
DEFAULT_PROJECT_URLS = [
    "https://cloud.m-ws.cc/sites/2717",
    "https://cloud.m-ws.cc/sites/2718",
    "https://cloud.m-ws.cc/sites/2827",
    "https://cloud.m-ws.cc/bots/19356",
]
DASH_URL = "https://cloud.m-ws.cc/dash"
PROXY_PORT = 10808
PROXY_SERVER = f"http://127.0.0.1:{PROXY_PORT}"


def log(*a):
    print(*a, flush=True)


def notify(status, extra=""):
    now = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(time.time() + 8 * 3600))
    lines = ["MWS 续期通知", "", status]
    if extra:
        lines.append(extra)
    lines.append(f"时间: {now}")
    log("notify:", status, "|", extra)
    if not TG_BOT_TOKEN or not TG_CHAT_ID:
        return
    try:
        data = json.dumps({"chat_id": TG_CHAT_ID, "text": "\n".join(lines)}).encode()
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{TG_BOT_TOKEN}/sendMessage",
            data=data, headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=10)
        log("telegram notification sent")
    except Exception as e:
        log(f"telegram notification failed: {e}")


# ---------- NODE_LINK network environment (sing-box client) ----------
def _dl(url, dest):
    req = urllib.request.Request(url, headers={"User-Agent": "discordbothost-renew"})
    with urllib.request.urlopen(req, timeout=120) as r, open(dest, "wb") as f:
        f.write(r.read())


def ensure_singbox():
    d = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin")
    binp = os.path.join(d, "sing-box")
    if os.path.exists(binp):
        return binp
    os.makedirs(d, exist_ok=True)
    ver = "1.12.12"
    arch = "arm64" if os.uname().machine in ("aarch64", "arm64") else "amd64"
    name = f"sing-box-{ver}-linux-{arch}"
    tgz = os.path.join(d, name + ".tar.gz")
    _dl(f"https://github.com/SagerNet/sing-box/releases/download/v{ver}/{name}.tar.gz", tgz)
    with tarfile.open(tgz) as t:
        t.extractall(d)
    src = os.path.join(d, name, "sing-box")
    os.replace(src, binp)
    os.chmod(binp, 0o755)
    return binp


def _q(query, key, default=""):
    return query.get(key, [default])[0]


def _tls(q, force_on):
    sec = _q(q, "security").lower()
    if not force_on and sec not in ("tls", "reality"):
        return None
    tls = {"enabled": True, "server_name": _q(q, "sni") or None,
           "insecure": _q(q, "insecure") == "1" or _q(q, "allowInsecure") == "1"
                       or _q(q, "allow_insecure") == "1"}
    if sec == "reality":
        tls["reality"] = {"enabled": True, "public_key": _q(q, "pbk"), "short_id": _q(q, "sid")}
    if _q(q, "fp"):
        tls["utls"] = {"enabled": True, "fingerprint": _q(q, "fp")}
    return {k: v for k, v in tls.items() if v is not None}


def _transport(q):
    t = _q(q, "type").lower()
    if t == "ws":
        tr = {"type": "ws", "path": _q(q, "path") or "/"}
        if _q(q, "host"):
            tr["headers"] = {"Host": _q(q, "host")}
        return tr
    if t == "grpc":
        return {"type": "grpc", "service_name": _q(q, "serviceName") or _q(q, "service_name")}
    return None


def parse_link(link, i):
    from urllib.parse import urlparse, parse_qs, unquote
    import base64
    tag = f"n{i}"
    try:
        if link.startswith("vmess://"):
            j = json.loads(base64.b64decode(link[8:]).decode())
            ob = {"type": "vmess", "tag": tag, "server": j["add"],
                  "server_port": int(j["port"]), "uuid": j["id"],
                  "alter_id": int(j.get("aid") or 0), "security": j.get("scy") or "auto"}
            if j.get("tls"):
                ob["tls"] = {"enabled": True, "server_name": j.get("sni") or j.get("host") or None}
            if j.get("net") == "ws":
                ob["transport"] = {"type": "ws", "path": j.get("path") or "/"}
                if j.get("host"):
                    ob["transport"]["headers"] = {"Host": j["host"]}
            return ob
        u = urlparse(link)
        q = parse_qs(u.query)
        user = unquote(u.username or "")
        pw = unquote(u.password or "")
        if link.startswith("vless://"):
            ob = {"type": "vless", "tag": tag, "server": u.hostname,
                  "server_port": u.port, "uuid": user}
            if _q(q, "flow"):
                ob["flow"] = _q(q, "flow")
            tls = _tls(q, False)
            if tls:
                ob["tls"] = tls
            tr = _transport(q)
            if tr:
                ob["transport"] = tr
            return ob
        if link.startswith("trojan://"):
            ob = {"type": "trojan", "tag": tag, "server": u.hostname,
                  "server_port": u.port, "password": user}
            ob["tls"] = _tls(q, True)
            tr = _transport(q)
            if tr:
                ob["transport"] = tr
            return ob
        if link.startswith(("hysteria2://", "hy2://")):
            ob = {"type": "hysteria2", "tag": tag, "server": u.hostname,
                  "server_port": u.port, "password": user,
                  "tls": {"enabled": True, "server_name": _q(q, "sni") or None,
                          "insecure": _q(q, "insecure") == "1"}}
            if _q(q, "obfs") == "salamander":
                ob["obfs"] = {"type": "salamander", "password": _q(q, "obfs-password")}
            return ob
        if link.startswith("tuic://"):
            return {"type": "tuic", "tag": tag, "server": u.hostname,
                    "server_port": u.port, "uuid": user, "password": pw,
                    "congestion_control": _q(q, "congestion_control") or "cubic",
                    "tls": {"enabled": True, "server_name": _q(q, "sni") or None,
                            "insecure": _q(q, "allow_insecure") == "1" or _q(q, "insecure") == "1",
                            "alpn": ["h3"]}}
        if link.startswith("anytls://"):
            return {"type": "anytls", "tag": tag, "server": u.hostname,
                    "server_port": u.port, "password": user,
                    "tls": {"enabled": True, "server_name": _q(q, "sni") or None,
                            "insecure": _q(q, "insecure") == "1"}}
        if link.startswith("socks5://"):
            ob = {"type": "socks", "tag": tag, "server": u.hostname,
                  "server_port": u.port, "version": "5"}
            if user:
                ob["username"] = user
                ob["password"] = pw
            return ob
    except Exception:
        log("NODE_LINK: skipped one unparsable link")
    return None


def start_proxy():
    import base64
    raw = os.environ.get("NODE_LINK") or ""
    links = [s.strip() for s in raw.splitlines() if "://" in s]
    if not links and raw.strip():
        try:
            links = [s.strip() for s in base64.b64decode(raw.strip()).decode().splitlines()
                     if "://" in s]
        except Exception:
            links = []
    outbounds = []
    for i, l in enumerate(links):
        ob = parse_link(l, i)
        if ob:
            outbounds.append(ob)
    if not outbounds:
        log("NODE_LINK: no usable links - running without proxy")
        return None
    log(f"NODE_LINK: {len(outbounds)} node(s) parsed: {', '.join(o['type'] for o in outbounds)}")
    binp = ensure_singbox()
    cfg = {"log": {"level": "warn"},
           "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1",
                         "listen_port": PROXY_PORT}],
           "outbounds": [{"type": "urltest", "tag": "auto",
                          "outbounds": [o["tag"] for o in outbounds],
                          "url": "https://www.gstatic.com/generate_204",
                          "interval": "30s"},
                         *outbounds, {"type": "direct", "tag": "direct"}],
           "route": {"final": "auto"}}
    cfg_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "proxy-config.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)
    proc = subprocess.Popen([binp, "run", "-c", cfg_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(5)
    if proc.poll() is not None:
        raise RuntimeError(f"sing-box exited early with code {proc.returncode}")
    log(f"proxy up on 127.0.0.1:{PROXY_PORT}")
    return proc


# ---------- Turnstile (OS-level click technique) ----------
def js(sb, script, default=None):
    try:
        r = sb.execute_script(script)
        return default if r is None else r
    except Exception:
        try:
            r = sb.cdp.evaluate("(function(){ " + script + " })()")
            return default if r is None else r
        except Exception:
            return default


TOKEN_JS = """
try { if (window.turnstile && window.turnstile.getResponse) {
        var t = window.turnstile.getResponse(); if (t) return t; } } catch (e) {}
var el = document.querySelector('input[name="cf-turnstile-response"]');
return el ? (el.value || '') : '';
"""

EXISTS_JS = """
return document.querySelector(
  'input[name="cf-turnstile-response"], iframe[src*="challenges.cloudflare.com"], .cf-turnstile'
) !== null;
"""

COORDS_JS = """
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


def turnstile_token(sb):
    t = js(sb, TOKEN_JS, "")
    return t if isinstance(t, str) else ""


def wait_turnstile_present(sb, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if js(sb, EXISTS_JS, False):
            return True
        time.sleep(1)
    return False


def _activate_window():
    for cls in ["chrome", "chromium", "Chromium", "Chrome", "google-chrome"]:
        try:
            r = subprocess.run(["xdotool", "search", "--onlyvisible", "--class", cls],
                               capture_output=True, text=True, timeout=3)
            wids = [w for w in r.stdout.strip().split("\n") if w.strip()]
            if wids:
                subprocess.run(["xdotool", "windowactivate", "--sync", wids[0]],
                               timeout=3, stderr=subprocess.DEVNULL)
                time.sleep(0.2)
                return
        except Exception:
            pass


def _xdotool_click(x, y):
    _activate_window()
    try:
        subprocess.run(["xdotool", "mousemove", "--sync", str(x), str(y)],
                       timeout=3, stderr=subprocess.DEVNULL)
        time.sleep(0.15)
        subprocess.run(["xdotool", "click", "1"], timeout=2, stderr=subprocess.DEVNULL)
    except Exception:
        os.system(f"xdotool mousemove {x} {y} click 1 2>/dev/null")


def _os_click_turnstile(sb):
    coords = None
    deadline = time.time() + 10
    while time.time() < deadline:
        coords = js(sb, COORDS_JS, None)
        if coords:
            break
        time.sleep(1)
    if not coords:
        log("turnstile coords not found")
        return False
    wi = js(sb, "return '' + (window.screenX || 0) + '|' + (window.screenY || 0) + '|' +"
                " window.outerHeight + '|' + window.innerHeight;", "")
    parts = str(wi).split("|")
    try:
        sx, sy = int(parts[0] or 0), int(parts[1] or 0)
        bar = int(parts[2] or 800) - int(parts[3] or 768)
    except Exception:
        sx, sy, bar = 0, 0, 0
    ax, ay = int(coords["cx"]) + sx, int(coords["cy"]) + sy + bar
    log(f"OS click turnstile at ({ax}, {ay})")
    _xdotool_click(ax, ay)
    time.sleep(3)
    return True


def click_turnstile(sb):
    if _os_click_turnstile(sb):
        return True
    coords = js(sb, COORDS_JS, None)
    if coords:
        try:
            sb.cdp.gui_click_x_y(int(coords["cx"]), int(coords["cy"]))
            log("cdp gui click done")
            return True
        except Exception as e:
            log(f"cdp gui click failed: {e}")
    try:
        sb.cdp.click_captcha()
        log("cdp click_captcha done")
        return True
    except Exception as e:
        log(f"click_captcha failed: {e}")
    return False


def solve_turnstile(sb, timeout=90, tag="turnstile", first_wait=8):
    if turnstile_token(sb):
        return True
    deadline = time.time() + timeout
    next_click = time.time() + first_wait
    clicks = 0
    while time.time() < deadline:
        if turnstile_token(sb):
            log(f"{tag} passed (token acquired)")
            return True
        if time.time() >= next_click:
            clicks += 1
            log(f"click {tag} attempt {clicks}")
            click_turnstile(sb)
            next_click = time.time() + 10 + random.uniform(0, 3)
        time.sleep(2)
    # The token often lands a few seconds after the last click - grace poll.
    grace_end = time.time() + 6
    while time.time() < grace_end:
        if turnstile_token(sb):
            log(f"{tag} passed (token acquired)")
            return True
        time.sleep(1.5)
    log(f"{tag} FAILED")
    return False


# ---------- MWS panel flow ----------
def shot(sb, name):
    try:
        os.makedirs("artifacts", exist_ok=True)
        sb.save_screenshot(f"artifacts/{name}.png")
    except Exception:
        pass


def page_text(sb):
    t = js(sb, "return document.body ? (document.body.innerText || '') : '';", "")
    if isinstance(t, str) and t.strip():
        return re.sub(r"\s+", " ", t)
    try:
        return re.sub(r"\s+", " ", sb.get_page_text())
    except Exception:
        return ""


CLICK_TEXT_JS = r"""
var patterns = arguments[0];
var excludes = arguments[1];
function vis(el) {
    var r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
}
function ownText(el) {
    var own = Array.prototype.filter.call(el.childNodes, function(n) {
        return n.nodeType === 3 && (n.textContent || '').trim();
    }).map(function(n) { return n.textContent.trim(); }).join(' ');
    return own || (el.innerText || el.value || '').replace(/\s+/g, ' ').trim();
}
var best = null;
function score(el, t) {
    var tag = (el.tagName || '').toLowerCase();
    var interactive = (tag === 'button' || tag === 'a' || tag === 'input' ||
                       el.getAttribute('role') === 'button') ? 0 : 1000;
    return interactive + t.length;
}
function walk(root) {
    var els = root.querySelectorAll('button, a, [role="button"], input[type="submit"], div, span, li');
    for (var i = 0; i < els.length; i++) {
        var el = els[i];
        var t = ownText(el);
        if (!t || t.length > 80 || !vis(el)) continue;
        var hit = patterns.some(function(p) { return new RegExp(p, 'i').test(t); });
        if (!hit) continue;
        var bad = excludes.some(function(p) { return new RegExp(p, 'i').test(t); });
        if (bad) continue;
        var sc = score(el, t);
        if (!best || sc < best.sc) best = {el: el, t: t, sc: sc};
        if (el.shadowRoot) walk(el.shadowRoot);
    }
}
walk(document);
if (!best) return '';
best.el.scrollIntoView({block: 'center'});
best.el.click();
return best.t;
"""


def click_text(sb, patterns, excludes=()):
    try:
        r = sb.execute_script(CLICK_TEXT_JS, patterns, list(excludes))
        return r or ""
    except Exception:
        return ""


PROJECT_LINKS_JS = r"""
var out = [];
var seen = {};
var as = document.querySelectorAll('a[href]');
for (var i = 0; i < as.length; i++) {
    var href = as[i].href || '';
    var m = href.match(/cloud\.m-ws\.cc\/(sites|bots)\/(\d+)/);
    if (m && !seen[href]) {
        seen[href] = 1;
        out.push('https://cloud.m-ws.cc/' + m[1] + '/' + m[2]);
    }
}
return out;
"""


def project_links(sb):
    links = js(sb, PROJECT_LINKS_JS, []) or []
    return [l for l in links if isinstance(l, str)]


def parse_remaining_hours(text):
    """Return remaining hours from panel timer text, or None."""
    if not text:
        return None
    # e.g. 剩余 0天 4h / 3天5小时 / 残り 3日 5時間 / 3d 5h left
    m = re.search(r"(\d+)\s*(?:天|日|d(?:ays?)?)\s*(\d+)\s*(?:小时|小時|時間|h(?:ours?)?)", text, re.I)
    if m:
        return int(m.group(1)) * 24 + int(m.group(2))
    m = re.search(r"(?:剩余|残り|remaining|left)[^\d]{0,12}(\d+)\s*(?:小时|小時|時間|h(?:ours?)?)", text, re.I)
    if m:
        return int(m.group(1))
    m = re.search(r"(\d+)\s*(?:天|日|d(?:ays?)?)\s*(?:剩余|残り|left|remaining)", text, re.I)
    if m:
        return int(m.group(1)) * 24
    return None


def fmt_hours(h):
    if h is None:
        return "unknown"
    return f"{int(h)//24}d {int(h)%24}h"


def ensure_login(sb):
    sb.open(DASH_URL)
    sb.wait_for_ready_state_complete()
    sb.sleep(4)
    if project_links(sb):
        log("already logged in")
        return
    if not EMAIL or not PASSWORD:
        raise RuntimeError("DISCORD_EMAIL / DISCORD_PASSWORD secrets are not set")

    # Start Discord OAuth from the MWS login page if we landed there.
    for _ in range(3):
        url = sb.get_current_url()
        if "discord.com" in url:
            break
        clicked = click_text(
            sb,
            [r"log in with discord", r"discord.*log in", r"discord.*ログイン",
             r"discord.*登录", r"^log in$", r"^ログイン$", r"^登录$"],
            excludes=[r"join|server|community|サポート|加入|bots|websites|pricing|how to use"])
        log("discord login click:", clicked or "(none)")
        sb.sleep(5)
        sb.wait_for_ready_state_complete()
        if "discord.com" in sb.get_current_url():
            break
        # Some layouts link straight to the OAuth authorize URL.
        href = js(sb, """
var as = document.querySelectorAll('a[href]');
for (var i = 0; i < as.length; i++) {
    if (/discord\\.com\\/(oauth2|login)/.test(as[i].href)) return as[i].href;
}
return '';
""", "")
        if href:
            sb.open(href)
            sb.wait_for_ready_state_complete()
            sb.sleep(4)
            break

    deadline = time.time() + 180
    filled = False
    while time.time() < deadline:
        url = sb.get_current_url()
        text = page_text(sb)
        if "cloud.m-ws.cc" in url and (project_links(sb) or
                ("/dash" in url and re.search(r"free plan|create bot|bots|web", text, re.I))):
            log("logged in, dashboard reached")
            return
        if re.search(r"login or password is invalid|invalid.*password|"
                     r"パスワードが正しくありません|密码.*不正确", text, re.I):
            shot(sb, "discord-invalid-login")
            raise RuntimeError("Discord rejected the login: login or password is invalid")
        if re.search(r"are you human|not a robot|confirm you", text, re.I):
            log("discord human check shown - attempting captcha click")
            for method in ("uc_gui_click_captcha", "uc_gui_handle_captcha"):
                try:
                    getattr(sb, method)()
                    log(f"captcha method {method} done")
                    break
                except Exception as e:
                    log(f"captcha method {method} failed: {e}")
            else:
                try:
                    sb.cdp.click_captcha()
                    log("cdp click_captcha done")
                except Exception as e:
                    log(f"cdp click_captcha failed: {e}")
            sb.sleep(8)
            continue
        if re.search(r"check your email|new login location|verify.*email|"
                     r"新しいログイン|メールを確認|检查.*邮箱|新登录位置", text, re.I):
            shot(sb, "discord-email-verify")
            raise RuntimeError("Discord asks for email verification of the new login location")
        if "discord.com" in url and not filled:
            try:
                sb.input('input[name="email"]', EMAIL)
                sb.sleep(1)
                sb.input('input[name="password"]', PASSWORD)
                sb.sleep(2)
                shot(sb, "discord-login-filled")
                try:
                    sb.click('button[type="submit"]')
                except Exception:
                    click_text(sb, [r"^log in$|ログイン|登录"])
                filled = True
                log("discord credentials submitted")
                sb.sleep(8)
                sb.wait_for_ready_state_complete()
                continue
            except Exception as e:
                log(f"discord login form not ready: {e}")
        # OAuth authorize screen (or a captcha that UC clears on its own).
        if re.search(r"wants to access your discord account|authorize", text, re.I):
            labels = js(sb, r"""
var out = [];
var bs = document.querySelectorAll('button, [role="button"]');
for (var i = 0; i < bs.length; i++) {
    var t = (bs[i].innerText || '').replace(/\s+/g, ' ').trim();
    if (t) out.push(t + (bs[i].disabled ? ' [disabled]' : ''));
}
return out;
""", []) or []
            log("oauth buttons:", " | ".join(labels[:20]))
            # The authorize button can stay disabled until the permissions
            # list is scrolled to the bottom.
            js(sb, """
var els = document.querySelectorAll('div, main, section');
for (var i = 0; i < els.length; i++) {
    if (els[i].scrollHeight > els[i].clientHeight + 40) {
        els[i].scrollTop = els[i].scrollHeight;
    }
}
window.scrollTo(0, document.body.scrollHeight);
return true;
""", True)
            sb.sleep(2)
        clicked = click_text(
            sb,
            [r"^authorize$|認証する|授权|同意して|continue|続ける|继续"],
            excludes=[r"cancel|キャンセル|取消"])
        if clicked:
            log("authorize click:", clicked)
            sb.sleep(6)
            sb.wait_for_ready_state_complete()
            continue
        sb.sleep(4)

    shot(sb, "login-failed")
    raise RuntimeError("login did not reach the dashboard - url=" +
                       sb.get_current_url() + " text: " + page_text(sb)[:300])


RENEW_PATTERNS = [r"续期|續期", r"重置计时器|重置計時器", r"タイマーをリセット",
                  r"延長する", r"reset timer", r"^renew$|renew now"]
RENEW_EXCLUDES = [r"pro|付费|付費|常时|常時|always|upgrade|buy|pay|\$|¥"]


def renew_one(sb, url):
    name = url.rstrip("/").split("/")[-2] + "/" + url.rstrip("/").split("/")[-1]
    sb.open(url)
    sb.wait_for_ready_state_complete()
    sb.sleep(4)
    before = parse_remaining_hours(page_text(sb))
    log(f"{name}: remaining before = {fmt_hours(before)}")
    if before is not None and before > THRESHOLD_HOURS and not FORCE_RENEW:
        return name, "skip", before, before

    after = before
    for attempt_no in (1, 2):
        clicked = click_text(sb, RENEW_PATTERNS, excludes=RENEW_EXCLUDES)
        if not clicked:
            shot(sb, f"{name.replace('/', '-')}-no-renew-control")
            log(f"{name}: no renew control found; page text: {page_text(sb)[:300]}")
            return name, "fail", before, after
        log(f"{name}: renew click #{attempt_no}: {clicked}")
        sb.sleep(4)
        if wait_turnstile_present(sb, timeout=10):
            if not solve_turnstile(sb, timeout=120, tag=f"{name} turnstile"):
                shot(sb, f"{name.replace('/', '-')}-turnstile-failed")
                log(f"{name}: turnstile did not pass")
                # Fall through to the timer re-read; it is the only proof.
            else:
                log(f"{name}: turnstile passed")
            sb.sleep(4)
        # A confirm dialog may follow the verification.
        for _ in range(3):
            dlg = click_text(
                sb,
                [r"^确认$|^確認$|^confirm$|^ok$", r"续期|續期|リセット|reset|renew"],
                excludes=RENEW_EXCLUDES + [r"cancel|キャンセル|取消|关闭|閉じる"])
            if not dlg:
                break
            log(f"{name}: confirm click: {dlg}")
            sb.sleep(4)
            if wait_turnstile_present(sb, timeout=5) and not turnstile_token(sb):
                solve_turnstile(sb, timeout=90, tag=f"{name} confirm turnstile")
                sb.sleep(4)
        sb.open(url)
        sb.wait_for_ready_state_complete()
        sb.sleep(4)
        after = parse_remaining_hours(page_text(sb))
        log(f"{name}: remaining after attempt {attempt_no} = {fmt_hours(after)}")
        if after is not None and (after >= 6 * 24 or
                                  (before is not None and after > before + 24)):
            # Start it again if the renewal left it stopped.
            started = click_text(sb, [r"^start$|^启动$|^開始$|^起動$"],
                                 excludes=[r"restart|重启|再起動"])
            if started:
                log(f"{name}: start click: {started}")
                sb.sleep(5)
            return name, "renewed", before, after
    shot(sb, f"{name.replace('/', '-')}-not-renewed")
    return name, "fail", before, after


def run_flow(sb):
    ensure_login(sb)
    urls = list(PROJECT_URLS)
    if not urls:
        urls = project_links(sb)
        # Projects may sit behind Bots / Web tabs; visit each and re-scan.
        for tab in (r"^web$", r"^bots?$", r"^websites?$"):
            clicked = click_text(sb, [tab], excludes=[r"create|new|pricing"])
            if clicked:
                log("dashboard tab click:", clicked)
                sb.sleep(3)
                for link in project_links(sb):
                    if link not in urls:
                        urls.append(link)
        if not urls:
            js(sb, "window.scrollTo(0, document.body.scrollHeight); return true;", True)
            sb.sleep(3)
            urls = project_links(sb)
        if not urls:
            hrefs = js(sb, """
var out = [];
var as = document.querySelectorAll('a[href]');
for (var i = 0; i < as.length && out.length < 60; i++) out.push(as[i].href);
return out;
""", []) or []
            log("dashboard hrefs:", " | ".join(hrefs))
    if not urls:
        log("dashboard discovery empty - using known project pages")
        urls = list(DEFAULT_PROJECT_URLS)
    log(f"projects found: {len(urls)}")
    results = []
    for url in urls:
        try:
            results.append(renew_one(sb, url))
        except Exception as e:
            log(f"{url}: error {type(e).__name__}: {e}")
            results.append((url, "fail", None, None))
    lines = []
    failed = 0
    for name, status, before, after in results:
        lines.append(f"{name}: {status} {fmt_hours(before)} -> {fmt_hours(after)}")
        if status == "fail":
            failed += 1
    summary = "; ".join(lines)
    log("results:", summary)
    shot(sb, "done")
    if failed:
        notify("❌ 部分续期失败", extra=summary)
        raise RuntimeError(f"{failed} project(s) failed to renew: {summary}")
    notify("✅ 全部续期完成", extra=summary)


def attempt(use_proxy):
    kwargs = {"uc": True, "headless": False, "locale_code": "en-US"}
    if use_proxy:
        kwargs["proxy"] = PROXY_SERVER
    with SB(**kwargs) as sb:
        run_flow(sb)


def main():
    if not EMAIL or not PASSWORD:
        log("DISCORD_EMAIL / DISCORD_PASSWORD secrets are not set")
        sys.exit(1)
    proxy_proc = None
    try:
        proxy_proc = start_proxy()
    except Exception as e:
        log(f"proxy start failed, continuing without proxy: {e}")
    if os.environ.get("NODE_LINK") and not proxy_proc:
        log("NODE_LINK was set but no usable proxy node was parsed")
    modes = [True, False] if proxy_proc else [False]
    last_err = None
    for use_proxy in modes:
        try:
            log(f"attempt with proxy={use_proxy}")
            attempt(use_proxy)
            last_err = None
            break
        except Exception as e:
            last_err = e
            log(f"attempt (proxy={use_proxy}) FAILED: {type(e).__name__}: {e}")
    if proxy_proc:
        proxy_proc.kill()
    if last_err:
        notify("❌ 续期失败", extra=f"错误信息: {type(last_err).__name__}: {last_err}")
        sys.exit(1)


if __name__ == "__main__":
    main()
