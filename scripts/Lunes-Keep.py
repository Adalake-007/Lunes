#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import time
import re
import json
import platform
import logging
import requests
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from seleniumbase import SB
from seleniumbase.common.exceptions import TimeoutException

# Windows 控制台默认 cp1252/GBK, 输出中文/emoji 会 UnicodeEncodeError; 强制 UTF-8
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# ================== 配置 ==================
BETADASH_LOGIN_URL = "https://betadash.lunes.host/login"
BETADASH_HOME_URL = "https://betadash.lunes.host/"
COOKIE_HOST = "betadash.lunes.host"
COOKIE_FILE = os.environ.get("COOKIE_FILE", ".cookie_cache/cookies.json").strip() or ".cookie_cache/cookies.json"
OUTPUT_DIR = Path("output/screenshots")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("lunes-keep")

# 北京时间 (Asia/Shanghai, UTC+8)。Windows runner 不带 IANA 时区库, 用固定偏移最稳
BEIJING_TZ = timezone(timedelta(hours=8))


def beijing_now_str() -> str:
    return datetime.now(BEIJING_TZ).strftime("%Y-%m-%d %H:%M:%S")


# ================== 辅助函数 ==================
def is_linux() -> bool:
    return platform.system().lower() == "linux"


def mask_url(url: str) -> str:
    return re.sub(r'/servers/\d+', '/servers/***', url)


def mask_email(email: str) -> str:
    """邮箱脱敏: 前 2 位 + **** + 最后 1 位 @ 域名, 例如 98****t@gmail.com"""
    email = (email or "").strip()
    if not email:
        return "（未知账户）"
    if '@' not in email:
        return email[:2] + "****"
    local, domain = email.split('@', 1)
    if len(local) > 2:
        masked_local = f"{local[:2]}****{local[-1]}"
    elif len(local) == 2:
        masked_local = f"{local[0]}****{local[-1]}"
    elif local:
        masked_local = f"{local}****"
    else:
        masked_local = "****"
    return f"{masked_local}@{domain}"


def mask_server_id(server_id: str) -> str:
    if not server_id or server_id == "Unknown":
        return server_id
    if len(server_id) <= 2:
        return server_id + "***"
    return server_id[:2] + "***"


# ================== Cookie 缓存登录 ==================
# 登录成功后把 betadash.lunes.host 的 Cookie 存到 COOKIE_FILE (默认 .cookie_cache/cookies.json),
# 下次运行先带着缓存 Cookie 直接打开控制台, 有效就跳过登录页和 Turnstile;
# 文件缺失/失效/过期时回退 LUNES 账号密码登录。任何日志都不打印 Cookie 值。
COOKIE_ALLOWED_KEYS = ("name", "value", "path", "domain", "secure", "httpOnly", "expiry", "sameSite")


def _uc_connected(sb) -> bool:
    d = getattr(sb, "driver", None)
    if d is None:
        return False
    try:
        fn = getattr(d, "is_connected", None)
        if callable(fn):
            return bool(fn())
    except Exception:
        pass
    if hasattr(d, "_is_connected"):
        return bool(getattr(d, "_is_connected"))
    try:
        _ = d.window_handles
        return True
    except Exception:
        return False


def _uc_connect(sb) -> bool:
    """UC 模式下 chromedriver 可能断开 (SeleniumBase 改走 CDP), 读写 Cookie 前先连上。
    返回值: 调用前是否已连接 (True 表示本来就是连着的)。"""
    try:
        d = sb.driver
        if getattr(d, "_is_using_uc", None) and not _uc_connected(sb):
            d.connect()
            return False
    except Exception:
        pass
    return True


def _uc_disconnect(sb) -> None:
    try:
        sb.disconnect()
        return
    except Exception:
        pass
    try:
        sb.driver.disconnect()
    except Exception:
        pass


def _sanitize_cookie(c) -> dict:
    """只保留 WebDriver add_cookie 接受的字段。"""
    if not isinstance(c, dict):
        return {}
    out = {}
    for k in COOKIE_ALLOWED_KEYS:
        if k in c and c[k] is not None:
            out[k] = c[k]
    if not out.get("name") or out.get("value") is None:
        return {}
    if "expiry" in out:
        try:
            out["expiry"] = int(float(out["expiry"]))
        except Exception:
            out.pop("expiry", None)
    if out.get("sameSite") not in ("Strict", "Lax", "None"):
        out.pop("sameSite", None)
    out["domain"] = str(out.get("domain") or "")
    if not out.get("path"):
        out["path"] = "/"
    return out


def _cookie_domain_matches(cookie: dict, host: str) -> bool:
    d = str(cookie.get("domain") or "").lstrip(".").lower()
    host = (host or "").lower()
    return bool(d) and (host == d or host.endswith("." + d))


def _cookie_expired(cookie: dict, now: float = None) -> bool:
    exp = cookie.get("expiry")
    if exp is None:
        return False
    try:
        return float(exp) <= (now if now is not None else time.time())
    except Exception:
        return False


def load_cookie_cache(cookie_file: str = None) -> list:
    """读取 Cookie 缓存, 只返回属于 COOKIE_HOST 且未过期的条目。不打印 Cookie 值。"""
    cookie_file = cookie_file or COOKIE_FILE
    try:
        if not cookie_file or not os.path.exists(cookie_file):
            return []
        with open(cookie_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            raw = data.get("cookies") or []
        elif isinstance(data, list):
            raw = data
        else:
            return []
        out, now = [], time.time()
        for c in raw:
            cc = _sanitize_cookie(c)
            if not cc or not _cookie_domain_matches(cc, COOKIE_HOST):
                continue
            if _cookie_expired(cc, now):
                continue
            out.append(cc)
        return out
    except Exception as e:
        logger.warning(f"⚠️ 读取 Cookie 缓存失败: {type(e).__name__}")
        return []


def save_cookie_cache(sb, cookie_file: str = None) -> bool:
    """把浏览器里属于 COOKIE_HOST 的 Cookie 原子写回缓存文件 (临时文件 + os.replace)。不打印 Cookie 值。"""
    cookie_file = cookie_file or COOKIE_FILE
    if not cookie_file:
        return False
    was_connected = _uc_connect(sb)
    try:
        raw = sb.driver.get_cookies() or []
    except Exception as e:
        logger.warning(f"⚠️ 读取浏览器 Cookie 失败: {type(e).__name__}")
        return False
    finally:
        if not was_connected:
            _uc_disconnect(sb)
    now = time.time()
    cookies = []
    for c in raw:
        cc = _sanitize_cookie(c)
        if not cc or not _cookie_domain_matches(cc, COOKIE_HOST):
            continue
        if _cookie_expired(cc, now):
            continue
        cookies.append(cc)
    if not cookies:
        logger.warning("⚠️ 当前没有可保存的 Cookie")
        return False
    tmp = ""
    try:
        parent = os.path.dirname(os.path.abspath(cookie_file))
        if parent:
            os.makedirs(parent, exist_ok=True)
        payload = {
            "version": 1,
            "host": COOKIE_HOST,
            "saved_at": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(now + 8 * 3600)),
            "cookies": cookies,
        }
        tmp = f"{cookie_file}.tmp.{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False)
        try:
            os.chmod(tmp, 0o600)
        except Exception:
            pass
        os.replace(tmp, cookie_file)
        logger.info(f"🍪 已保存 Cookie 缓存 ({len(cookies)} 条 → {cookie_file})")
        return True
    except Exception as e:
        logger.warning(f"⚠️ 写入 Cookie 缓存失败: {type(e).__name__}")
        try:
            if tmp and os.path.exists(tmp):
                os.remove(tmp)
        except Exception:
            pass
        return False


def apply_cookies_to_browser(sb, cookies) -> int:
    """把缓存 Cookie 写进浏览器 (需先打开目标域名的页面); 返回成功写入条数。"""
    if not cookies:
        return 0
    was_connected = _uc_connect(sb)
    added = 0
    try:
        for c in cookies:
            try:
                sb.driver.add_cookie(c)
                added += 1
            except Exception as e:
                logger.warning(f"⚠️ 写入 Cookie 失败: {c.get('name')} ({type(e).__name__})")
    except Exception as e:
        logger.warning(f"⚠️ 写入 Cookie 异常: {type(e).__name__}")
    finally:
        if not was_connected:
            _uc_disconnect(sb)
    return added


def is_dashboard_authenticated(sb) -> bool:
    """当前页面是否已登录并进入 Lunes 控制台: 未跳 /login 且没有登录表单。"""
    try:
        url = (sb.get_current_url() or "").lower()
    except Exception:
        url = ""
    if "/login" in url:
        return False
    try:
        res = sb.execute_script('''
            var loginForm = document.querySelector('input#email, input[name="email"], input[type="password"], form[action*="login"]');
            if (loginForm) return false;
            var body = document.body;
            var dashMarker = (body && body.hasAttribute('data-dashboard-account'))
                || document.querySelector('a.server-card, a[href*="/servers/"], .hero-panel, .dashboard, .sidebar');
            return !!dashMarker;
        ''')
        return bool(res)
    except Exception:
        return False


def get_server_name(sb, selector: str = "") -> str:
    """从服务器卡片或详情页取服务器名称 (例如 adawong-server)。"""
    try:
        raw = sb.execute_script(r'''
            var sel = arguments[0] || '';
            if (sel) {
                var el = document.querySelector(sel + ' .server-title');
                if (el && el.innerText) return el.innerText.trim();
            }
            var t = (document.title || '').trim();
            var m = t.match(/^Lunes Host\s*\|\s*Server\s+(.+)$/i);
            if (m && m[1]) return m[1].trim();
            var h = document.querySelector('.hero-card h1.text-3xl, .hero-card h1');
            if (h && h.innerText) return h.innerText.trim();
            var c = document.querySelector('.server-title');
            return c && c.innerText ? c.innerText.trim() : '';
        ''', selector)
        return str(raw or "").strip()
    except Exception:
        return ""


def setup_display():
    if is_linux() and not os.environ.get("DISPLAY"):
        try:
            from pyvirtualdisplay import Display
            display = Display(visible=False, size=(1920, 1080))
            display.start()
            os.environ["DISPLAY"] = display.new_display_var
            logger.info("虚拟显示已启动")
            return display
        except Exception as e:
            logger.error(f"虚拟显示启动失败: {e}")
            sys.exit(1)
    return None


def screenshot_path(name: str) -> str:
    return str(OUTPUT_DIR / f"{datetime.now().strftime('%H%M%S')}-{name}.png")


def safe_screenshot(sb, path: str):
    try:
        sb.save_screenshot(path)
        logger.info(f"📸 截图 → {Path(path).name}")
    except Exception as e:
        logger.warning(f"截图失败: {e}")


def notify_telegram(email: str, ok: bool, msg: str = "", screenshot_file: str = None,
                    login_method: str = "", server_name: str = "", server_id: str = ""):
    try:
        token = os.environ.get("TELEGRAM_BOT_TOKEN")
        chat_id = os.environ.get("TELEGRAM_CHAT_ID")
        if not token or not chat_id:
            return

        status = "✅ 续期成功" if ok else "❌ 保活失败"
        lines = [
            "🇺🇸 Lunes 保活通知",
            "",
            status,
            f"👤 登录账户: {mask_email(email)}",
            f"🔐 登录方式: {login_method or '—'}",
            f"🕒 登录时间: {beijing_now_str()} (北京时间)",
        ]
        if msg:
            lines.append(f"信息: {msg}")
        if server_name or server_id:
            lines.append("")
            lines.append(f"服务器: {server_name or '（未获取到）'}")
            lines.append(f"ID: {server_id or '（未获取到）'}")
        lines.append("")
        lines.append("Lunes Host Auto Keep Alive")
        text = "\n".join(lines)

        if screenshot_file and Path(screenshot_file).exists():
            with open(screenshot_file, "rb") as f:
                requests.post(
                    f"https://api.telegram.org/bot{token}/sendPhoto",
                    data={"chat_id": chat_id, "caption": text},
                    files={"photo": f},
                    timeout=60
                )
        else:
            requests.post(
                f"https://api.telegram.org/bot{token}/sendMessage",
                json={"chat_id": chat_id, "text": text, "disable_web_page_preview": True},
                timeout=30
            )
    except Exception as e:
        logger.warning(f"Telegram 通知失败: {e}")


def check_and_exit_on_rate_limit(sb, email: str) -> None:
    try:
        page_source = sb.get_page_source()
        if "Too Many Requests" in page_source or "20 per 1 hour" in page_source:
            logger.error("⛔ 检测到速率限制: Too Many Requests / 20 per 1 hour")
            sp = screenshot_path("rate-limit")
            safe_screenshot(sb, sp)

            notify_telegram(
                email=email,
                ok=False,
                msg="IP 已被限制（Too Many Requests, 20/h），脚本已停止",
                screenshot_file=sp
            )
            sys.exit(1)
    except Exception:
        pass


def parse_single_account() -> tuple[str, str]:
    raw = os.environ.get("LUNES", "").strip()
    if not raw:
        logger.error("未设置环境变量 LUNES，请设置 LUNES=邮箱-----密码")
        sys.exit(1)

    try:
        parts = raw.split("-----")
        if len(parts) >= 2:
            email = parts[0].strip()
            password = parts[1].strip()
            if email and password:
                logger.info(f"读取到账号: {mask_email(email)}")
                return email, password
            else:
                logger.error("LUNES 中邮箱或密码为空")
                sys.exit(1)
        else:
            logger.error(f"LUNES 格式错误，期望 '邮箱-----密码'，实际: {raw}")
            sys.exit(1)
    except Exception as e:
        logger.error(f"解析 LUNES 失败: {e}")
        sys.exit(1)


# ================== Cloudflare 处理 ==================
def is_cloudflare_interstitial(sb) -> bool:
    try:
        has_login_form = sb.execute_script('''
            return !!(document.querySelector('input#email')
                   || document.querySelector('input[name="email"]')
                   || document.querySelector('form[action*="login"]'));
        ''')
        if has_login_form:
            return False

        has_dashboard = sb.execute_script('''
            return !!(document.querySelector('a.server-card')
                   || document.querySelector('.dashboard')
                   || document.querySelector('.sidebar'));
        ''')
        if has_dashboard:
            return False

        page_source = sb.get_page_source()
        title = sb.get_title().lower() if sb.get_title() else ""

        strong_indicators = [
            "Just a moment",
            "Verify you are human",
            "Checking your browser",
            "Checking if the site connection is secure",
        ]
        for indicator in strong_indicators:
            if indicator in page_source:
                return True

        if "just a moment" in title or "attention required" in title:
            return True

        body_text_len = sb.execute_script('''
            return (document.body && document.body.innerText)
                ? document.body.innerText.trim().length : 0;
        ''')
        if body_text_len < 100 and "challenges.cloudflare.com" in page_source:
            return True

        return False
    except:
        return False


def bypass_cloudflare_interstitial(sb, email: str, max_attempts: int = 3) -> bool:
    logger.info("检测到 Cloudflare 整页挑战，尝试绕过...")
    for attempt in range(max_attempts):
        logger.info(f"CF 绕过尝试 {attempt + 1}/{max_attempts}")
        try:
            click_turnstile(sb, tier=attempt % 4)
            time.sleep(6)
            check_and_exit_on_rate_limit(sb, email)
            if not is_cloudflare_interstitial(sb):
                logger.info("✅ Cloudflare 挑战已通过")
                return True
        except Exception as e:
            logger.warning(f"CF 绕过尝试 {attempt + 1} 失败: {e}")
        time.sleep(3)

    logger.info("尝试刷新页面重新加载...")
    try:
        sb.uc_open_with_reconnect(BETADASH_LOGIN_URL, reconnect_time=10)
        time.sleep(5)
        check_and_exit_on_rate_limit(sb, email)
        if not is_cloudflare_interstitial(sb):
            logger.info("✅ 刷新后 Cloudflare 挑战已消失")
            return True
    except:
        pass
    return False


def turnstile_token_present(sb) -> bool:
    """Turnstile token 是否已出现 (隐藏域 / g-recaptcha / 官方 JS 接口 / iframe state)。"""
    try:
        return bool(sb.execute_script('''
            var resp = document.querySelector('input[name="cf-turnstile-response"]');
            if (resp && resp.value && resp.value.length > 20) return true;
            var grecap = document.querySelector('textarea[name="g-recaptcha-response"]');
            if (grecap && grecap.value && grecap.value.length > 20) return true;
            try {
                if (window.turnstile && window.turnstile.getResponse) {
                    var t = window.turnstile.getResponse();
                    if (t && t.length > 20) return true;
                }
            } catch (e) {}
            var iframe = document.querySelector('iframe[src*="challenges.cloudflare.com"]');
            if (iframe && iframe.getAttribute("data-state") === "solved") return true;
            return false;
        '''))
    except Exception:
        return False


def wait_for_turnstile_success(sb, timeout: int = 30) -> bool:
    logger.info("等待 Turnstile 验证...")
    start = time.time()
    while time.time() - start < timeout:
        if turnstile_token_present(sb):
            logger.info("✅ Turnstile 验证成功")
            return True
        time.sleep(1)
    logger.warning("⏰ Turnstile 验证超时")
    return False


# Turnstile 复选框定位: 返回组件左缘 + 复选框中心处的视口坐标 (移植自 Auto-Renew-Bothosting)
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
// GitHub Runner 屏幕仅 1024x768, 靠底部的组件屏幕坐标会超出屏幕而点不到;
// 一律先滚到视口中央再重新测量
if (hr.y < 120 || hr.y + hr.height > window.innerHeight - 120) {
    try { hit.scrollIntoView({block: "center"}); } catch (e) {}
    hr = hit.getBoundingClientRect();
}
return {cx: Math.round(hr.x + %d), cy: Math.round(hr.y + hr.height / 2),
        w: Math.round(hr.width), h: Math.round(hr.height),
        win: [window.screenX, window.screenY, window.outerHeight, window.innerHeight,
              window.devicePixelRatio],
        screen: [window.screen.width, window.screen.height,
                 window.screen.availWidth, window.screen.availHeight]};
"""

TURNSTILE_STATE_JS = """
var inp = document.querySelector('input[name="cf-turnstile-response"]');
var ifr = document.querySelector('iframe[src*="challenges.cloudflare.com"]');
var ir = ifr ? ifr.getBoundingClientRect() : null;
var tok = '';
try { if (window.turnstile && window.turnstile.getResponse) tok = window.turnstile.getResponse() || ''; } catch (e) {}
if (!tok && inp) tok = inp.value || '';
var wrap = inp && inp.parentElement ? inp.parentElement.getBoundingClientRect() : null;
var gl = 'none';
try {
    var c = document.createElement('canvas');
    var g = c.getContext('webgl') || c.getContext('experimental-webgl');
    if (g) {
        var d = g.getExtension('WEBGL_debug_renderer_info');
        gl = d ? g.getParameter(d.UNMASKED_RENDERER_WEBGL) : 'webgl';
    }
} catch (e) {}
return {present: !!inp, token: tok.length,
        iframe: ir ? [Math.round(ir.x), Math.round(ir.y), Math.round(ir.width), Math.round(ir.height)] : null,
        wrap: wrap ? [Math.round(wrap.x), Math.round(wrap.y), Math.round(wrap.width), Math.round(wrap.height)] : null,
        focus: document.hasFocus(), vis: document.visibilityState, gl: gl,
        win: [window.screenX, window.screenY, window.outerHeight, window.innerHeight, window.devicePixelRatio]};
"""

XPAD = 22


def _windows_mouse_click(x: int, y: int) -> bool:
    """OS 级真实鼠标点击 (Windows ctypes), 对 Turnstile 最可靠"""
    try:
        import ctypes
        user32 = ctypes.windll.user32
        user32.SetCursorPos(int(x), int(y))
        time.sleep(0.08)
        user32.mouse_event(0x0002, 0, 0, 0, 0)   # LEFTDOWN
        time.sleep(0.03)
        user32.mouse_event(0x0004, 0, 0, 0, 0)   # LEFTUP
        return True
    except Exception as e:
        logger.warning(f"Windows 鼠标点击失败: {e}")
        return False


def _click_turnstile_coords(sb, locate_timeout: int = 10, xpad: int = XPAD) -> bool:
    """JS 定位复选框后用 OS 级真实鼠标点击 (含窗口偏移校正)"""
    coords = None
    deadline = time.time() + locate_timeout
    while time.time() < deadline:
        try:
            coords = sb.execute_script(TS_COORDS_JS % xpad)
        except Exception:
            coords = None
        if coords:
            break
        time.sleep(1)
    if not coords:
        logger.warning("⚠️ 无法定位 Turnstile 坐标")
        return False
    try:
        win = coords.get("win") or [0, 0, 0, 0]
        sx, sy = int(win[0] or 0), int(win[1] or 0)
        bar = int(win[2] or 0) - int(win[3] or 0)
        ax = int(coords["cx"]) + sx
        ay = int(coords["cy"]) + sy + bar
        logger.info(f"🖱️ 坐标点击 Turnstile ({ax}, {ay}) box={coords.get('w')}x{coords.get('h')} "
                    f"viewport_xy=({coords.get('cx')},{coords.get('cy')}) screen={coords.get('screen')}")
        if os.name == "nt":
            return _windows_mouse_click(ax, ay)
        return False
    except Exception as e:
        logger.warning(f"坐标点击失败: {e}")
        return False


def click_turnstile(sb, tier: int = 0) -> bool:
    """按轮换方式点击 Turnstile 复选框 (与 Auto-Renew-Bothosting 的 Windows 方案一致):
    0: driver.uc_gui_click_captcha() —— SeleniumBase 官方 UC 方案 (pyautogui 真实点击)
    1: sb.cdp.solve_captcha()        —— CDP 可信点击 (若当前版本提供)
    2: OS 级坐标点击 (Windows ctypes) —— JS 定位复选框后真实鼠标点击
    3: sb.cdp.click_captcha()        —— CDP 兜底 (若当前版本提供)
    返回是否真的发出了点击 (token 是否出现由外层轮询判断)。
    """
    drv = getattr(sb, "driver", None)
    cdp = getattr(sb, "cdp", None)

    if tier == 0:
        if drv is not None and hasattr(drv, "uc_gui_click_captcha"):
            try:
                logger.info("🖱️ 调用 driver.uc_gui_click_captcha() ...")
                drv.uc_gui_click_captcha()
                return True
            except Exception as e:
                logger.warning(f"uc_gui_click_captcha 出错: {e}")
        return False

    if tier == 1:
        if cdp is not None and hasattr(cdp, "solve_captcha"):
            try:
                logger.info("🖱️ 调用 sb.cdp.solve_captcha() ...")
                cdp.solve_captcha()
                return True
            except Exception as e:
                logger.warning(f"solve_captcha 出错: {e}")
        return False

    if tier == 2:
        return _click_turnstile_coords(sb)

    if tier == 3:
        if cdp is not None and hasattr(cdp, "click_captcha"):
            try:
                logger.info("🖱️ 调用 sb.cdp.click_captcha() ...")
                cdp.click_captcha()
                return True
            except Exception as e:
                logger.warning(f"click_captcha 出错: {e}")
        return False
    return False


def solve_turnstile(sb, timeout: int = 150, first_wait: float = 8.0, click_retry: float = 20.0) -> bool:
    """轮询 token; 每轮最多点一次, 轮换 4 种点击方式, 避免连点打断验证。
    每次点击后最多等 click_retry 秒 (默认 20s), 每秒查一次 token, 给 "Verifying..." 转圈留足时间。"""
    if turnstile_token_present(sb):
        return True
    deadline = time.time() + timeout
    next_click = time.time() + first_wait
    attempts = 0
    while time.time() < deadline:
        if turnstile_token_present(sb):
            logger.info("✅ Turnstile 验证成功")
            return True
        if time.time() >= next_click:
            try:
                st = sb.execute_script(TURNSTILE_STATE_JS) or {}
                logger.info(f"🔎 状态: present={st.get('present')} token={st.get('token')} "
                            f"iframe={st.get('iframe')} wrap={st.get('wrap')} focus={st.get('focus')} "
                            f"vis={st.get('vis')} gl={str(st.get('gl'))[:40]} win={st.get('win')}")
            except Exception as e:
                logger.info(f"🔎 状态读取失败: {e}")
            tier = attempts % 4
            attempts += 1
            logger.info(f"🖱️ 第 {attempts} 次点击 Turnstile 验证框 (方式 {tier + 1}/4)...")
            click_turnstile(sb, tier=tier)
            # 稍等 1.5s 让 "Verifying..." 转圈画出来再截图, 便于诊断
            time.sleep(1.5)
            try:
                sb.save_screenshot(str(OUTPUT_DIR / "turnstile_after.png"))
            except Exception:
                pass
            next_click = time.time() + click_retry
            logger.info(f"⏳ 等待 Turnstile 结果 (最多 {int(click_retry)}s, 每秒检查 token)...")
        time.sleep(1)
    if turnstile_token_present(sb):
        logger.info("✅ Turnstile 验证成功")
        return True
    logger.warning("⏰ Turnstile 验证超时")
    return False


# ================== 登录流程 ==================
def clear_browser_state(sb):
    """清除浏览器 Cookie、localStorage、sessionStorage"""
    try:
        sb.execute_script('''
            try { window.localStorage.clear(); } catch(e) {}
            try { window.sessionStorage.clear(); } catch(e) {}
        ''')
    except:
        pass
    try:
        sb.delete_all_cookies()
    except:
        pass
    logger.info("🧹 浏览器状态已清理")


def handle_initial_page(sb, email: str) -> Optional[str]:
    clear_browser_state(sb)

    logger.info("访问登录页...")
    sb.uc_open_with_reconnect(BETADASH_LOGIN_URL, reconnect_time=8)
    time.sleep(4)

    check_and_exit_on_rate_limit(sb, email)

    sp = screenshot_path("01-initial")
    safe_screenshot(sb, sp)

    current_url = sb.get_current_url()
    logger.info(f"当前URL: {mask_url(current_url)}")

    if "/login" not in current_url and current_url != BETADASH_LOGIN_URL:
        logger.info("页面未到达登录页，尝试强制导航...")
        clear_browser_state(sb)
        sb.uc_open_with_reconnect(BETADASH_LOGIN_URL, reconnect_time=8)
        time.sleep(4)
        check_and_exit_on_rate_limit(sb, email)
        current_url = sb.get_current_url()
        logger.info(f"强制导航后URL: {mask_url(current_url)}")

    if is_cloudflare_interstitial(sb):
        logger.info("检测到 Cloudflare 整页挑战")
        if not bypass_cloudflare_interstitial(sb, email):
            sp = screenshot_path("02-cf-failed")
            safe_screenshot(sb, sp)
            return None
        time.sleep(3)
        current_url = sb.get_current_url()
        if "/login" not in current_url:
            logger.info("✅ CF 通过后已自动登录")
            return "already_logged"

    logger.info("等待登录表单...")
    for wait_round in range(3):
        try:
            sb.wait_for_element_visible('input#email', timeout=10)
            logger.info("✅ 找到登录表单")
            return "need_login"
        except TimeoutException:
            logger.info(f"第 {wait_round + 1} 次等待表单超时，检查页面状态...")
            check_and_exit_on_rate_limit(sb, email)
            if is_cloudflare_interstitial(sb):
                logger.info("表单等待期间出现 CF 挑战")
                bypass_cloudflare_interstitial(sb, email, max_attempts=2)
                time.sleep(3)
            else:
                time.sleep(3)

    sp = screenshot_path("02-no-form")
    safe_screenshot(sb, sp)
    logger.error("未找到登录表单")
    return None


def fill_and_submit(sb, email: str, password: str) -> tuple[bool, str, str]:
    """填写登录表单并提交。
    返回 (是否成功, 失败信息, 失败时该发给 TG 的截图路径)。
    Turnstile 没拿到 token 时不提交 (避免被 Cloudflare 甩到空白报错页)。
    """
    logger.info("填写登录信息...")

    try:
        sb.clear('input#email')
    except:
        pass
    sb.type('input#email', email)
    time.sleep(0.5)

    try:
        sb.clear('input#password')
    except:
        pass
    sb.type('input#password', password)
    time.sleep(0.5)

    sp = screenshot_path("03-form-filled")
    safe_screenshot(sb, sp)

    logger.info("处理 Turnstile 验证码...")
    ts_ok = True
    if turnstile_token_present(sb):
        logger.info("Turnstile 已自动完成，直接提交")
    else:
        logger.info("Turnstile 未自动完成，尝试点击...")
        if solve_turnstile(sb, timeout=150):
            logger.info("✅ Turnstile 验证成功")
        else:
            ts_ok = False

    sp = screenshot_path("04-before-submit")
    safe_screenshot(sb, sp)

    if not ts_ok:
        logger.error("❌ Turnstile 验证未通过 (token=0)，不提交登录表单，避免跳到空白报错页")
        return False, "Turnstile 验证未通过", sp

    logger.info("提交登录...")
    submitted = False
    for selector in ['button.submit-btn', 'button[type="submit"]']:
        try:
            sb.click(selector)
            submitted = True
            logger.info(f"通过 {selector} 提交")
            break
        except:
            continue

    if not submitted:
        try:
            sb.execute_script('document.querySelector("form").submit()')
            submitted = True
            logger.info("通过 JS 提交")
        except:
            logger.error("所有提交方式都失败")
            return False, "所有提交方式都失败", sp

    logger.info("等待登录结果...")
    time.sleep(6)

    check_and_exit_on_rate_limit(sb, email)

    current_url = sb.get_current_url()
    logger.info(f"登录后URL: {mask_url(current_url)}")

    if "/login" in current_url:
        try:
            body_text = sb.execute_script(
                "return document.body ? (document.body.innerText || '').trim() : '';"
            ) or ""
        except Exception:
            body_text = ""
        if "Complete the login verification" in body_text:
            # Cloudflare 拒绝了提交, 此时页面是纯白报错页, 不能把这张发给 TG
            logger.error("登录被 Cloudflare 拦截 (Complete the login verification and try again)")
            return False, "Turnstile 验证未通过", sp
        try:
            error_msg = sb.execute_script('''
                var flash = document.querySelector('.flash-message, .error-message, .alert');
                return flash ? flash.innerText.trim() : '';
            ''')
            if error_msg:
                logger.error(f"登录错误提示: {error_msg}")
        except:
            pass
        sp_fail = screenshot_path("05-login-failed")
        safe_screenshot(sb, sp_fail)
        logger.error("登录失败 - 仍在登录页")
        return False, "登录失败（凭据错误或提交异常）", sp_fail

    logger.info("✅ 登录成功！")
    return True, "", ""


def _extract_server_id(url: str) -> str:
    match = re.search(r'/servers/(\d+)', url)
    return match.group(1) if match else "Unknown"


def navigate_to_server(sb, email: str) -> tuple[bool, str, Optional[str], str]:
    time.sleep(3)

    sp_dash = screenshot_path("06-dashboard")
    safe_screenshot(sb, sp_dash)

    check_and_exit_on_rate_limit(sb, email)

    current_url = sb.get_current_url()
    logger.info(f"仪表盘URL: {mask_url(current_url)}")

    if "/servers/" in current_url:
        logger.info("✅ 已在服务器详情页")
        server_id = _extract_server_id(current_url)
        server_name = get_server_name(sb)
        logger.info(f"服务器卡片 ID: {mask_server_id(server_id)}")
        return True, server_id, sp_dash, server_name

    found_selector = None
    primary_selector = 'a.server-card'
    alt_selectors = [
        'a[href*="/servers/"]',
        '.server-card',
        'div.server-card',
        'a[class*="server"]',
    ]

    try:
        sb.wait_for_element_visible(primary_selector, timeout=15)
        found_selector = primary_selector
        logger.info("✅ 找到服务器卡片")
    except TimeoutException:
        for sel in alt_selectors:
            try:
                sb.wait_for_element_visible(sel, timeout=5)
                found_selector = sel
                logger.info(f"✅ 通过备选选择器找到服务器: {sel}")
                break
            except:
                continue

    if found_selector is None:
        sp = screenshot_path("07-no-server")
        safe_screenshot(sb, sp)

        try:
            body_text = sb.execute_script(
                "return document.body ? document.body.innerText.trim() : '';"
            )
            no_server_hints = [
                "no server", "no servers", "没有服务器", "create a server",
                "get started", "deploy", "no instance", "no instances",
            ]
            body_lower = body_text.lower()
            is_no_server = any(hint in body_lower for hint in no_server_hints)

            if is_no_server:
                logger.warning("⚠️  该账号下没有服务器（可能已被删除或未创建）")
                return False, "NO_SERVER", sp, ""
            else:
                logger.error(f"未找到服务器卡片，页面内容片段: {body_text[:200]}")
                return False, "PAGE_ERROR", sp, ""
        except Exception as e:
            logger.error(f"读取页面内容失败: {e}")
            return False, "PAGE_ERROR", sp, ""

    try:
        href = sb.execute_script(f"return document.querySelector('{found_selector}').getAttribute('href') || '';")
        card_id = _extract_server_id(href) if href else "Unknown"
    except:
        card_id = "Unknown"
    logger.info(f"服务器卡片 ID: {mask_server_id(card_id)}")

    # 点击卡片前先从卡片上取服务器名称
    card_server_name = get_server_name(sb, found_selector)

    logger.info("进入服务器详情页...")
    try:
        sb.click(found_selector)
    except:
        try:
            sb.execute_script(f'''
                var card = document.querySelector('{found_selector}');
                if (card) card.click();
            ''')
        except:
            logger.error("无法点击服务器卡片")
            return False, "CLICK_ERROR", sp_dash, ""

    time.sleep(5)
    current_url = sb.get_current_url()
    logger.info(f"详情页URL: {mask_url(current_url)}")

    sp_detail = screenshot_path("08-server-detail")
    safe_screenshot(sb, sp_detail)

    if "/servers/" in current_url:
        server_id = _extract_server_id(current_url)
        server_name = get_server_name(sb) or card_server_name
        logger.info("✅ 成功进入服务器详情页")
        return True, server_id, sp_detail, server_name
    else:
        logger.error("未能进入服务器详情页")
        return False, "NAV_ERROR", sp_detail, ""


# ================== 主登录函数 ==================
def betadash_login(
    email: str,
    password: str,
    proxy: Optional[str] = None,
    max_retries: int = 1,
) -> dict:
    """执行登录并保活，仅在未触发速率限制时运行一次"""
    result = {"success": False, "message": "", "screenshot": None,
              "server_id": "", "server_name": "", "login_method": ""}

    logger.info("=" * 50)
    logger.info(f"Betadash 保活 | 邮箱: {mask_email(email)}")
    logger.info("=" * 50)

    for attempt in range(max_retries):
        if attempt > 0:
            logger.warning("已进行过一次尝试，不再重试以避免触发速率限制")
            break

        try:
            chrome_args = ["--disable-blink-features=AutomationControlled"]
            if proxy:
                # 代理场景下禁止 WebRTC 走直连 UDP, 避免真实 IP 泄露与出口 IP 不一致
                chrome_args.append("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
            sb_kwargs = dict(
                uc=True,
                test=True,
                locale="en-US",
                headed=not is_linux(),
                user_data_dir=None,
                chromium_arg=chrome_args,
            )
            if proxy:
                sb_kwargs["proxy"] = proxy
                logger.info(f"🔗 挂载代理: {proxy}")
            else:
                logger.info("🍭 未使用代理，直连访问")

            with SB(**sb_kwargs) as sb:
                login_method = ""
                logged_in = False

                # 1) 优先缓存 Cookie 登录 (跳过登录页与 Turnstile)
                cached = load_cookie_cache()
                if cached:
                    logger.info(f"🍪 发现 Cookie 缓存 ({len(cached)} 条), 尝试免登录...")
                    try:
                        sb.uc_open_with_reconnect(f"https://{COOKIE_HOST}/robots.txt", reconnect_time=8)
                        time.sleep(3)
                        check_and_exit_on_rate_limit(sb, email)
                        added = apply_cookies_to_browser(sb, cached)
                        logger.info(f"🍪 已写入 {added} 条 Cookie, 打开控制台...")
                        if added > 0:
                            sb.uc_open_with_reconnect(BETADASH_HOME_URL, reconnect_time=8)
                            time.sleep(4)
                            check_and_exit_on_rate_limit(sb, email)
                            if is_cloudflare_interstitial(sb):
                                logger.info("检测到 Cloudflare 整页挑战 (Cookie 登录)")
                                bypass_cloudflare_interstitial(sb, email)
                            if is_dashboard_authenticated(sb):
                                logged_in = True
                                login_method = "缓存 Cookie 登录"
                                logger.info("✅ 缓存 Cookie 登录成功, 已跳过登录页和 Turnstile")
                            else:
                                logger.info("ℹ️ Cookie 缓存已失效 (未进入控制台), 回退账号密码登录")
                    except Exception as e:
                        logger.warning(f"⚠️ Cookie 缓存登录异常: {type(e).__name__}")
                else:
                    logger.info("ℹ️ 未发现可用的 Cookie 缓存, 使用账号密码登录")

                # 2) 回退: 账号密码登录
                if not logged_in:
                    login_method = "账号密码登录"
                    init_status = handle_initial_page(sb, email)
                    if init_status is None:
                        result["message"] = "Cloudflare 绕过失败或登录表单未找到"
                        sp_fail = screenshot_path("02-cf-failed")
                        safe_screenshot(sb, sp_fail)
                        result["screenshot"] = sp_fail
                        result["login_method"] = login_method
                        logger.warning(result["message"])
                        break

                    if init_status == "need_login":
                        login_ok, fail_msg, fail_shot = fill_and_submit(sb, email, password)
                        if not login_ok:
                            result["message"] = fail_msg or "登录失败（凭据错误或提交异常）"
                            result["screenshot"] = fail_shot
                            result["login_method"] = login_method
                            logger.warning(result["message"])
                            break

                # 登录成功立即保存最新 Cookie (后面就算导航失败, 下次也能直接复用)
                save_cookie_cache(sb)

                nav_ok, server_id, screenshot, server_name = navigate_to_server(sb, email)

                if nav_ok:
                    save_cookie_cache(sb)
                    result.update(
                        success=True,
                        message="",
                        screenshot=screenshot,
                        server_id=server_id,
                        server_name=server_name,
                        login_method=login_method,
                    )
                    logger.info(f"✅ 保活成功！服务器: {server_name or '（未获取到名称）'} (ID {server_id})")
                    return result

                if server_id == "NO_SERVER":
                    result.update(
                        success=True,
                        message="登录成功，但该账号下没有服务器（可能已被删除）",
                        screenshot=screenshot,
                        server_id="",
                        server_name="",
                        login_method=login_method,
                    )
                    logger.warning("⚠️  账号保活成功（无服务器），请确认服务器状态")
                    return result
                else:
                    result.update(
                        message=f"导航失败: {server_id}",
                        screenshot=screenshot,
                        server_id="",
                        server_name="",
                        login_method=login_method,
                    )
                    logger.error(f"导航失败 (code={server_id})，不再重试")
                    return result

        except Exception as e:
            logger.exception(f"执行异常: {e}")
            result["message"] = str(e)

    return result


# ================== 主程序 ==================
def main():
    email, password = parse_single_account()
    proxy = os.environ.get("PROXY_SERVER")
    display = setup_display()

    try:
        result = betadash_login(email, password, proxy, max_retries=1)

        notify_telegram(
            email=email,
            ok=result["success"],
            msg=result["message"],
            screenshot_file=result["screenshot"],
            login_method=result.get("login_method", ""),
            server_name=result.get("server_name", ""),
            server_id=result.get("server_id", ""),
        )

        if result["success"]:
            logger.info("✅ 保活流程完成")
            sys.exit(0)
        else:
            logger.error("❌ 保活失败")
            sys.exit(1)

    finally:
        if display:
            display.stop()


if __name__ == "__main__":
    main()
