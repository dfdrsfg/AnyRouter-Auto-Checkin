#!/usr/bin/env python3

import os
import sys
import base64
import time
import html
import requests
from datetime import datetime, timezone, timedelta
from playwright.sync_api import sync_playwright

# 配置信息应放在环境变量或 GitHub Secrets 中，切勿写入仓库
USER_ID      = (os.getenv("USER_ID") or "").strip()  # 用户ID,必填,登录后右上角个人设置里进去就看到ID了,一般是6位数
SESSION      = (os.getenv("SESSION") or "").strip()  # session必填,登录后F12或右键检查菜单进去,选择应用程序或Appcations栏,找到cookie,右边找到session的值
TG_BOT_TOKEN = os.getenv("TG_BOT_TOKEN") or ""  # Telegram bot token,不需要通知可以留空
TG_CHAT_ID   = os.getenv("TG_CHAT_ID") or ""    # Telegram chat id

SITE_URL = "https://anyrouter.top"
SESSION_TTL_DAYS = 30  # 仅供参考，实际有效期由服务端决定
SESSION_THRESHOLD_DAYS = 3
QUOTA_PER_DOLLAR = 500000 
WAF_COOKIE_NAMES = ["acw_tc", "cdn_sec_tc", "acw_sc__v2"]

# 工具函数
def log(level: str, msg: str):
    """带时间戳的日志输出"""
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] [{level}] {msg}", flush=True)

def decode_session_timestamp(session_value: str) -> int | None:
    if not session_value:
        return None

    # 策略 1：直接按 | 分割（gorilla securecookie 标准格式）
    parts = session_value.split("|")
    if parts and parts[0].strip().isdigit():
        return int(parts[0].strip())

    # 策略 2：可能是 URL 编码的 |（%7C）
    if "%7C" in session_value or "%7c" in session_value:
        decoded_url = session_value.replace("%7C", "|").replace("%7c", "|")
        parts = decoded_url.split("|")
        if parts and parts[0].strip().isdigit():
            return int(parts[0].strip())

    # 策略 3：整体 base64 编码的情况（某些部署可能额外编码了一层）
    try:
        padded = session_value + "=" * (4 - len(session_value) % 4) if len(session_value) % 4 else session_value
        try:
            decoded = base64.urlsafe_b64decode(padded)
        except Exception:
            decoded = base64.b64decode(padded)
        decoded_str = decoded.decode("utf-8", errors="ignore")
        parts = decoded_str.split("|")
        if parts and parts[0].strip().isdigit():
            return int(parts[0].strip())
    except Exception:
        pass

    return None

def check_session_expiry(session_value: str):
    timestamp = decode_session_timestamp(session_value)
    if not timestamp:
        log("WARN", "无法解码 Session 时间戳，跳过期检查")
        return None, False

    try:
        created_time = datetime.fromtimestamp(timestamp, tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        log("WARN", "Session 时间戳无效，有效期未知")
        return None, False
    expiry_time = created_time + timedelta(days=SESSION_TTL_DAYS)
    now = datetime.now(tz=timezone.utc)

    remaining = expiry_time - now
    remaining_days = remaining.total_seconds() / 86400

    created_local = created_time.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    expiry_local = expiry_time.astimezone().strftime("%Y-%m-%d %H:%M:%S")

    log("INFO", f"Session 创建时间: {created_local}")
    log("INFO", f"Session 过期时间: {expiry_local}")
    log("INFO", f"剩余有效时间: {remaining_days:.2f} 天")

    need_update = remaining_days < SESSION_THRESHOLD_DAYS
    if need_update:
        log("WARN", f"Session 剩余 {remaining_days:.2f} 天 < {SESSION_THRESHOLD_DAYS} 天，需要更新！")

    return remaining_days, need_update

def send_telegram(message: str) -> bool:
    """发送 Telegram 消息"""
    if not TG_BOT_TOKEN or not TG_CHAT_ID:
        log("WARN", "Telegram 配置不完整，跳过发送")
        print(f"--- 消息内容 ---\n{message}\n---------------")
        return False

    try:
        url = f"https://api.telegram.org/bot{TG_BOT_TOKEN}/sendMessage"
        data = {
            "chat_id": TG_CHAT_ID,
            "text": message,
            "parse_mode": "HTML",
        }
        resp = requests.post(url, json=data, timeout=30)
        resp.raise_for_status()
        log("INFO", "Telegram 消息发送成功")
        return True
    except requests.RequestException as e:
        # 请求 URL 中含 bot token，不输出异常或完整 URL。
        log("ERROR", f"Telegram 发送失败: {type(e).__name__}")
        return False

# WAF Cookie 获取
def get_waf_cookies() -> dict:
    """
    使用 Playwright 浏览器访问登录页面，获取 WAF Cookie。
    WAF Cookie 包括: acw_tc, cdn_sec_tc, acw_sc__v2
    """
    log("INFO", f"使用浏览器获取 WAF Cookie（访问 {SITE_URL}/login）...")

    waf_cookies = {}

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            args=[
                "--no-sandbox",
                "--disable-setuid-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
            ],
        )

        context = browser.new_context(
            viewport={"width": 1280, "height": 720},
            user_agent=(
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36"
            ),
        )

        page = context.new_page()

        try:
            page.goto(f"{SITE_URL}/login", wait_until="domcontentloaded", timeout=30000)
        except Exception as e:
            log("WARN", f"访问登录页面失败: {e}")

        # 等待 WAF Cookie 生成
        page.wait_for_timeout(3000)

        cookies = context.cookies()
        for cookie in cookies:
            name = cookie.get("name")
            value = cookie.get("value")
            if name in WAF_COOKIE_NAMES and value:
                waf_cookies[name] = value

        browser.close()

    if waf_cookies:
        log("INFO", f"获取到 {len(waf_cookies)} 个 WAF Cookie: {list(waf_cookies.keys())}")
    else:
        log("WARN", "未获取到 WAF Cookie")

    return waf_cookies

# API 调用
def build_headers() -> dict:
    """构建 API 请求头"""
    return {
        "User-Agent": (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36"
        ),
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "Referer": SITE_URL,
        "Origin": SITE_URL,
        "Connection": "keep-alive",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-origin",
        "new-api-user": USER_ID,
    }

class CheckinError(Exception):
    """不包含凭据、可安全写入日志和通知的错误。"""


def get_user_info(session: requests.Session, headers: dict) -> dict:
    """获取用户信息；区分认证失败、服务端错误和非 JSON 响应。"""
    url = f"{SITE_URL}/api/user/self"
    try:
        resp = session.get(url, headers=headers, timeout=30)
    except requests.RequestException as exc:
        raise CheckinError(f"用户信息请求失败（{type(exc).__name__}），请检查网络或服务状态") from exc

    if resp.status_code == 401:
        raise CheckinError("用户信息接口 HTTP 401：认证被拒绝；请检查 SESSION 是否有效、属于当前站点且与 USER_ID 对应。若更新后仍失败，检查站点认证方式是否变化")
    if resp.status_code == 403:
        raise CheckinError("用户信息接口 HTTP 403：访问被拒绝，可能是防护拦截或权限问题")
    if resp.status_code != 200:
        raise CheckinError(f"用户信息接口 HTTP {resp.status_code}，请检查站点状态")
    try:
        data = resp.json()
    except (ValueError, requests.exceptions.JSONDecodeError) as exc:
        raise CheckinError("用户信息接口未返回 JSON，可能被防护页面拦截或接口已变化") from exc
    if not isinstance(data, dict) or data.get("success") is not True or not isinstance(data.get("data"), dict):
        raise CheckinError("用户信息接口未确认登录成功，请检查认证信息及接口响应格式")
    user_data = data["data"]
    return {
        "quota": user_data.get("quota"),
        "used_quota": user_data.get("used_quota"),
        "username": user_data.get("username", ""),
        "id": user_data.get("id", 0),
    }


def do_check_in(session: requests.Session, headers: dict) -> bool:
    """仅在服务端明确报告签到成功或已签到时返回 True。"""
    url = f"{SITE_URL}/api/user/sign_in"
    checkin_headers = {**headers, "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest"}
    try:
        resp = session.post(url, headers=checkin_headers, timeout=30)
    except requests.RequestException as exc:
        raise CheckinError(f"签到请求失败（{type(exc).__name__}）；结果未知，请先在站点确认，避免重复操作") from exc
    log("INFO", f"签到接口响应: HTTP {resp.status_code}")
    if resp.status_code != 200:
        raise CheckinError(f"签到接口 HTTP {resp.status_code}，未确认签到成功")
    try:
        result = resp.json()
    except (ValueError, requests.exceptions.JSONDecodeError) as exc:
        raise CheckinError("签到接口未返回 JSON，未确认签到成功") from exc
    if not isinstance(result, dict):
        raise CheckinError("签到接口响应格式异常，未确认签到成功")
    error_msg = str(result.get("msg") or result.get("message") or "")
    already_keywords = ("已经签到", "已签到", "重复签到", "already checked", "already signed")
    if any(keyword in error_msg.lower() for keyword in already_keywords):
        log("INFO", "今日已签到过")
        return True
    # 显式失败的 success 不应被 code=0 等其他字段覆盖。
    if result.get("success") is False:
        raise CheckinError("签到接口返回失败，未确认签到成功")
    if result.get("success") is True or (type(result.get("ret")) is int and result["ret"] == 1) or (type(result.get("code")) is int and result["code"] == 0):
        log("INFO", "签到成功")
        return True
    raise CheckinError("签到接口未报告成功，可能已变化或请求未被接受")

def format_balance(quota: int) -> str:
    """将 quota 转换为美元显示"""
    if quota is None:
        return "N/A"
    balance = quota / QUOTA_PER_DOLLAR
    if balance == int(balance):
        return f"{int(balance)}$"
    return f"{balance:.2f}$"

# 主流程
def run_checkin():
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    log("INFO", "=" * 50)
    log("INFO", "Anyrouter 领币脚本启动")
    log("INFO", f"时间: {now_str}")
    log("INFO", f"用户 ID: {USER_ID}")
    log("INFO", "=" * 50)

    missing = [name for name, value in (("USER_ID", USER_ID), ("SESSION", SESSION)) if not value]
    if missing:
        raise CheckinError("必填配置缺失：" + ", ".join(missing))

    # ---------- Step 1: 获取 WAF Cookie ----------
    waf_cookies = get_waf_cookies()

    # ---------- Step 2: 构建 HTTP Session ----------
    session = requests.Session()

    # 设置所有 Cookie: WAF Cookie + Session Cookie + user_id
    all_cookies = {}
    all_cookies.update(waf_cookies)
    all_cookies["session"] = SESSION
    all_cookies["user_id"] = USER_ID

    for name, value in all_cookies.items():
        session.cookies.set(name, value, domain="anyrouter.top", path="/")

    log("INFO", f"已设置 {len(all_cookies)} 个 Cookie: {list(all_cookies.keys())}")

    headers = build_headers()

    # ---------- Step 3: 验证登录状态并获取初始余额 ----------
    log("INFO", "通过 API 验证登录状态...")
    user_info_1 = get_user_info(session, headers)

    log("INFO", "✅ 登录成功！（API 验证通过）")
    username = user_info_1.get("username", "")
    log("INFO", f"用户名: {username}")

    first_balance = format_balance(user_info_1.get("quota", 0))
    log("INFO", f"初始余额: {first_balance}")
    log("INFO", f"API Quota: {user_info_1.get('quota')}, Used: {user_info_1.get('used_quota')}")

    # ---------- Step 4: 签到领币 ----------
    log("INFO", "执行签到领币...")
    do_check_in(session, headers)

    # ---------- Step 5: 等待 3 秒后重新获取余额 ----------
    log("INFO", "等待 3 秒后重新获取余额...")
    time.sleep(3)

    try:
        user_info_2 = get_user_info(session, headers)
    except CheckinError as exc:
        log("WARN", f"签到后余额刷新失败: {exc}")
        user_info_2 = None
    second_balance = format_balance(user_info_2.get("quota")) if user_info_2 else "N/A"
    log("INFO", f"刷新后余额: {second_balance}")
    if user_info_2:
        log("INFO", f"API Quota: {user_info_2.get('quota')}, Used: {user_info_2.get('used_quota')}")

    # ---------- Step 6: 检查余额变化 ----------
    balance_changed = user_info_2 is not None and first_balance != second_balance
    if user_info_2 is None:
        log("WARN", "余额刷新失败，无法比较余额")
    elif balance_changed:
        log("INFO", f"✅ 余额发生变化: {first_balance} → {second_balance}")
    else:
        log("INFO", f"余额未变化: {first_balance}")

    # ---------- Step 7: 检查 Session 有效期 ----------
    remaining_days, need_update = check_session_expiry(SESSION)

    # 不能用旧 Cookie 覆盖 GitHub Secret 来延长服务端会话。
    if remaining_days is None:
        session_status = "⚠️ Session 有效期未知；请在认证失败时更新"
    elif need_update:
        session_status = f"⚠️ 按时间戳估算还剩 {remaining_days:.1f} 天，请检查并手动更新 Session"
    else:
        session_status = f"Session 估算剩余 {remaining_days:.1f} 天，实际以服务端为准"

    # ---------- Step 9: 发送 Telegram 通知 ----------
    message = (
        f"🎁 <b>Anyrouter 签到成功或今日已签到</b>\n\n"
        f"👤 登录账户: {html.escape(USER_ID)}\n"
        f"💰 签到前余额: {first_balance}\n"
        f"💰 当前余额: {second_balance}\n"
        f"⏱️ 登录时间: {now_str}\n"
        f"📋 {session_status}"
    )

    send_telegram(message)

    log("INFO", "=== 脚本执行完毕 ===")

def main():
    try:
        run_checkin()
    except KeyboardInterrupt:
        log("WARN", "用户中断")
        sys.exit(130)
    except CheckinError as e:
        error_msg = str(e)
        log("ERROR", error_msg)
        send_telegram(
            f"❌ <b>Anyrouter 签到失败</b>\n"
            f"👤 账户: {html.escape(USER_ID)}\n"
            f"⏱️ 时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"📝 原因: {html.escape(error_msg)}"
        )
        sys.exit(1)
    except Exception as e:
        # 外部异常可能包含 Cookie/Token；只记录类型，不回显凭据。
        error_msg = f"脚本异常（{type(e).__name__}），请检查浏览器和运行环境"
        log("ERROR", error_msg)
        send_telegram(f"❌ <b>Anyrouter 脚本异常</b>\n📝 {html.escape(error_msg)}")
        sys.exit(1)

if __name__ == "__main__":
    main()
