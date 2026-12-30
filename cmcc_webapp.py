# -*- coding: utf-8 -*-
"""
移动云电脑 Web 远程管理端（版本 2.34.1-web2）
====================================================
复用同目录 cmcc_keepalive.py（对齐官方 2.34.1）已实测的核心引擎：
  - SohoClient / 2.34.1 签名与 RSA 加密登录、heartbeat/v2、list/v6、token 自动重登
  - ScHttpKeepaliveSession：川云 sc- 线纯 HTTP 开机（开放门户 getConnectInfo）+ 保活，不弹窗
  - ZteSdkSession：中兴 zte- 线官方原生 SDK 连接开机 + 会话保活（弹官方窗口，最小化勿关）

特性：
  - 纯 Python 标准库 http.server，零第三方 Web 框架依赖
  - Web 管理员登录（PBKDF2 哈希存密码、签名 Cookie、防暴力破解限流、可改密码）
  - 多移动云账号管理；云电脑密码仅用 Windows DPAPI 加密保存在本机当前用户下
  - 图形验证码直接在网页展示输入（不在云电脑弹图片）
  - 每台云电脑独立：智能开机保活(auto 按 spuCode 自动分流) / 仅心跳(hb) / 停止 / 测一次心跳
  - 账号级与批量操作、实时日志（内存环形缓冲 + 文件落盘）、下载日志
  - 一键开启 Cloudflare Quick Tunnel 临时公网 HTTPS 访问（可选自定义 frp）
"""

from __future__ import annotations

import argparse
import base64
import collections
import contextvars
import ctypes
import ctypes.wintypes
from ctypes import wintypes
import hashlib
import hmac
import io
import json
import logging
import math
import os
import re
import random
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import types
import urllib.parse
import webbrowser
import zlib
from http import cookies as http_cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from concurrent.futures import ThreadPoolExecutor
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import cmcc_keepalive as core  # noqa: E402
import requests  # noqa: E402

WEB_BUILD = "2.34.1-web38"
APP_NAME = "cmcc_webapp"

CONFIG_FILE = BASE_DIR / "web_config.json"
ACCOUNTS_FILE = BASE_DIR / "web_accounts.json"
LOG_FILE = BASE_DIR / "cmcc_webapp.log"
TOOLS_DIR = BASE_DIR / "tools"
CACHE_DIR = BASE_DIR / "web_cache"

log = logging.getLogger("cmcc_webapp")


class BadRequestError(Exception):
    """客户端请求参数格式错误（返回 HTTP 400，不打印内部堆栈到响应）。"""


class PayloadTooLargeError(Exception):
    """请求体过大（返回 HTTP 413）。"""


def clean_remark(val: Any, max_len: int = 50) -> str:
    """统一清洗账号备注：剔除孤立 UTF-16 代理对（防 UTF-8 编码 500）和换行/制表符等控制字符，限制长度。"""
    raw = str(val if val is not None else "")
    raw = raw.encode("utf-8", "ignore").decode("utf-8", "ignore")
    raw = "".join(ch for ch in raw if ch.isprintable())
    return raw.strip()[:max_len]


def atomic_write_text(path: Path, text: str) -> None:
    """原子写入配置文件：先写同目录临时文件再替换，避免中途断电/强杀导致 JSON 被截断为空文件。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        for attempt in range(5):
            try:
                tmp.replace(path)
                return
            except PermissionError:
                time.sleep(0.05 * (attempt + 1))
        tmp.replace(path)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except Exception:
            pass


def safe_float(val: Any, default: float, lo: float, hi: float, label: str) -> float:
    if val is None or val == "":
        return default
    try:
        f = float(val)
    except (TypeError, ValueError):
        raise BadRequestError(f"{label}必须是数字")
    if not math.isfinite(f):
        raise BadRequestError(f"{label}必须是有效数字")
    return max(lo, min(hi, f))


def safe_int(val: Any, default: int, lo: int, hi: int, label: str) -> int:
    if val is None or val == "":
        return default
    try:
        if isinstance(val, bool):
            raise ValueError("bool")
        i = int(val)
    except (TypeError, ValueError):
        raise BadRequestError(f"{label}必须是整数")
    if i < lo or i > hi:
        raise BadRequestError(f"{label}必须在 {lo}~{hi} 之间")
    return i


def install_excepthook() -> None:
    """确保任何后台工作线程未捕获异常都写入日志文件与网页日志缓冲，绝不无声死掉。"""
    def _hook(args: threading.ExceptHookArgs) -> None:
        try:
            tname = args.thread.name if args.thread else "?"
            log.error("后台线程 %s 未捕获异常退出：%s", tname, "".join(
                __import__("traceback").format_exception(args.exc_type, args.exc_value, args.exc_traceback)
            ).strip()[-1500:])
        except Exception:
            pass

    threading.excepthook = _hook


# ─────────────────────────────────────────────────────────────────────────────
# 1. Windows DPAPI（云电脑密码仅按本机当前 Windows 用户加密后落盘，绝不存明文）
# ─────────────────────────────────────────────────────────────────────────────

class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", ctypes.wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def dpapi_encrypt(plain_text: str) -> str:
    if not plain_text or os.name != "nt":
        return ""
    try:
        raw = plain_text.encode("utf-8")
        buf = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
        in_b = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)))
        out_b = _DATA_BLOB(0, None)
        ok = ctypes.windll.crypt32.CryptProtectData(  # type: ignore[attr-defined]
            ctypes.byref(in_b), None, None, None, None, 0, ctypes.byref(out_b)
        )
        if not ok:
            return ""
        try:
            data = ctypes.string_at(out_b.pbData, out_b.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(out_b.pbData)  # type: ignore[attr-defined]
        return base64.b64encode(data).decode("ascii")
    except Exception:
        return ""


def dpapi_decrypt(b64_text: str) -> str:
    if not b64_text or os.name != "nt":
        return ""
    try:
        raw = base64.b64decode(b64_text)
        buf = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
        in_b = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)))
        out_b = _DATA_BLOB(0, None)
        ok = ctypes.windll.crypt32.CryptUnprotectData(  # type: ignore[attr-defined]
            ctypes.byref(in_b), None, None, None, None, 0, ctypes.byref(out_b)
        )
        if not ok:
            return ""
        try:
            data = ctypes.string_at(out_b.pbData, out_b.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(out_b.pbData)  # type: ignore[attr-defined]
        return data.decode("utf-8")
    except Exception:
        return ""


# ─────────────────────────────────────────────────────────────────────────────
# 2. 日志脱敏 + 环形缓冲（网页实时查看日志，不泄露密码/token）
# ─────────────────────────────────────────────────────────────────────────────

_SECRETS: set = set()
_SECRETS_LOCK = threading.Lock()


def register_secret(val: Any) -> None:
    s = str(val or "").strip()
    if len(s) >= 5:
        with _SECRETS_LOCK:
            _SECRETS.add(s)


def scrub(text: str) -> str:
    try:
        text = core.redact(str(text))
    except Exception:
        text = str(text)
    with _SECRETS_LOCK:
        vals = sorted(_SECRETS, key=len, reverse=True)
    for s in vals:
        if s in text:
            text = text.replace(s, "<redacted>")
    return text


# ── 日志结构化归属：账号 aid + 设备 usid ──
_LOG_CTX: contextvars.ContextVar = contextvars.ContextVar("cmcc_log_ctx", default=("", ""))


class LogScope:
    """上下文日志归属作用域（aid/usid 传 None 表示沿用当前值，传 "" 表示清空）。"""
    def __init__(self, aid: Optional[str] = None, usid: Optional[str] = None) -> None:
        self.aid = aid
        self.usid = usid
        self._tok: Any = None

    def __enter__(self) -> "LogScope":
        ca, cu = _LOG_CTX.get()
        na = ca if self.aid is None else str(self.aid)
        nu = cu if self.usid is None else str(self.usid)
        self._tok = _LOG_CTX.set((na, nu))
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._tok is not None:
            _LOG_CTX.reset(self._tok)
            self._tok = None


def _run_scoped(fn: Any, aid: str, usid: Any = "") -> Any:
    with LogScope(aid=str(aid), usid=str(usid) if usid is not None else ""):
        return fn()


_TAG_IDX_LOCK = threading.Lock()
_TAG_IDX: Dict[str, Any] = {"ts": 0.0, "usid2aid": {}, "uname2aid": {}, "usernames": [], "usid2spec": {}, "usid2tip": {}}
_RE_USID_KV = re.compile(r"usid[=：]\s*['\"]?(\d{5,})", re.I)
_RE_USID_BR = re.compile(r"\[(?:SC|SDK|ZTE)[^\]\n]{0,28}?(\d{5,})\]")


def _refresh_tag_index(force: bool = False) -> None:
    now = time.time()
    if not force and now - _TAG_IDX["ts"] < 3.0:
        return
    ctx = globals().get("CTX")
    if ctx is None or getattr(ctx, "store", None) is None:
        return
    try:
        with ctx.store.lock:
            rts = list(ctx.store.runtimes.values())
    except Exception:
        return
    usid2aid: Dict[str, str] = {}
    uname2aid: Dict[str, str] = {}
    usernames: List[str] = []
    usid2spec: Dict[str, str] = {}
    usid2tip: Dict[str, str] = {}
    for rt in rts:
        try:
            aid = str(rt.id)
            uname = str(getattr(rt, "username", "") or "")
            if uname:
                uname2aid[uname] = aid
                usernames.append(uname)
            ids = set()
            vmap: Dict[str, Dict[str, Any]] = {}
            try:
                for v in list(getattr(rt, "vms_cache", None) or []):
                    if isinstance(v, dict) and v.get("userServiceId") is not None:
                        uid_k = str(v.get("userServiceId"))
                        ids.add(uid_k)
                        vmap[uid_k] = v
            except Exception:
                pass
            for attr in ("targets", "vm_aliases", "sc_map", "zte_map"):
                try:
                    ids.update(str(k) for k in list(getattr(rt, attr, {}).keys()))
                except Exception:
                    pass
            vm_aliases = getattr(rt, "vm_aliases", None) or {}
            for uid in ids:
                if uid and uid != "None":
                    usid2aid[uid] = aid
                    try:
                        v = vmap.get(uid) or {}
                        try:
                            alias = str(vm_aliases.get(uid, "") or "").strip()
                        except Exception:
                            alias = ""
                        try:
                            sp = parse_vm_spec(v) if v else {"short": "", "compact": "", "detail": "", "sku_spec": ""}
                        except Exception:
                            sp = {"short": "", "compact": "", "detail": "", "sku_spec": ""}
                        short = str(sp.get("short") or "").strip()
                        if short == "配置待刷新":
                            short = str(sp.get("compact") or "").strip()
                        base_sp = short or str(v.get("spuName") or v.get("productName") or "").strip()
                        concise = (alias + "·" + base_sp) if (alias and base_sp) else (alias or base_sp)
                        usid2spec[uid] = concise
                        label_name = str(v.get("vmName") or v.get("userServiceName") or v.get("instanceName") or "").strip()
                        tip_parts = []
                        if short:
                            tip_parts.append("规格：" + short)
                        if alias:
                            tip_parts.append("备注别名：" + alias)
                        if label_name:
                            tip_parts.append("套餐名称：" + label_name)
                        if sp.get("detail") and sp.get("detail") != short:
                            tip_parts.append("详细配置：" + str(sp.get("detail")))
                        tip_parts.append("设备 ID：" + uid)
                        if uname:
                            tip_parts.append("所属账号：" + uname)
                        usid2tip[uid] = "\n".join(tip_parts)
                    except Exception:
                        continue
        except Exception:
            continue
    with _TAG_IDX_LOCK:
        _TAG_IDX.update({"ts": now, "usid2aid": usid2aid, "uname2aid": uname2aid,
                         "usernames": sorted(set(usernames), key=len, reverse=True),
                         "usid2spec": usid2spec, "usid2tip": usid2tip})


def infer_log_tags(msg: str) -> Tuple[str, str]:
    try:
        ctx_aid, ctx_usid = _LOG_CTX.get()
    except Exception:
        ctx_aid, ctx_usid = "", ""
    try:
        _refresh_tag_index()
    except Exception:
        pass
    usid = str(ctx_usid or "")
    if not usid:
        m = _RE_USID_KV.search(msg)
        if not m:
            m = _RE_USID_BR.search(msg)
        if m:
            usid = m.group(1)
    with _TAG_IDX_LOCK:
        usid2aid = dict(_TAG_IDX["usid2aid"])
        uname2aid = dict(_TAG_IDX["uname2aid"])
        usernames = list(_TAG_IDX["usernames"])
    aid = str(ctx_aid or "") or (usid2aid.get(usid, "") if usid else "")
    if not aid:
        for uname in usernames:
            if not uname:
                continue
            if uname.isdigit():
                if re.search(r"(?<!\d)" + re.escape(uname) + r"(?!\d)", msg):
                    aid = uname2aid.get(uname, "")
                    break
            elif uname in msg:
                aid = uname2aid.get(uname, "")
                break
    return aid, usid


def lookup_usid_log_spec(usid: str) -> Tuple[str, str]:
    """只读内存索引（不触碰 store 锁，适合在日志 Handler/Formatter 内安全调用）。"""
    u = str(usid or "")
    if not u:
        return "", ""
    try:
        with _TAG_IDX_LOCK:
            return (_TAG_IDX.get("usid2spec", {}).get(u, "") or "",
                    _TAG_IDX.get("usid2tip", {}).get(u, "") or "")
    except Exception:
        return "", ""


_RE_FILE_USID = re.compile(r"(usid=)(\d{5,})(?![（(·])")


class SpecTagFormatter(logging.Formatter):
    """磁盘/控制台日志：在 usid=xxxxx 后自动附带配置规格（如 4核8G），不修改 usid 本身与行首时间戳。"""

    def format(self, record: logging.LogRecord) -> str:
        out = super().format(record)
        try:
            def _rep(m):
                sp, _ = lookup_usid_log_spec(m.group(2))
                return m.group(1) + m.group(2) + ("(" + sp + ")" if sp else "")
            return _RE_FILE_USID.sub(_rep, out)
        except Exception:
            return out


class MemoryLogHandler(logging.Handler):
    def __init__(self, maxlen: int = 5000) -> None:
        super().__init__()
        self.buf: collections.deque = collections.deque(maxlen=maxlen)
        self.seq = 0
        self.mlock = threading.Lock()

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = scrub(self.format(record))
            aid, usid = infer_log_tags(msg)  # 在拿 mlock 之前做归属推断，绝不与 store 锁嵌套
            spec_label, spec_tip = lookup_usid_log_spec(usid) if usid else ("", "")
            with self.mlock:
                self.seq += 1
                self.buf.append({
                    "seq": self.seq,
                    "ts": record.created,
                    "level": record.levelname,
                    "name": record.name,
                    "msg": msg,
                    "aid": aid,
                    "usid": usid,
                    "spec": spec_label,
                    "spec_tip": spec_tip,
                })
        except Exception:
            pass

    def query(self, since: int = 0, limit: int = 400) -> Tuple[List[dict], int]:
        with self.mlock:
            items = [x for x in self.buf if x["seq"] > since]
            last_seq = self.seq
        if len(items) > limit:
            items = items[-limit:]
        return list(items), last_seq


MEM_LOG = MemoryLogHandler(5000)


# ─────────────────────────────────────────────────────────────────────────────
# 3. 管理员 Web 鉴权（PBKDF2 哈希密码 + HMAC 签名 Cookie + 登录限流）
# ─────────────────────────────────────────────────────────────────────────────

class WebAuth:
    def __init__(self, path: Path, init_user: str = "", init_pass: str = "") -> None:
        self.path = path
        self.cfg: Dict[str, Any] = {}
        self.failures: Dict[str, List[float]] = {}
        self.lock = threading.Lock()
        if path.exists():
            try:
                self.cfg = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                self.cfg = {}
        must_pw = False
        if not self.cfg.get("pass_hash"):
            u = init_user or os.environ.get("CMCC_WEB_USER") or "admin"
            p = init_pass or os.environ.get("CMCC_WEB_PASS") or "admin123"
            self.cfg["admin_user"] = u
            self.set_password(p)
            self.cfg["must_change_pw"] = not bool(init_pass or os.environ.get("CMCC_WEB_PASS"))
            self.cfg["token_secret"] = secrets.token_hex(32)
            self.cfg["token_version"] = 1
            self.cfg["api_token"] = secrets.token_hex(24)
            self.save()
            must_pw = True
        if "token_secret" not in self.cfg:
            self.cfg["token_secret"] = secrets.token_hex(32)
        if "token_version" not in self.cfg:
            self.cfg["token_version"] = 1
        if "api_token" not in self.cfg:
            self.cfg["api_token"] = secrets.token_hex(24)
        self.save()
        if must_pw:
            log.info("已初始化 Web 管理员账号：%s（首次使用请尽快在「设置」中修改密码）", self.cfg["admin_user"])

    def save(self) -> None:
        atomic_write_text(self.path, json.dumps(self.cfg, ensure_ascii=False, indent=2))

    def set_password(self, password: str) -> None:
        salt = secrets.token_hex(16)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("ascii"), 200_000)
        self.cfg["pass_salt"] = salt
        self.cfg["pass_hash"] = dk.hex()

    def _verify_locked(self, username: str, password: str, ip: str) -> Tuple[bool, str]:
        now = time.time()
        fails = [t for t in self.failures.get(ip, []) if now - t < 120]
        # 顺便清理过期空记录，防止长期运行 failures 字典无限膨胀
        for k in list(self.failures.keys()):
            if not self.failures.get(k) or all(now - t >= 120 for t in self.failures[k]):
                self.failures.pop(k, None)
        if len(fails) >= 6:
            self.failures[ip] = fails
            return False, "尝试次数过多，请 1~2 分钟后再试"
        ok_u = hmac.compare_digest(username or "", str(self.cfg.get("admin_user", "admin")))
        salt = str(self.cfg.get("pass_salt", "")).encode("ascii")
        dk = hashlib.pbkdf2_hmac("sha256", (password or "").encode("utf-8"), salt, 200_000)
        ok_p = hmac.compare_digest(dk.hex(), str(self.cfg.get("pass_hash", "")))
        if ok_u and ok_p:
            self.failures.pop(ip, None)
            return True, ""
        fails.append(now)
        self.failures[ip] = fails
        return False, "管理员账号或密码错误"

    def verify(self, username: str, password: str, ip: str) -> Tuple[bool, str]:
        with self.lock:
            return self._verify_locked(username, password, ip)

    def change_password(self, old_pw: str, new_pw: str) -> Tuple[bool, str]:
        if len(new_pw or "") < 6:
            return False, "新密码长度至少 6 位"
        with self.lock:
            ok, msg = self._verify_locked(str(self.cfg.get("admin_user")), old_pw, "local-change")
            if not ok:
                return False, "原密码不正确"
            self.set_password(new_pw)
            self.cfg["must_change_pw"] = False
            self.cfg["token_version"] = int(self.cfg.get("token_version", 1)) + 1
            self.save()
        return True, ""

    def make_token(self, days: int = 7) -> str:
        exp = int(time.time()) + days * 86400
        ver = int(self.cfg.get("token_version", 1))
        payload = f"{self.cfg['admin_user']}|{exp}|{ver}".encode("utf-8")
        sig = hmac.new(bytes.fromhex(self.cfg["token_secret"]), payload, hashlib.sha256).hexdigest()
        return base64.urlsafe_b64encode(payload).decode("ascii") + "." + sig

    def check_request(self, headers: Any, path_only: str) -> bool:
        # 支持 Header API Token（方便脚本远程调用）
        auth_h = headers.get("Authorization", "")
        api_tok = str(self.cfg.get("api_token", ""))
        if auth_h.startswith("Bearer ") and api_tok and hmac.compare_digest(auth_h[7:].strip(), api_tok):
            return True
        xh = headers.get("X-Auth-Token", "")
        if xh and api_tok and hmac.compare_digest(xh.strip(), api_tok):
            return True

        raw_cookie = headers.get("Cookie", "")
        if not raw_cookie:
            return False
        c = http_cookies.SimpleCookie()
        try:
            c.load(raw_cookie)
        except Exception:
            return False
        m = c.get("cmcc_session")
        if not m:
            return False
        token = m.value
        if "." not in token:
            return False
        b64, sig = token.rsplit(".", 1)
        try:
            payload = base64.urlsafe_b64decode(b64.encode("ascii"))
        except Exception:
            return False
        want_sig = hmac.new(bytes.fromhex(self.cfg["token_secret"]), payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, want_sig):
            return False
        parts = payload.decode("utf-8", errors="replace").split("|")
        if len(parts) != 3:
            return False
        u, exp_s, ver_s = parts
        try:
            if int(exp_s) < time.time():
                return False
            if int(ver_s) != int(self.cfg.get("token_version", 1)):
                return False
        except ValueError:
            return False
        return u == str(self.cfg.get("admin_user", "admin"))


# ─────────────────────────────────────────────────────────────────────────────
# 4. 线程安全的 SohoClient + 支持网页验证码的登录流程
# ─────────────────────────────────────────────────────────────────────────────

class ThreadSafeSohoClient(core.SohoClient):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._api_lock = threading.RLock()
        self.log_aid = ""

    def api_request(self, path: str, data: Optional[dict] = None, **kwargs: Any) -> dict:
        with LogScope(aid=self.log_aid or None):
            with self._api_lock:
                return super().api_request(path, data, **kwargs)

    def login(self, *args: Any, **kwargs: Any) -> dict:
        # 后台自动重登绝不阻塞在命令行 input 上（验证码交给网页处理）
        kwargs["allow_prompt"] = False
        with LogScope(aid=self.log_aid or None):
            with self._api_lock:
                return super().login(*args, **kwargs)


def fetch_captcha_payload(soho: ThreadSafeSohoClient) -> Tuple[str, str]:
    """返回 (data_uri_image, randomCode)，不弹本机图片窗口。"""
    d = soho.api_request(core.URLS["VERIFY_CODE"], data=None)
    if d.get("code") != core.CODE_SUCCESS:
        raise RuntimeError(f"获取验证码失败: code={d.get('code')} msg={d.get('msg')}")
    info = d.get("data") or {}
    vcode = str(info.get("verificationCode") or "")
    rc = str(info.get("randomCode") or "")
    if vcode.startswith("http"):
        r = soho.session.get(vcode, timeout=15, verify=soho.verify_tls)
        b64img = base64.b64encode(r.content).decode("ascii")
        mime = "image/png"
        return f"data:{mime};base64,{b64img}", rc
    raw_b64 = vcode.split(",", 1)[1] if vcode.startswith("data:") and "," in vcode else vcode
    raw_b64 = "".join(raw_b64.split())
    mime = "image/png"
    if raw_b64.startswith("/9j/"):
        mime = "image/jpeg"
    elif raw_b64.startswith("R0lGOD"):
        mime = "image/gif"
    return f"data:{mime};base64,{raw_b64}", rc


def soho_login_once(
    soho: ThreadSafeSohoClient,
    username: str,
    password: str,
    sub_account: bool,
    vc: str = "",
    rc: str = "",
) -> Tuple[Optional[dict], Optional[dict]]:
    """单次登录流程（遇到 4121 返回验证码图片供网页输入，不在本地弹窗）。"""
    soho.username = username
    soho.password = password
    soho.sub_account = sub_account
    soho.bootstrap_body_key()
    login_pub = soho.get_login_pubkey(1)
    enc_pwd = core.rsa_encrypt_password_b64(login_pub, password)
    path = core.URLS["SUB_PWD_LOGIN"] if sub_account else core.URLS["NAME_PWD_LOGIN"]
    key_name = "subAccount" if sub_account else "username"
    body = {key_name: username, "password": enc_pwd, "verificationCode": vc, "randomCode": rc}
    d = soho.api_request(path, body)
    code = d.get("code")
    if code == core.CODE_SUCCESS:
        info = d.get("data") or {}
        soho.soho_token = str(info.get("sohoToken") or "")
        soho.user_id = str(info.get("userId") or "")
        soho.user_name = str(info.get("username") or info.get("phone") or username)
        register_secret(soho.soho_token)
        return info, None
    msg = str(d.get("msg") or d.get("message") or "")
    if code == core.CODE_NEED_VERIFY:
        try:
            img_uri, new_rc = fetch_captcha_payload(soho)
            return None, {"need_captcha": True, "captcha_img": img_uri, "random_code": new_rc,
                          "msg": "平台要求输入图形验证码"}
        except Exception as e:
            return None, {"need_captcha": False, "msg": f"需要验证码但获取验证码图片失败：{e}"}
    return None, {"need_captcha": False, "msg": f"登录失败：code={code} {msg}"}


def mask_phone(phone: str) -> str:
    p = str(phone or "")
    return (p[:3] + "****" + p[-4:]) if len(p) >= 11 else p


def validate_phone_number(phone: str) -> str:
    p = re.sub(r"[\s-]+", "", str(phone or ""))
    if not p or not p.isdigit() or not (6 <= len(p) <= 11):
        raise BadRequestError("请输入正确的手机号（6~11 位数字，手机号通常为 11 位）")
    return p


def send_sms_via_client(soho: ThreadSafeSohoClient, phone: str) -> Dict[str, Any]:
    """调用官方 /login/sms/send/v1（与官方客户端 getSms() 一致，参数 {phone}）。"""
    with soho._api_lock:
        soho.bootstrap_body_key()
        d = soho.api_request("/login/sms/send/v1", {"phone": phone})
    if d.get("code") == core.CODE_SUCCESS:
        return {"ok": True, "msg": f"短信验证码已发送至 {mask_phone(phone)}，请查收（60 秒后可重发）", "cooldown": 60}
    msg = str(d.get("msg") or f"发送失败 code={d.get('code')}")
    return {"ok": False, "msg": f"验证码发送失败：{msg}"}


def sms_login_via_client(soho: ThreadSafeSohoClient, phone: str, sms_code: str) -> dict:
    """调用官方 /login/sms/login/v1（与官方客户端 login() 一致，参数 {phone, smsCode}）。"""
    with soho._api_lock:
        soho.bootstrap_body_key()
        d = soho.api_request("/login/sms/login/v1", {"phone": phone, "smsCode": sms_code})
    if d.get("code") != core.CODE_SUCCESS:
        msg = str(d.get("msg") or f"登录失败 code={d.get('code')}")
        raise RuntimeError(msg)
    info = d.get("data") or {}
    if not isinstance(info, dict) or not info.get("sohoToken") or not info.get("userId"):
        raise RuntimeError("短信登录返回缺少 sohoToken / userId")
    return info


_SMS_PRE_CLIENT: Optional[ThreadSafeSohoClient] = None
_SMS_PRE_LOCK = threading.Lock()


def get_sms_pre_client() -> ThreadSafeSohoClient:
    """添加账号弹窗在账号尚未创建前用于收发验证码的共享客户端，固定 device_id 避免风控。"""
    global _SMS_PRE_CLIENT
    with _SMS_PRE_LOCK:
        if _SMS_PRE_CLIENT is None:
            cache_p = CACHE_DIR / "sms_pre_client.json"
            st = core.load_state(cache_p)
            dev_id = str(st.get("device_id") or "") or ("WIN-" + secrets.token_hex(12).upper())
            _SMS_PRE_CLIENT = ThreadSafeSohoClient(username="sms-pre", device_id=dev_id)
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            core.save_state(cache_p, {"device_id": dev_id})
        return _SMS_PRE_CLIENT


def read_official_client_credentials() -> Dict[str, Any]:
    """只读读取本机官方客户端 config.json 中的已登录凭证（绝不修改官方文件）。"""
    appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    p = Path(appdata) / "CMCC-JTYDN" / "config.json"
    if not p.exists():
        raise RuntimeError(f"未找到官方客户端配置文件（{p}），请确认本机安装并登录过官方客户端")
    try:
        cfg = json.loads(p.read_text(encoding="utf-8-sig"))
    except Exception as e:
        raise RuntimeError(f"官方客户端 config.json 读取失败：{e}")
    if not isinstance(cfg, dict):
        raise RuntimeError("官方客户端 config.json 格式异常")
    token = str(cfg.get("sohoToken") or "").strip()
    user_id = str(cfg.get("userId") or "").strip()
    if not token or not user_id:
        raise RuntimeError("官方客户端当前没有已登录凭证（sohoToken/userId 为空），请先在官方客户端登录")
    if cfg.get("isLogined") is False:
        raise RuntimeError("官方客户端当前处于未登录状态，请先登录官方客户端或改用短信验证码登录")
    return {
        "sohoToken": token,
        "userId": user_id,
        "username": str(cfg.get("username") or "").strip(),
        "phone": str(cfg.get("phone") or "").strip(),
        "deviceId": str(cfg.get("deviceId") or "").strip(),
    }


# ── 纯本地二维码生成器（纯标准库离线渲染 PNG，不经过任何第三方接口） ──

QR_M_TABLE = [
    (1, 10, 1, 16, 0, 0),
    (2, 16, 1, 28, 0, 0),
    (3, 26, 1, 44, 0, 0),
    (4, 18, 2, 32, 0, 0),
    (5, 24, 2, 43, 0, 0),
    (6, 16, 4, 27, 0, 0),
    (7, 18, 4, 31, 0, 0),
    (8, 22, 2, 38, 2, 39),
    (9, 22, 3, 36, 2, 37),
    (10, 26, 4, 43, 1, 44),
    (11, 30, 1, 50, 4, 51),
    (12, 22, 6, 36, 2, 37),
    (13, 22, 8, 37, 1, 38),
    (14, 24, 4, 40, 5, 41),
    (15, 24, 5, 41, 5, 42)
]

QR_ALIGN_POS = [
    [],
    [6, 18],
    [6, 22],
    [6, 26],
    [6, 30],
    [6, 34],
    [6, 22, 38],
    [6, 24, 42],
    [6, 26, 46],
    [6, 28, 50],
    [6, 30, 54],
    [6, 32, 58],
    [6, 34, 62],
    [6, 26, 46, 66],
    [6, 26, 48, 70]
]

def _qr_build_matrix(text: str) -> list:
    data_bytes = text.encode("utf-8")
    # bit helpers
    def gf_mul(x, y):
        z = 0
        for i in range(7, -1, -1):
            z = (z << 1) ^ ((z >> 7) * 0x11D)
            z ^= ((y >> i) & 1) * x
        return z
    def rs_div(deg):
        res = [0] * (deg - 1) + [1]
        root = 1
        for _ in range(deg):
            for j in range(deg):
                res[j] = gf_mul(res[j], root)
                if j + 1 < deg:
                    res[j] ^= res[j + 1]
            root = gf_mul(root, 0x02)
        return res
    def rs_rem(dat, div):
        res = [0] * len(div)
        for b in dat:
            fac = b ^ res.pop(0)
            res.append(0)
            for i, c in enumerate(div):
                res[i] ^= gf_mul(c, fac)
        return res

    chosen = None
    for row in QR_M_TABLE:
        v, ec_per, g1, d1, g2, d2 = row
        cap = g1 * d1 + g2 * d2
        cc_bits = 8 if v <= 9 else 16
        need = 4 + cc_bits + len(data_bytes) * 8
        if need <= cap * 8:
            chosen = (v, ec_per, g1, d1, g2, d2, cap)
            break
    if chosen is None:
        raise ValueError("二维码内容过长")
    ver, ec_per, g1, d1, g2, d2, cap = chosen
    cc_bits = 8 if ver <= 9 else 16
    bits = []
    def push(val, n):
        for i in range(n - 1, -1, -1):
            bits.append((val >> i) & 1)
    push(4, 4)
    push(len(data_bytes), cc_bits)
    for b in data_bytes:
        push(b, 8)
    term = min(4, cap * 8 - len(bits))
    push(0, term)
    while len(bits) % 8:
        bits.append(0)
    pad = 0xEC
    while len(bits) < cap * 8:
        push(pad, 8)
        pad ^= 0xEC ^ 0x11

    dat = bytearray()
    for i in range(0, len(bits), 8):
        val = 0
        for b in bits[i:i+8]:
            val = (val << 1) | b
        dat.append(val)
    blocks_d, blocks_e = [], []
    idx = 0
    for _ in range(g1):
        blk = list(dat[idx:idx+d1]); idx += d1
        blocks_d.append(blk); blocks_e.append(rs_rem(blk, rs_div(ec_per)))
    for _ in range(g2):
        blk = list(dat[idx:idx+d2]); idx += d2
        blocks_d.append(blk); blocks_e.append(rs_rem(blk, rs_div(ec_per)))
    cw = []
    for i in range(max(d1, d2)):
        for b in blocks_d:
            if i < len(b): cw.append(b[i])
    for i in range(ec_per):
        for e in blocks_e:
            cw.append(e[i])
    stream_bits = []
    for b in cw:
        for i in range(7, -1, -1):
            stream_bits.append((b >> i) & 1)

    size = ver * 4 + 17
    mod = [[False] * size for _ in range(size)]
    isf = [[False] * size for _ in range(size)]
    def setf(x, y, val):
        mod[y][x] = bool(val)
        isf[y][x] = True
    def finder(cx, cy):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                x, y = cx + dx, cy + dy
                if 0 <= x < size and 0 <= y < size:
                    d = max(abs(dx), abs(dy))
                    setf(x, y, d != 2 and d != 4)
    finder(3, 3)
    finder(size - 4, 3)
    finder(3, size - 4)
    aps = QR_ALIGN_POS[ver - 1]
    for cy in aps:
        for cx in aps:
            if isf[cy][cx]:
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    setf(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)
    for i in range(size):
        if not isf[6][i]: setf(i, 6, i % 2 == 0)
        if not isf[i][6]: setf(6, i, i % 2 == 0)

    def bch_info(data, shift, poly, mask_xor):
        d = data << shift
        while d.bit_length() - poly.bit_length() >= 0:
            d ^= poly << (d.bit_length() - poly.bit_length())
        return ((data << shift) | d) ^ mask_xor
    def fmt_bits(mask):
        return bch_info(mask, 10, 0x537, 0x5412)
    def set_fmt_pair(dst, mask):
        fb = fmt_bits(mask)
        for i in range(15):
            bit = ((fb >> i) & 1) == 1
            ax, ay = (8, i) if i < 6 else ((8, i + 1) if i < 8 else (8, len(dst) - 15 + i))
            size = len(dst)
            bx, by = (size - i - 1, 8) if i < 8 else ((7, 8) if i < 9 else (14 - i, 8))
            dst[ay][ax] = bit
            dst[by][bx] = bit
        dst[len(dst) - 8][8] = True
    # 预标记格式/版本功能格（用 draw_fmt 写进 mod/isf）
    def draw_fmt(mask):
        set_fmt_pair(mod, mask)
        # 标记 isf 对应坐标
        for i in range(15):
            ax, ay = (8, i) if i < 6 else ((8, i + 1) if i < 8 else (8, size - 15 + i))
            bx, by = (size - i - 1, 8) if i < 8 else ((7, 8) if i < 9 else (14 - i, 8))
            isf[ay][ax] = True
            isf[by][bx] = True
        isf[size - 8][8] = True
    draw_fmt(0)
    if ver >= 7:
        vb = bch_info(ver, 12, 0x1F25, 0)
        for i in range(18):
            bit = ((vb >> i) & 1) == 1
            a, b2 = size - 11 + i % 3, i // 3
            setf(a, b2, bit); setf(b2, a, bit)

    # 放置数据位（未掩码）
    idx_b = 0
    right = size - 1
    while right >= 1:
        if right == 6:
            right -= 1
        for vert in range(size):
            upward = ((right + 1) & 2) == 0
            y = (size - 1 - vert) if upward else vert
            for j in range(2):
                x = right - j
                if not isf[y][x]:
                    mod[y][x] = stream_bits[idx_b] if idx_b < len(stream_bits) else False
                    idx_b += 1
        right -= 2

    def mask_fn(m, x, y):
        if m == 0: return (x + y) % 2 == 0
        if m == 1: return y % 2 == 0
        if m == 2: return x % 3 == 0
        if m == 3: return (x + y) % 3 == 0
        if m == 4: return (x // 3 + y // 2) % 2 == 0
        if m == 5: return (x * y) % 2 + (x * y) % 3 == 0
        if m == 6: return ((x * y) % 2 + (x * y) % 3) % 2 == 0
        return ((x + y) % 2 + (x * y) % 3) % 2 == 0

    # candidate masks
    candidates = []
    for m in range(8):
        cand = [row[:] for row in mod]
        for y in range(size):
            for x in range(size):
                if not isf[y][x] and mask_fn(m, x, y):
                    cand[y][x] = not cand[y][x]
        set_fmt_pair(cand, m)
        # penalty
        pen = 0
        # N1 rows & cols
        for y in range(size):
            run_c = cand[y][0]; run_l = 1
            for x in range(1, size):
                if cand[y][x] == run_c: run_l += 1
                else:
                    if run_l >= 5: pen += 3 + (run_l - 5)
                    run_c = cand[y][x]; run_l = 1
            if run_l >= 5: pen += 3 + (run_l - 5)
        for x in range(size):
            run_c = cand[0][x]; run_l = 1
            for y in range(1, size):
                if cand[y][x] == run_c: run_l += 1
                else:
                    if run_l >= 5: pen += 3 + (run_l - 5)
                    run_c = cand[y][x]; run_l = 1
            if run_l >= 5: pen += 3 + (run_l - 5)
        # N2 2x2
        for y in range(size - 1):
            for x in range(size - 1):
                v = cand[y][x]
                if cand[y][x+1] == v and cand[y+1][x] == v and cand[y+1][x+1] == v:
                    pen += 3
        # N3 11-window
        p1 = [True,False,True,True,True,False,True,False,False,False,False]
        p2 = [False,False,False,False,True,False,True,True,True,False,True]
        for y in range(size):
            for x in range(size - 10):
                seg = cand[y][x:x+11]
                if seg == p1 or seg == p2: pen += 40
        for x in range(size):
            for y in range(size - 10):
                seg = [cand[y+k][x] for k in range(11)]
                if seg == p1 or seg == p2: pen += 40
        # N4 dark ratio
        dark = sum(1 for r in cand for v in r if v)
        total = size * size
        k = abs(dark * 100 - total * 50) // (total * 5)
        pen += k * 10
        candidates.append((pen, cand))
    candidates.sort(key=lambda t: t[0])
    return candidates[0][1]



def qr_png_data_uri(text: str, scale: int = 8, border: int = 4) -> str:
    """将文本编码为标准 QR 码 PNG（data URI），完全在本机离线完成。"""
    m = _qr_build_matrix(text)
    n = len(m)
    w = (n + 2 * border) * scale
    raw = bytearray()
    row_white = b"\x00" + b"\xff\xff\xff" * w
    for _ in range(border * scale):
        raw.extend(row_white)
    for r in range(n):
        line = bytearray(b"\x00" + b"\xff\xff\xff" * (border * scale))
        for x in range(n):
            line.extend((b"\x00\x00\x00" if m[r][x] else b"\xff\xff\xff") * scale)
        line.extend(b"\xff\xff\xff" * (border * scale))
        row_bytes = bytes(line)
        for _ in range(scale):
            raw.extend(row_bytes)
    for _ in range(border * scale):
        raw.extend(row_white)
    def _chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack("!I", len(payload)) + tag + payload + struct.pack("!I", crc)
    png = (b"\x89PNG\r\n\x1a\n"
           + _chunk(b"IHDR", struct.pack("!IIBBBBB", w, w, 8, 2, 0, 0, 0))
           + _chunk(b"IDAT", zlib.compress(bytes(raw), 6))
           + _chunk(b"IEND", b""))
    return "data:image/png;base64," + base64.b64encode(png).decode("ascii")


# ── 扫码登录会话（对齐官方客户端 getLgTokenUrl / checkLoginStatus 接口） ──

_QR_SOHO: Optional[ThreadSafeSohoClient] = None
_QR_SOHO_LOCK = threading.Lock()
_QR_SESSIONS: Dict[str, Dict[str, Any]] = {}
_QR_SESSIONS_LOCK = threading.Lock()


def get_qr_client() -> ThreadSafeSohoClient:
    global _QR_SOHO
    with _QR_SOHO_LOCK:
        if _QR_SOHO is None:
            cache_p = CACHE_DIR / "qr_client.json"
            st = core.load_state(cache_p)
            dev_id = str(st.get("device_id") or "") or ("WIN-" + secrets.token_hex(12).upper())
            _QR_SOHO = ThreadSafeSohoClient(username="qr-login", device_id=dev_id)
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            core.save_state(cache_p, {"device_id": dev_id})
        return _QR_SOHO


def create_qr_session() -> Dict[str, Any]:
    soho = get_qr_client()
    try:
        with soho._api_lock:
            soho.bootstrap_body_key()
            d = soho.api_request("/token/getLgTokenUrl/v1", None)
    except Exception as e:
        return {"ok": False, "msg": f"获取登录二维码异常：{e}"}
    if d.get("code") != core.CODE_SUCCESS:
        return {"ok": False, "msg": f"获取登录二维码失败：code={d.get('code')} {d.get('msg') or ''}".strip()}
    data = d.get("data") or {}
    qr_url = str(data.get("url") or "").strip()
    qr_token = str(data.get("token") or "").strip()
    if not qr_url or not qr_token:
        return {"ok": False, "msg": "平台未返回二维码 url 或 token"}
    try:
        qr_img = qr_png_data_uri(qr_url, scale=8, border=4)
    except Exception as e:
        return {"ok": False, "msg": f"本地二维码图片生成失败：{e}"}
    now = time.time()
    with _QR_SESSIONS_LOCK:
        for k in [k for k, v in _QR_SESSIONS.items() if now - v.get("created_ts", 0) > 900]:
            _QR_SESSIONS.pop(k, None)
        sid = secrets.token_hex(10)
        _QR_SESSIONS[sid] = {
            "token": qr_token,
            "soho": soho,
            "created_ts": now,
            "last_poll": 0.0,
            "status": "pending",
            "info": None,
            "consumed": False,
            "last_msg": "请使用「移动爱家（原和家亲）」App 扫码登录",
        }
    log.info("[扫码登录] 已生成本地二维码会话 %s（不含登录凭证）", sid[:6] + "…")
    return {"ok": True, "qr_id": sid, "qr_img": qr_img,
            "msg": "请使用「移动爱家（原和家亲）」App 扫码登录"}


def poll_qr_session(qr_id: str) -> Dict[str, Any]:
    with _QR_SESSIONS_LOCK:
        s = _QR_SESSIONS.get(qr_id)
        if not s:
            return {"ok": True, "status": "expired", "msg": "二维码会话不存在或已超时，请点击刷新"}
        st = s["status"]
        if s["consumed"]:
            return {"ok": True, "status": "used", "msg": "该二维码已使用，请刷新二维码重新扫码"}
        if st == "expired":
            return {"ok": True, "status": "expired", "msg": "二维码已失效，请点击二维码或「刷新二维码」"}
        if st == "scanned_ok":
            return {"ok": True, "status": "scanned_ok", "msg": "扫码成功，正在登录..."}
        now = time.time()
        if now - s["last_poll"] < 1.2:
            return {"ok": True, "status": "pending", "msg": s.get("last_msg") or "等待扫码确认..."}
        s["last_poll"] = now
        soho = s["soho"]
        token = s["token"]
    try:
        with soho._api_lock:
            d = soho.api_request("/login/checkLoginStatus/v1", {"token": token})
    except Exception as e:
        return {"ok": True, "status": "pending", "msg": f"网络波动，继续检测中（{e}）"}
    code = d.get("code")
    if code == core.CODE_SUCCESS:
        info = d.get("data") or {}
        if isinstance(info, dict) and info.get("sohoToken"):
            register_secret(str(info.get("sohoToken")))
        with _QR_SESSIONS_LOCK:
            s["status"] = "scanned_ok"
            s["info"] = info if isinstance(info, dict) else {}
        log.info("[扫码登录] 会话 %s 手机端扫码确认成功（code=2000）", qr_id[:6] + "…")
        return {"ok": True, "status": "scanned_ok", "msg": "扫码成功！正在登录并加载云电脑..."}
    if code == 6002:
        msg = "等待扫码 / 手机确认中（请用「移动爱家」App 扫码）"
        with _QR_SESSIONS_LOCK:
            s["last_msg"] = msg
        return {"ok": True, "status": "pending", "msg": msg}
    if code == 6004:
        with _QR_SESSIONS_LOCK:
            s["status"] = "expired"
        log.info("[扫码登录] 会话 %s 二维码已过期（6004）", qr_id[:6] + "…")
        return {"ok": True, "status": "expired", "msg": "二维码已失效，请点击图片或下方按钮刷新"}
    msg = str(d.get("msg") or "等待确认")
    with _QR_SESSIONS_LOCK:
        s["last_msg"] = f"{msg}（code={code}）" if code != -9999 else "网络波动，继续检测中..."
    return {"ok": True, "status": "pending", "msg": f"{msg}（code={code}）" if code != -9999 else "网络波动，继续检测中..."}


def _apply_qr_token(rt: "AccountRuntime", info: dict, qr_soho: ThreadSafeSohoClient, phone: str) -> None:
    soho = rt.soho
    soho.device_id = qr_soho.device_id
    soho.session.cookies.update(qr_soho.session.cookies)
    soho.soho_token = str(info.get("sohoToken") or "")
    soho.user_id = str(info.get("userId") or "")
    soho.user_name = str(info.get("username") or info.get("phone") or rt.username)
    if phone and phone.isdigit():
        rt.sms_phone = phone
    register_secret(soho.soho_token)
    with rt.op_lock:
        rt.captcha_img = ""
        rt.captcha_rc = ""


def complete_qr_login(qr_id: str, body: dict) -> Tuple[bool, dict]:
    with _QR_SESSIONS_LOCK:
        s = _QR_SESSIONS.get(qr_id)
        if not s:
            return False, {"ok": False, "msg": "二维码会话不存在，请刷新后重试"}
        if s["consumed"]:
            return False, {"ok": False, "msg": "该二维码已使用，请勿重复提交"}
        if s["status"] != "scanned_ok" or not isinstance(s.get("info"), dict):
            return False, {"ok": False, "msg": "尚未收到手机端扫码确认，请先扫码"}
        s["consumed"] = True
        info = dict(s.get("info") or {})
        qr_soho = s["soho"]
    if not info.get("sohoToken") or not info.get("userId"):
        return False, {"ok": False, "msg": "扫码登录返回缺少 sohoToken/userId，请刷新二维码重试"}
    phone = str(info.get("phone") or "").strip()
    uname = str(info.get("username") or "").strip() or phone or ("qr_" + str(info.get("userId"))[-8:])
    uname = uname[:128]
    target_aid = str(body.get("target_aid") or "").strip()
    remark = clean_remark(body.get("remark"))
    try:
        hb_iv = safe_float(body.get("hb_interval"), 30.0, 10.0, 300.0, "心跳间隔")
    except Exception:
        hb_iv = 30.0

    if target_aid:
        rt = CTX.store.runtimes.get(target_aid)
        if rt is None:
            return False, {"ok": False, "msg": "目标账号不在列表中（可能已被删除）"}
        _apply_qr_token(rt, info, qr_soho, phone)
        rt._save_token_cache()
        CTX.store.save()
        def _fin_existing(r: AccountRuntime = rt) -> None:
            try:
                r._on_login_ok()
                CTX.store.save()
            except Exception as ex:
                with r.op_lock:
                    r.state = "error"
                    r.state_msg = f"扫码登录后初始化失败：{ex}"
        threading.Thread(target=_fin_existing, daemon=True, name=f"qr-card-ok-{rt.id}").start()
        log.info("[扫码登录] 已通过扫码更新现有账号 %s 登录凭证", rt.username)
        return True, {"ok": True, "id": rt.id, "msg": f"扫码登录成功！账号「{rt.username}」正在上线..."}

    phone_key = phone if phone.isdigit() else ""
    with CTX.store.lock:
        existing = next((r for r in CTX.store.runtimes.values() if not r.sub_account and (
            r.username == uname or (phone_key and (r.username == phone_key or r.sms_phone == phone_key)))), None)
    reused = existing is not None
    if existing is None:
        rt = CTX.store.add(uname, "", remark or "", False, hb_iv,
                           allow_empty_password=True, sms_phone=phone_key)
    else:
        rt = existing
        if remark and not rt.remark:
            rt.remark = remark
    _apply_qr_token(rt, info, qr_soho, phone_key)
    rt._save_token_cache()
    CTX.store.save()
    def _fin_add(r: AccountRuntime = rt) -> None:
        try:
            r._on_login_ok()
            CTX.store.save()
        except Exception as ex:
            with r.op_lock:
                r.state = "error"
                r.state_msg = f"扫码登录后初始化失败：{ex}"
    threading.Thread(target=_fin_add, daemon=True, name=f"qr-add-ok-{rt.id}").start()
    log.info("[扫码登录] 扫码登录成功：账号 %s（复用已有=%s）", uname, reused)
    msg = (f"该账号已在列表中，扫码登录成功正在上线" if reused
           else f"扫码登录成功！已添加账号「{uname}」并上线")
    return True, {"ok": True, "id": rt.id, "msg": msg, "login_started": True}


# ─────────────────────────────────────────────────────────────────────────────
# 5. 账号运行时与多目标保活调度（川云 SC / 中兴 ZTE 按 spuCode 自动分流）
# ─────────────────────────────────────────────────────────────────────────────

SDK_CACHE: Dict[str, Any] = {"paths": None, "bridge_js": None}
SDK_CACHE_LOCK = threading.Lock()


def parse_vm_spec(v: Dict[str, Any]) -> Dict[str, str]:
    """从平台列表返回的 cpu/memory/skuSpec/skuSpecStr 字段提取可读配置，无需额外请求。
    返回 short（如 2核4G）、compact（如 2+4）、detail（详细配置行）、sku_spec（悬停全文）。
    """
    def _clean(s: Any, max_len: int = 80) -> str:
        if s is None or not isinstance(s, (str, int, float)):
            return ""
        return str(s).strip()[:max_len]

    cpu_txt = _clean(v.get("cpu"))
    mem_txt = _clean(v.get("memory"))
    sku_spec = _clean(v.get("skuSpec"), 200)
    sku_str = _clean(v.get("skuSpecStr"), 300)

    m_cpu = re.search(r"(\d+)\s*核", cpu_txt)
    m_mem = re.search(r"(\d+)\s*[Gg]", mem_txt)
    cpu_n = int(m_cpu.group(1)) if m_cpu else None
    mem_n = int(m_mem.group(1)) if m_mem else None

    # 兜底：部分线路字段为空，但 skuSpec 形如 "CPU2核|内存4G" 或 skuSpecStr 形如 "CPU：2核/内存：4G"
    for blob in (sku_spec, sku_str):
        if cpu_n is None and blob:
            m = re.search(r"CPU\s*[:：|]?\s*(\d+)\s*核", blob, re.I) or re.search(r"(\d+)\s*核", blob)
            if m:
                cpu_n = int(m.group(1))
        if mem_n is None and blob:
            m = re.search(r"内存\s*[:：|]?\s*(\d+)\s*[Gg]?", blob, re.I)
            if m:
                mem_n = int(m.group(1))

    if cpu_n is not None and mem_n is not None:
        short = f"{cpu_n}核{mem_n}G"
        compact = f"{cpu_n}+{mem_n}"
    elif cpu_txt or mem_txt:
        short = (cpu_txt + " " + mem_txt).strip()
        compact = ""
    else:
        short = "配置待刷新"
        compact = ""

    parts: List[str] = []
    if cpu_n is not None:
        parts.append(f"CPU {cpu_n}核")
    elif cpu_txt:
        parts.append(f"CPU {cpu_txt}")
    if mem_n is not None:
        parts.append(f"内存 {mem_n}G")
    elif mem_txt:
        parts.append(f"内存 {mem_txt}")

    if sku_str:
        md = re.search(r"系统盘\s*[:：]\s*([^/\s]+)", sku_str)
        if md:
            parts.append(f"系统盘 {md.group(1)}")
        mbw = re.search(r"带宽\s*[:：]\s*(\d+\s*Mbps)", sku_str, re.I)
        if mbw:
            parts.append(f"带宽 {mbw.group(1).replace(' ', '')}")
        mf = re.search(r"功能\s*[:：]\s*([^/\s]+)", sku_str)
        if mf:
            parts.append(mf.group(1))

    detail = " · ".join(parts) if parts else (_clean(v.get("spuName")) or "平台未返回配置参数")
    return {"short": short, "compact": compact, "detail": detail, "sku_spec": sku_str or sku_spec}


def get_zte_sdk_shared(client_exe: str = "") -> Tuple[Tuple[Path, Path, Path], Path]:
    with SDK_CACHE_LOCK:
        if SDK_CACHE["paths"] is None:
            SDK_CACHE["paths"] = core.find_zte_sdk_paths(client_exe)
        bridge_js = core.SCRIPT_DIR / "_cmcc_zte_bridge.js"
        bridge_js.write_text(core.ZTE_BRIDGE_JS.lstrip(), encoding="ascii")
        SDK_CACHE["bridge_js"] = bridge_js
        return SDK_CACHE["paths"], bridge_js


class WebScPortalClient(core.ScPortalClient):
    """SC 开放门户客户端 Web 增强版：
    1) getConnectInfo 严格按注释只在 v2 返回 404 或 90010002 参数/公钥错误时回退 v1，业务拒绝码（如 A2101）不再重复请求 v1；
    2) 日志/报错正确读取平台 message 字段（原核心库只读 msg 导致日志显示 msg=None）；
    3) prepare_once 仅在公钥解密错误（9001xxxx）时才换 api/sdk1 公钥，遇到 A2101 等业务/状态错误立即停止换钥匙并把真实平台错误码返回给用户。
    """

    def get_connect_info(self, encrypted_vm_id: str, key_profile: str) -> Tuple[dict, str]:
        data: dict = {}
        code: Any = None
        for ver in ("v2", "v1"):
            url = f"{core.OPEN_PORTAL_URL}/sc/open-portal/openapi/terminal/{ver}/getConnectInfo"
            r = self.session.post(
                url,
                headers=self._headers("application/json", with_auth=True),
                data=json.dumps({"vmId": encrypted_vm_id}, separators=(",", ":")),
                timeout=90, verify=self.verify_tls
            )
            try:
                data = r.json()
            except Exception:
                data = {"code": -1, "msg": r.text[:200]}
            code = data.get("code") or data.get("returnCode")
            if r.status_code == 404:
                log.info("getConnectInfo %s 返回 HTTP 404，回退旧版本接口", ver)
                continue
            if code in (2000, 0) or str(code) in ("00000", "2000"):
                log.info("SC getConnectInfo(%s, key=%s) 成功", ver, key_profile)
                return data, f"{ver}:{key_profile}"
            msg_txt = str(data.get("msg") or data.get("message") or "")
            log.warning("getConnectInfo(%s, key=%s) 返回 code=%s msg=%s", ver, key_profile, code, msg_txt or "无")
            # 仅接口参数/公钥格式差异（90010002 等 9001 解密类错误码）才值得用同一密钥换 v1 重试；
            # 业务状态错误（如 A2101）换 v1 也是同样结果，直接返回避免无谓重复请求
            if not str(code or "").startswith("9001"):
                return data, "failed"
        return data, "failed"

    def prepare_once(self, soho: core.SohoClient, vm: dict) -> dict:
        usid = vm.get("userServiceId")
        auth = soho.get_firm_auth(usid)
        sc_auth_code = str(auth.get("scAuthCode") or "")
        vm_id = str(auth.get("vmId") or vm.get("vmId") or "")
        biz_code = auth.get("bizCode") or vm.get("bizCode") or ""
        if not sc_auth_code or not vm_id:
            raise RuntimeError(f"getFirmAuth 缺少 scAuthCode 或 vmId（字段名: {list(auth.keys())}）")

        self.oauth_ext(biz_code, sc_auth_code)
        profiles: List[Tuple[str, core.RSAPublicKey]] = []
        default_key = core.load_public_key_b64(core.SC_PUBLIC_KEYS["sdk2"])
        api_b64 = self.get_api_pubkey_b64()
        api_key = core.load_public_key_b64(api_b64) if api_b64 else None
        profiles.append(("sdk2", default_key))
        if api_key and api_key.public_numbers().n != default_key.public_numbers().n:
            profiles.append(("api", api_key))
        profiles.append(("sdk1", core.load_public_key_b64(core.SC_PUBLIC_KEYS["sdk1"])))

        last_res: dict = {}
        used_tag = ""
        first_err_info = ""
        for name, pub in profiles:
            enc_vm_id = core.sc_encrypt_vm_id_b64url(pub, vm_id)
            res, tag = self.get_connect_info(enc_vm_id, name)
            last_res, used_tag = res, tag
            if tag != "failed":
                inner = res.get("data") if isinstance(res.get("data"), dict) else res
                trace_id = str((inner or {}).get("traceId") or res.get("traceId") or "")
                ready_res = None
                if trace_id:
                    try:
                        ready_res = self.get_vm_ready_status(enc_vm_id, trace_id)
                    except Exception as e:
                        log.warning("SC getVmReadyStatus 异常: %s", e)
                scg_tcp = (inner or {}).get("scgTcpPort") or (inner or {}).get("scgPort")
                scg_udp = (inner or {}).get("scgUdpPort")
                return {"ok": True, "profile": used_tag, "traceId": trace_id,
                        "scgTcpPort": scg_tcp, "scgUdpPort": scg_udp, "ready": ready_res}
            code = res.get("code") or res.get("returnCode")
            msg_txt = str(res.get("msg") or res.get("message") or "")
            cur_err = f"平台返回 code={code}：{msg_txt or '无详细说明'}"
            if not first_err_info:
                first_err_info = f"首选公钥 sdk2 {cur_err}"
            # 非 9001 公钥解密/参数类错误（如 A2101 状态冲突、无权限、欠费等），换公钥必然同样失败，立即停止回退
            if not str(code or "").startswith("9001"):
                return {"ok": False, "profile": name, "code": code, "last": cur_err}
        # 全是公钥解密类失败时，把首选 sdk2 的真实报错也一并给出
        last_msg = str(last_res.get("msg") or last_res.get("message") or "")
        full_note = f"{last_msg or json.dumps(last_res, ensure_ascii=False)}（{first_err_info}；已尝试 sdk2/api/sdk1 公钥）"
        return {"ok": False, "profile": used_tag, "code": last_res.get("code"), "last": core.redact(full_note)}


class WebScSession(core.ScHttpKeepaliveSession):
    """基于 r4 ScHttpKeepaliveSession，使用独立 HTTP Session 和账号内共享缓存的状态查询。"""

    def __init__(self, owner: "AccountRuntime", soho: ThreadSafeSohoClient, vm: dict,
                 stop_event: threading.Event, args_ns: types.SimpleNamespace) -> None:
        super().__init__(soho, vm, stop_event, args_ns)
        own_sess = requests.Session()
        own_sess.trust_env = False
        if soho.session.proxies:
            own_sess.proxies.update(soho.session.proxies)
        web_sp = WebScPortalClient(own_sess, verify_tls=getattr(self.sp, "verify_tls", True))
        web_sp.terminal_sn = getattr(self.sp, "terminal_sn", None) or self.soho.device_id
        self.sp = web_sp
        self.owner = owner

    def _find_status(self) -> Tuple[Any, str]:
        # 统一走 owner.refresh_vms()：异常/限流/鉴权失败时保留原 vms_cache，绝不把空列表覆盖进去，并及时识别 4017
        try:
            vms = self.owner.refresh_vms()
            for v in (vms or []):
                if v.get("userServiceId") == self.usid:
                    return v.get("vmStatus"), str(v.get("vmStatusShow") or "")
        except Exception as e:
            log.warning("[SC实时状态查询异常 %s] %s", self.usid, e)
        st, show = self.owner.cached_vm_status(self.usid)
        if st is not None:
            return st, show
        return super()._find_status()

    def _do_prepare_throttled(self, min_gap: float = 25.0) -> dict:
        """跨 SC 会话实例对同一台 VM 的 getConnectInfo 做时间间隔去重。
        防止用户快速连点启停/切换模式时，多个正在收尾的旧 SC 线程与新线程同时打 getConnectInfo 接口。
        """
        ukey = str(self.usid)
        with self.owner.sc_prep_lock:
            last_t = float(self.owner.sc_prep_ts.get(ukey) or 0.0)
            now_t = time.time()
            if last_t > 0.0 and (now_t - last_t) < min_gap:
                return {"ok": True, "skipped_recent": True, "last_call_ts": last_t}
            if self.stop_event.is_set():
                return {"ok": False, "cancelled": True, "last": "任务已停止"}
            self.owner.sc_prep_ts[ukey] = now_t
        if self.stop_event.is_set():
            return {"ok": False, "cancelled": True, "last": "任务已停止"}
        return self._prepare_vm()

    def run(self) -> None:
        """Web 端 SC 纯 HTTP 开机 + 租约续期保活。
        真机实测 SC getConnectInfo 会话租约约 15 分钟无续租即被平台回收并触发自动关机；
        修复核心库 run() 在「启动时已运行」分支 next_refresh 恒为 0 导致从不刷新租约的缺陷：
        1) 线程启动若已在运行中，立即做一次 getConnectInfo 续租；
        2) 后续按 refresh_interval（夹在 120~300 秒，默认 180 秒）持续续租，远离 15 分钟租约红线；
        3) 单次刷新失败 60 秒后重试，避免偶发网络抖动错过租约窗口。
        """
        refresh_interval = max(120.0, min(300.0, float(getattr(self.args, "sc_refresh_interval", 180.0) or 180.0)))
        next_refresh = 0.0
        fail_backoff = 20.0

        while not self.stop_event.is_set():
            st, st_show = self._find_status()
            running = core.is_vm_running_status(st, st_show)

            if not running:
                shown_label = st_show or ("未启动" if st == 0 else (st if st is not None else "查询中"))
                # 官方 VM_STATUS：CLOSED=[15,16,23]、SLEEP=24、EMPTY=[0,2,5,8,9,12,13,14,17,18,27,28,29,30] 才是可发起开机的稳定状态；
                # 21=关机中 等过渡态官方客户端直接禁用开机按钮，贸然发 getConnectInfo 只会收到 A2101 状态冲突
                settled_off_codes = {15, 16, 23, 24, 0, 2, 5, 8, 9, 12, 13, 14, 17, 18, 27, 28, 29, 30}
                try:
                    st_int = int(st)
                except Exception:
                    st_int = None
                if st_int is None or st_int not in settled_off_codes:
                    self.status_text = f"当前为「{shown_label}」过渡状态，等待平台状态稳定后自动接管（不重复下发开机）"
                    if getattr(self, "_last_trans_label", None) != f"{shown_label}({st})":
                        self._last_trans_label = f"{shown_label}({st})"
                        log.info("[SC过渡态等待 %s] 当前状态=%s(%s)，处于官方禁开机的过渡阶段，每 8 秒复查状态，稳定后再拉起",
                                 self.usid, shown_label, st)
                    self.stop_event.wait(8.0)
                    continue
                self._last_trans_label = None
                self.status_text = f"检测到当前为「{shown_label}」，正在尝试开机拉起..."
                log.info("[SC开机尝试 %s] 当前状态=%s(%s)，调用官方 SC 开放门户 getConnectInfo 拉起...",
                         self.usid, shown_label, st)
                ok = False
                err_note = ""
                try:
                    res = self._do_prepare_throttled(min_gap=25.0)
                    if self.stop_event.is_set() or res.get("cancelled"):
                        return
                    ok = bool(res.get("ok") or res.get("skipped_recent"))
                    if res.get("skipped_recent"):
                        log.info("[SC开机合并 %s] 25 秒内已下发过 getConnectInfo，合并观察本次开机结果（不重复请求）", self.usid)
                    if ok:
                        log.info("[SC开机请求已受理 %s] profile=%s traceId=%s scg=%s/%s，等待云电脑进入运行中...",
                                 self.usid, res.get("profile"), res.get("traceId"),
                                 res.get("scgTcpPort"), res.get("scgUdpPort"))
                    else:
                        err_note = str(res.get("last") or "")[:180]
                        log.warning("[SC开机请求未通过 %s] %s", self.usid, err_note)
                except Exception as e:
                    err_note = str(e)[:180]
                    log.warning("[SC开机异常 %s] %s", self.usid, err_note)

                if ok:
                    deadline = time.time() + 120.0
                    became_running = False
                    while time.time() < deadline and not self.stop_event.is_set():
                        self.stop_event.wait(6.0)
                        st_now, st_now_show = self._find_status()
                        if core.is_vm_running_status(st_now, st_now_show):
                            became_running = True
                            log.info("[SC开机成功 %s] vmStatus=%s（%s）——已进入运行中！纯 HTTP 保活继续运行。",
                                     self.usid, st_now, st_now_show or "运行中")
                            self.opened_once = True
                            next_refresh = time.time() + refresh_interval
                            break
                    if not became_running and not self.stop_event.is_set():
                        self.status_text = "开机请求已发但状态未变运行中，稍后重试"
                        self.stop_event.wait(fail_backoff)
                        fail_backoff = min(300.0, fail_backoff * 1.5)
                        continue
                    fail_backoff = 20.0
                    continue
                else:
                    self.status_text = f"开机未成功：{err_note}"
                    if "4043" in err_note or "其他设备" in err_note or "已被禁用" in err_note:
                        self.status_text = f"平台拒绝开机，已停止重试：{err_note}"
                        log.error("[SC停止 %s] %s", self.usid, self.status_text)
                        return
                    self.stop_event.wait(fail_backoff)
                    fail_backoff = min(300.0, fail_backoff * 1.5)
                    continue

            # 已确认处于运行中（vmStatus==1）：按周期续租 getConnectInfo（含启动即运行场景的首次续租）
            self.status_text = f"运行中（vmStatus={st}，纯 HTTP 保活中）"
            if time.time() >= next_refresh:
                try:
                    res = self._do_prepare_throttled(min_gap=25.0)
                    if self.stop_event.is_set() or res.get("cancelled"):
                        return
                    if res.get("skipped_recent"):
                        next_refresh = float(res.get("last_call_ts") or time.time()) + refresh_interval
                    elif res.get("ok"):
                        log.info("[SC保活刷新 %s] getConnectInfo 续租成功（traceId=%s，下次约 %d 秒后）",
                                 self.usid, res.get("traceId"), int(refresh_interval))
                        next_refresh = time.time() + refresh_interval
                    else:
                        log.warning("[SC保活刷新 %s] 续租返回异常：%s（60 秒后重试）",
                                    self.usid, str(res.get("last"))[:150])
                        next_refresh = time.time() + min(60.0, refresh_interval)
                except Exception as e:
                    log.warning("[SC保活刷新异常 %s] %s（60 秒后重试）", self.usid, str(e)[:160])
                    next_refresh = time.time() + min(60.0, refresh_interval)
            self.stop_event.wait(20.0)


class AccountRuntime:
    def __init__(self, store: "AccountStore", data: Dict[str, Any]) -> None:
        self.store = store
        self.id = str(data["id"])
        self.username = str(data.get("username") or "")
        self.sub_account = bool(data.get("sub_account", False))
        self.sms_phone = str(data.get("sms_phone") or "")
        self._sms_last_sent_ts = 0.0
        self._sms_captcha_rc = ""
        self.remark = clean_remark(data.get("remark"))
        raw_aliases = data.get("vm_aliases") or {}
        self.vm_aliases: Dict[str, str] = {
            str(k): "".join(ch for ch in str(val) if ch.isprintable()).strip()[:30]
            for k, val in raw_aliases.items()
            if isinstance(val, str) and "".join(ch for ch in str(val) if ch.isprintable()).strip()
        } if isinstance(raw_aliases, dict) else {}
        self.hb_interval = float(data.get("hb_interval") or 30.0)
        try:
            self.hb_jitter_pct = max(0.0, min(80.0, float(data.get("hb_jitter_pct") if data.get("hb_jitter_pct") is not None else 20.0)))
        except Exception:
            self.hb_jitter_pct = 20.0
        self.auto_resume_other_login = data.get("auto_resume_other_login", True) is not False
        self.auto_keepalive_on_login = data.get("auto_keepalive_on_login", True) is not False
        try:
            self.other_login_retry_min = max(1.0, min(120.0, float(data.get("other_login_retry_min") or 2.0)))
        except Exception:
            self.other_login_retry_min = 2.0
        self.status_interval = float(data.get("status_interval") or 30.0)
        self.sc_refresh_interval = float(data.get("sc_refresh_interval") or 180.0)
        self.password = dpapi_decrypt(str(data.get("password_enc") or ""))
        register_secret(self.password)

        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        self.state_path = CACHE_DIR / f"account_{self.id}.json"
        cached = core.load_state(self.state_path)
        device_id = str(cached.get("device_id") or data.get("device_id") or "") or ("WIN-" + secrets.token_hex(8).upper())
        self.soho = ThreadSafeSohoClient(username=self.username, device_id=device_id)
        # 底层 api_request 的 4017 静默重登依赖 soho.password；必须与 AccountRuntime.password 保持同步
        self.soho.password = self.password or None
        self.soho.log_aid = self.id
        self.data_device_id = device_id

        self.state = "offline"        # offline | logging_in | online | need_captcha | error
        self.state_msg = "尚未登录"
        self.captcha_img = ""
        self.captcha_rc = ""
        self.user_name = str(cached.get("user_name") or "")

        self.vms_cache: List[dict] = []
        self.vms_ts: float = 0.0
        self.disconnect_cache: Dict[str, Tuple[float, str]] = {}
        self.remain_hist: Dict[str, List[Tuple[float, float]]] = {}
        self.line_summary_cache: Dict[str, Any] = self._compute_line_summary([])
        self.last_line_sig: Optional[Tuple[int, int, int]] = None
        self.remain_polls: Dict[str, int] = {}                       # str(usid) -> 随列表同步次数

        self.targets: Dict[Any, Dict[str, Any]] = {}   # usid -> target dict
        self.saved_targets: Dict[str, str] = dict(data.get("enabled_saved") or {})  # str(usid) -> mode
        self.manual_results: Dict[Any, Dict[str, Any]] = {}

        self.sc_map: Dict[Any, Tuple[WebScSession, threading.Event, threading.Thread]] = {}
        self.sc_prep_lock = threading.Lock()
        self.sc_prep_ts: Dict[str, float] = {}
        self.zte_map: Dict[Any, Tuple[core.ZteSdkSession, threading.Thread]] = {}

        self.loop_thread: Optional[threading.Thread] = None
        self.loop_stop = threading.Event()
        self.auth_expired = False
        self.op_lock = threading.RLock()
        self.stats = {"hb_ok": 0, "hb_lock": 0, "hb_err": 0}

        self.args_ns = types.SimpleNamespace(
            sc_refresh_interval=self.sc_refresh_interval,
            sdk_reconnect_interval=30.0,
            no_pause_on_other_login=False,
        )

    # ── 持久化 ──

    def to_store_dict(self) -> Dict[str, Any]:
        with self.op_lock:
            enabled_saved = {
                str(k): v.get("mode", "auto") for k, v in list(self.targets.items())
                if not v.get("paused") or v.get("pause_kind") == "other_login"
            }
            hb_iv, st_iv, sc_iv = self.hb_interval, self.status_interval, self.sc_refresh_interval
            hb_jit = self.hb_jitter_pct
            remark, password = self.remark, self.password
            vm_aliases = dict(self.vm_aliases)
            auto_ol, ol_min = self.auto_resume_other_login, self.other_login_retry_min
            auto_ka_login = self.auto_keepalive_on_login
        return {
            "id": self.id,
            "username": self.username,
            "sms_phone": self.sms_phone,
            "sub_account": self.sub_account,
            "remark": remark,
            "vm_aliases": vm_aliases,
            "hb_interval": hb_iv,
            "hb_jitter_pct": hb_jit,
            "status_interval": st_iv,
            "sc_refresh_interval": sc_iv,
            "auto_resume_other_login": auto_ol,
            "auto_keepalive_on_login": auto_ka_login,
            "other_login_retry_min": ol_min,
            "device_id": self.soho.device_id,
            "password_enc": dpapi_encrypt(password) if password else "",
            "enabled_saved": enabled_saved,
        }

    def _save_token_cache(self) -> None:
        core.save_state(self.state_path, {
            "device_id": self.soho.device_id,
            "user_id": self.soho.user_id,
            "soho_token": self.soho.soho_token,
            "user_name": self.soho.user_name,
        })

    # ── 登录 ──

    def start_login_async(self, password: str = "", captcha_code: str = "") -> Tuple[bool, str]:
        need_save = False
        with self.op_lock:
            if self.state == "logging_in":
                return False, "正在登录中，请稍候"
            if password:
                self.password = password
                self.soho.password = password
                register_secret(password)
                need_save = True
            if not self.password:
                cached = core.load_state(self.state_path)
                if not (cached.get("soho_token") and cached.get("user_id")):
                    return False, "该账号未保存密码且无可用缓存凭证，请使用短信验证码登录"
            if self.captcha_img and not captcha_code:
                return False, "请填写图形验证码"
            # 在启动线程之前就在锁内占位为 logging_in，杜绝并发点击产生多个 _do_login 线程
            self.state = "logging_in"
            self.state_msg = "正在准备登录..."
            pwd_snap, rc_snap = self.password, self.captcha_rc
            th = threading.Thread(target=self._do_login, args=(pwd_snap, captcha_code, rc_snap),
                                  daemon=True, name=f"login-{self.id}")
            th.start()
        if need_save:
            try:
                self.store.save()
            except Exception as e:
                log.warning("保存账号配置失败：%s", e)
        return True, "已开始登录"

    def _do_login(self, password: str, vc: str, rc: str) -> None:
        with LogScope(aid=self.id, usid=""):
            self._do_login_inner(password, vc, rc)

    def _do_login_inner(self, password: str, vc: str, rc: str) -> None:
        with self.op_lock:
            self.state = "logging_in"
            self.state_msg = "正在向移动云电脑平台登录..."
        log.info("[账号 %s] 开始登录（子账号=%s）", self.username, self.sub_account)
        try:
            # 若网页未要求输入验证码且本地有未过期 token，先尝试免密恢复
            if not vc:
                cached = core.load_state(self.state_path)
                if cached.get("soho_token") and cached.get("user_id"):
                    self.soho.soho_token = str(cached["soho_token"])
                    self.soho.user_id = str(cached["user_id"])
                    self.soho.user_name = str(cached.get("user_name") or self.username)
                    register_secret(self.soho.soho_token)
                    try:
                        self.soho.bootstrap_body_key(force=True)
                        probe = self.soho.list_cloud_pcs()
                        if probe:
                            self.user_name = self.soho.user_name
                            self.captcha_img = ""
                            self.captcha_rc = ""
                            log.info("[账号 %s] 复用未过期登录凭证成功，直接进入控制台。", self.username)
                            self._on_login_ok()
                            return
                    except Exception as e:
                        log.info("[账号 %s] 缓存凭证不可用，改走账号密码登录：%s", self.username, e)
                    self.soho.soho_token = ""
                    self.soho.user_id = ""

            if not password:
                with self.op_lock:
                    self.state = "error"
                    self.state_msg = "未保存密码且缓存凭证已失效：请用下方「短信验证码登录」「扫码登录」或导入官方客户端凭证"
                log.warning("[账号 %s] 无密码账号缓存凭证登录失败，等待用户用短信验证码重新登录", self.username)
                return
            info, err = soho_login_once(self.soho, self.username, password, self.sub_account, vc, rc)
            if info is not None:
                self.captcha_img = ""
                self.captcha_rc = ""
                self._save_token_cache()
                self._on_login_ok()
                return
            assert err is not None
            with self.op_lock:
                if err.get("need_captcha"):
                    self.state = "need_captcha"
                    self.captcha_img = err["captcha_img"]
                    self.captcha_rc = err["random_code"]
                    self.state_msg = err["msg"]
                else:
                    self.state = "error"
                    self.state_msg = err["msg"]
            log.warning("[账号 %s] %s", self.username, self.state_msg)
        except Exception as e:
            with self.op_lock:
                self.state = "error"
                self.state_msg = f"登录异常：{type(e).__name__}: {e}"
            log.exception("[账号 %s] 登录异常", self.username)

    def refresh_captcha(self) -> None:
        img_uri, new_rc = fetch_captcha_payload(self.soho)
        with self.op_lock:
            self.captcha_img = img_uri
            self.captcha_rc = new_rc
            self.state = "need_captcha"
            self.state_msg = "平台要求输入图形验证码（已刷新）"

    @staticmethod
    def _default_login_ka_mode(vm: dict) -> str:
        """登录自动开启保活时的默认模式：中兴 ZTE 默认仅心跳 hb 免弹窗；川云等其它线路默认 auto 纯 HTTP 无窗保活。"""
        spu = str((vm or {}).get("spuCode") or "").strip()
        return "hb" if spu.startswith("zte-") else "auto"

    def _on_login_ok(self) -> None:
        with self.op_lock:
            self.state = "online"
            self.state_msg = "已上线"
            self.auth_expired = False
            self.user_name = self.soho.user_name
        self.soho.last_auth_error = None
        self._save_token_cache()
        log.info("[账号 %s] 登录成功，平台账号=%s，userId=%s", self.username, self.user_name, self.soho.user_id)
        try:
            self.soho.system_settings()
        except Exception:
            pass
        self.refresh_vms()
        # 每一代保活循环持有独立的 stop Event：旧循环只会停在自己的 Event 上，
        # 即使旧线程还没退出就立刻重登，也保证新循环一定被拉起且不会互相吞掉停止信号。
        with self.op_lock:
            old_th = self.loop_thread
            if old_th and old_th.is_alive():
                self.loop_stop.set()
            new_stop = threading.Event()
            self.loop_stop = new_stop
            new_th = threading.Thread(target=self._worker_loop, args=(new_stop,), daemon=True,
                                      name=f"acct-loop-{self.id}")
            self.loop_thread = new_th
            new_th.start()

        # 登录自动开启保活 + 恢复上次正在保活的机器（优先用当前内存 targets，避免启动后改过目标仍按旧 saved_targets 恢复）
        # auto_keepalive_on_login 默认开启：自动将所有「正在运行中」的云电脑纳入智能保活，同时保留已保存目标；原本关机的未保存机器不擅自开机。
        with self.op_lock:
            desired = self._desired_saved_map_locked() if self.targets else dict(self.saved_targets)
            auto_ka_login = bool(self.auto_keepalive_on_login)
        if auto_ka_login:
            added_run = 0
            zte_hb_added = 0
            for v in list(self.vms_cache):
                try:
                    if core.is_vm_running_status(v.get("vmStatus"), str(v.get("vmStatusShow") or "")):
                        sid = str(v.get("userServiceId"))
                        if sid and sid not in desired:
                            dm = self._default_login_ka_mode(v)
                            desired[sid] = dm
                            added_run += 1
                            if dm == "hb":
                                zte_hb_added += 1
                except Exception:
                    pass
            if added_run:
                log.info("[账号 %s] 登录自动开启保活：自动纳入 %d 台运行中的云电脑（其中中兴 ZTE 默认仅心跳 hb %d 台、川云等默认 auto %d 台）",
                         self.username, added_run, zte_hb_added, added_run - zte_hb_added)
        if desired:
            vms_by_id = {v.get("userServiceId"): v for v in list(self.vms_cache)}
            pairs = []
            for sid, mode in list(desired.items()):
                matched_usid = None
                for usid in vms_by_id:
                    if str(usid) == str(sid):
                        matched_usid = usid
                        break
                if matched_usid is not None:
                    pairs.append((matched_usid, mode))
            if pairs:
                log.info("[账号 %s] 自动恢复上次保活目标 %d 台", self.username, len(pairs))
                try:
                    self.start_targets([p[0] for p in pairs], mode=None, per_modes={p[0]: p[1] for p in pairs})
                except Exception as e:
                    log.warning("[账号 %s] 自动恢复保活目标失败：%s", self.username, e)

    def send_sms_code(self, phone: str) -> Dict[str, Any]:
        """通过本账号会话发送短信验证码（与短信登录共用 device_id 与连接，服务端最不容易拦截）。"""
        phone = validate_phone_number(phone)
        now = time.time()
        wait = 60.0 - (now - self._sms_last_sent_ts)
        if wait > 0:
            return {"ok": False, "msg": f"刚发送过验证码，请 {int(wait) + 1} 秒后再试（也可先查看手机短信）"}
        try:
            res = send_sms_via_client(self.soho, phone)
        except Exception as e:
            return {"ok": False, "msg": f"发送验证码异常：{e}"}
        if res.get("ok"):
            self._sms_last_sent_ts = now
            self.sms_phone = phone
            try:
                self.store.save()
            except Exception:
                pass
            log.info("[账号 %s] 已向手机号 %s 发送登录短信验证码", self.username, mask_phone(phone))
        return res

    def sms_login_async(self, phone: str, sms_code: str) -> Tuple[bool, str]:
        phone = validate_phone_number(phone)
        sms_code = str(sms_code or "").strip()
        if not sms_code.isdigit() or not (4 <= len(sms_code) <= 8):
            raise BadRequestError("短信验证码应为 4~8 位数字")
        with self.op_lock:
            if self.state == "logging_in":
                return False, "正在登录中，请稍候"
            self.state = "logging_in"
            self.state_msg = "正在通过短信验证码登录..."
            self.captcha_img = ""
            self.sms_phone = phone
        threading.Thread(target=self._do_sms_login, args=(phone, sms_code), daemon=True,
                         name=f"sms-login-{self.id}").start()
        return True, "正在使用短信验证码登录..."

    def _do_sms_login(self, phone: str, sms_code: str) -> None:
        with LogScope(aid=self.id, usid=""):
            self._do_sms_login_inner(phone, sms_code)

    def _do_sms_login_inner(self, phone: str, sms_code: str) -> None:
        try:
            info = sms_login_via_client(self.soho, phone, sms_code)
            self.apply_sms_login_info(info)
        except Exception as e:
            msg = str(e)
            with self.op_lock:
                self.state = "error"
                self.state_msg = f"短信登录失败：{msg}"
            log.warning("[账号 %s] 短信登录失败：%s", self.username, msg)
            return
        try:
            self._on_login_ok()
            try:
                self.store.save()
            except Exception:
                pass
        except Exception as e:
            with self.op_lock:
                self.state = "error"
                self.state_msg = f"登录后初始化失败：{e}"

    def apply_sms_login_info(self, info: dict) -> None:
        """把短信/扫码登录返回的用户信息写入当前 SohoClient。"""
        soho = self.soho
        soho.soho_token = str(info.get("sohoToken") or "")
        soho.last_auth_error = None
        soho.user_id = str(info.get("userId") or "")
        soho.user_name = str(info.get("username") or info.get("phone") or self.sms_phone or self.username)
        register_secret(soho.soho_token)
        with self.op_lock:
            self.captcha_img = ""
            self.captcha_rc = ""

    def logout_account(self) -> None:
        with self.op_lock:
            self.loop_stop.set()
            for usid in list(self.targets.keys()):
                self._stop_subsessions_locked(usid)
            self.targets.clear()
            self.saved_targets.clear()
            self.vms_cache = []
            self.captcha_img = ""
            self.captcha_rc = ""
            self.manual_results.clear()
            self.soho.soho_token = ""
            self.soho.user_id = ""
            self.state = "offline"
            self.state_msg = "已退出登录并停止全部保活"
        self.store.save()
        # 删除本账号缓存的 token，避免下次点登录又拿旧 token 自动上线
        try:
            atomic_write_text(self.state_path, "{}")
        except Exception:
            pass
        log.info("[账号 %s] 已退出并停止该账号全部保活任务（未调用 pc_logout，不关闭云电脑）", self.username)

    # ── 云电脑列表与状态缓存 ──

    def _mark_auth_expired(self, code: Any, msg: str) -> None:
        changed = False
        with self.op_lock:
            if not self.auth_expired or self.state == "online":
                changed = True
            self.auth_expired = True
            self.state = "error"
            self.state_msg = (
                f"登录状态已失效（code={code} {str(msg or '')[:80]}）。常见原因：在官方客户端设置/修改了登录密码，或在其他设备登录挤掉了会话。"
                "后台保活已临时挂起（原保活目标已保留）。请在下方用密码登录、短信验证码或扫码重新登录，成功后会自动恢复原来的保活。"
            )
            self.loop_stop.set()
            sub_keys = list(dict.fromkeys(list(self.sc_map.keys()) + list(self.zte_map.keys())))
            for uid in sub_keys:
                try:
                    self._stop_subsessions_locked(uid)
                except Exception:
                    pass
            kept_cnt = len(self.targets) or len(self.saved_targets)
        if changed:
            log.warning("[登录失效 %s] code=%s msg=%s（已临时挂起保活并保留 %d 个保活目标、停止后台子会话，重新登录后自动恢复）",
                        self.username, code, str(msg or "")[:80], kept_cnt)
            try:
                get_push_mgr().on_auth_expired_event(self, code, str(msg or ""))
            except Exception:
                pass

    def refresh_vms(self) -> List[dict]:
        vms = self.soho.list_cloud_pcs()
        err = getattr(self.soho, "last_list_error", None)
        if err:
            code, msg = err
            auth_err = getattr(self.soho, "last_auth_error", None)
            if code in core.UNTOKEN_CODES or code == getattr(core, "H5_LOGINED_CODE", 4201):
                self._mark_auth_expired(code, str(msg or ""))
            elif auth_err:
                self._mark_auth_expired(auth_err[0], str(auth_err[1] or ""))
            else:
                log.warning("[列表刷新 %s] 拉取失败（保留上次缓存列表 %d 台）：code=%s %s",
                            self.username, len(self.vms_cache), code, msg)
            with self.op_lock:
                return list(self.vms_cache)
        with self.op_lock:
            self.vms_cache = vms
            self.vms_ts = time.time()
            try:
                ls = self._compute_line_summary(vms)
                prev_label = str(self.line_summary_cache.get("label") or "未识别")
                self.line_summary_cache = ls
                sig = (int(ls["sc_count"]), int(ls["zte_count"]), int(ls["other_count"]))
                if ls["total"] > 0 and sig != self.last_line_sig:
                    if self.last_line_sig is None:
                        log.info("[线路识别 %s] 自动识别为 %s（%s，spuCode=%s）→ %s",
                                 self.username, ls["label"], ls["detail"],
                                 "/".join(ls["spu_codes"]) or "无", ls["hint"])
                    else:
                        log.info("[线路变更 %s] 云电脑线路构成变化：%s → %s（spuCode=%s）",
                                 self.username, prev_label, ls["detail"],
                                 "/".join(ls["spu_codes"]) or "无")
                    self.last_line_sig = sig
            except Exception:
                pass
            try:
                self._record_remain_samples_locked(vms)
            except Exception:
                pass
            if self.auth_expired and self.soho.soho_token and self.state == "online":
                self.auth_expired = False
        return vms

    @staticmethod
    def _compute_line_summary(vms: List[dict]) -> Dict[str, Any]:
        """按每台机器 spuCode 汇总账号线路（sc- 川云 / zte- 中兴），支持单一线路或混合线路。"""
        sc_n = zte_n = other_n = 0
        spus: List[str] = []
        for v in (vms or []):
            spu = str(v.get("spuCode") or "").strip()
            if spu and spu not in spus:
                spus.append(spu)
            if spu.startswith("sc-"):
                sc_n += 1
            elif spu.startswith("zte-"):
                zte_n += 1
            else:
                other_n += 1
        total = sc_n + zte_n + other_n
        if total == 0:
            kind, label, detail = "unknown", "线路待识别", "登录后自动拉取列表识别"
            hint = "登录后按每台 spuCode 自动识别川云 SC / 中兴 ZTE"
        elif sc_n and zte_n:
            kind, label = "mixed", "混合线路"
            detail = f"川云 {sc_n} 台 + 中兴 {zte_n} 台" + (f" + 其它 {other_n} 台" if other_n else "")
            hint = "混合账号按每台机器 spuCode 各自分流：川云纯 HTTP 无窗，中兴 SDK 窗口"
        elif sc_n and not zte_n and not other_n:
            kind, label, detail = "sc", "川云 SC", f"川云 SC {sc_n} 台"
            hint = "川云 SC：auto 走纯 HTTP 心跳+会话续租，不弹桌面窗口、不占客户端桌面会话"
        elif zte_n and not sc_n and not other_n:
            kind, label, detail = "zte", "中兴 ZTE", f"中兴 ZTE {zte_n} 台"
            hint = "中兴 ZTE：auto 走官方 SDK 拉起桌面小窗保活（可切「仅心跳」免弹窗）"
        else:
            kind, label, detail = "other", "其它线路", (f"川云 {sc_n} 台 " if sc_n else "") + (f"中兴 {zte_n} 台 " if zte_n else "") + f"其它 {other_n} 台"
            detail = detail.strip()
            hint = "部分机器 spuCode 非 sc-/zte- 前缀，auto 对未知线路仅做 HTTP 心跳"
        return {
            "kind": kind,
            "label": label,
            "detail": detail,
            "hint": hint,
            "sc_count": sc_n,
            "zte_count": zte_n,
            "other_count": other_n,
            "total": total,
            "spu_codes": spus[:4],
        }

    def _record_remain_samples_locked(self, vms: List[dict]) -> None:
        now = time.time()
        cutoff = now - 6 * 3600.0
        for v in vms:
            uid = v.get("userServiceId")
            if uid is None:
                continue
            k = str(uid)
            self.remain_polls[k] = self.remain_polls.get(k, 0) + 1
            raw = v.get("remainDurationTime")
            if raw is None or isinstance(raw, bool) or not isinstance(raw, (int, float)):
                continue
            lst = [(t, val) for (t, val) in self.remain_hist.get(k, []) if t >= cutoff]
            lst.append((now, float(raw)))
            if len(lst) > 300:
                lst = lst[-300:]
            self.remain_hist[k] = lst

    @staticmethod
    def _num_out(x: float) -> Any:
        return int(x) if abs(x - round(x)) < 1e-6 else round(x, 1)

    def _remain_info_locked(self, v: dict, now: float) -> Dict[str, Any]:
        raw = v.get("remainDurationTime")
        val = float(raw) if (raw is not None and not isinstance(raw, bool) and isinstance(raw, (int, float))) else None
        k = str(v.get("userServiceId"))
        pts = self.remain_hist.get(k, [])
        delta_prev = None
        prev_ago_sec = None
        if val is not None and len(pts) >= 2:
            delta_prev = self._num_out(val - pts[-2][1])
            prev_ago_sec = int(max(0, round(now - pts[-2][0])))
        win_delta = None
        win_min = 0
        win_full_30m = False
        if val is not None and pts:
            base = None
            for (t, vv) in pts:
                if t <= now - 1800.0:
                    base = (t, vv)
                else:
                    break
            if base is None:
                base = pts[0]
            span_sec = max(0.0, now - base[0])
            win_min = int(round(span_sec / 60.0))
            if span_sec >= 45.0 and win_min < 1:
                win_min = 1
            if span_sec >= 45.0:
                win_delta = self._num_out(val - base[1])
            win_full_30m = span_sec >= 1740.0
        unit = v.get("durationUnit")
        ded = v.get("deducting")
        return {
            "value": self._num_out(val) if val is not None else None,
            "unit": unit if (unit is None or isinstance(unit, (int, str))) else str(unit),
            "deducting": ded if (ded is None or isinstance(ded, (int, str))) else str(ded),
            "polls": self.remain_polls.get(k, 0),
            "samples": len(pts),
            "delta_prev": delta_prev,
            "prev_ago_sec": prev_ago_sec,
            "win_delta": win_delta,
            "win_min": win_min,
            "win_full_30m": win_full_30m,
        }

    def cached_vm_status(self, usid: Any) -> Tuple[Any, str]:
        with self.op_lock:
            if time.time() - self.vms_ts < 30.0:
                for v in self.vms_cache:
                    if v.get("userServiceId") == usid:
                        return v.get("vmStatus"), str(v.get("vmStatusShow") or "")
        return None, ""

    def find_vm(self, usid: Any) -> Optional[dict]:
        for v in self.vms_cache:
            if v.get("userServiceId") == usid or str(v.get("userServiceId")) == str(usid):
                return v
        return None

    # ── 保活控制 ──

    def _desired_saved_map_locked(self) -> Dict[str, str]:
        return {
            str(k): v.get("mode", "auto") for k, v in list(self.targets.items())
            if not v.get("paused") or v.get("pause_kind") == "other_login"
        }

    def _sync_saved_targets_locked(self) -> None:
        self.saved_targets = self._desired_saved_map_locked()

    def start_targets(self, usids: List[Any], mode: Optional[str] = "auto",
                      per_modes: Optional[Dict[Any, str]] = None) -> Dict[str, Any]:
        # 先在锁外刷新云电脑列表，避免慢 HTTP 请求长时间占用 op_lock 卡死网页快照与 SC 状态查询
        with self.op_lock:
            if self.state != "online":
                raise RuntimeError("账号尚未在线，请先完成登录")
            need_refresh = time.time() - self.vms_ts > 20.0 or not self.vms_cache
        if need_refresh:
            self.refresh_vms()

        with self.op_lock:
            if self.state != "online":
                raise RuntimeError("账号尚未在线，请先完成登录")
            results: Dict[str, str] = {}
            for raw_id in usids:
                vm = self.find_vm(raw_id)
                if not vm:
                    results[str(raw_id)] = "账号下未找到该云电脑"
                    continue
                usid = vm.get("userServiceId")
                m = (per_modes or {}).get(usid, mode) or mode or "auto"
                if m not in ("auto", "hb"):
                    m = "auto"
                prev = self.targets.get(usid)
                already_same = bool(prev and prev.get("mode") == m and not prev.get("paused"))
                if prev and prev.get("mode") != m:
                    # 模式切换时停掉旧模式的子会话，避免心跳模式和 SDK 模式叠加
                    self._stop_subsessions_locked(usid)
                self.targets[usid] = {
                    "mode": m,
                    "paused": False,
                    "pause_reason": "",
                    "pause_kind": "",
                    "next_resume_ts": 0.0,
                    "added_ts": (prev or {}).get("added_ts") or time.time(),
                    "hb_ok": (prev or {}).get("hb_ok", 0),
                    "hb_lock": (prev or {}).get("hb_lock", 0),
                    "hb_err": (prev or {}).get("hb_err", 0),
                    "last_hb_ts": (prev or {}).get("last_hb_ts", 0.0),
                    "next_hb_ts": float((prev or {}).get("next_hb_ts") or 0.0) if already_same else 0.0,
                    "last_hb_code": (prev or {}).get("last_hb_code"),
                    "last_hb_msg": (prev or {}).get("last_hb_msg", ""),
                    "note": "",
                }
                if m == "hb":
                    self._stop_subsessions_locked(usid)
                results[str(usid)] = "已在保活中" if already_same else "已开启"
            self._sync_saved_targets_locked()
            self._sync_subsessions_locked()
            ok_n = sum(1 for r in results.values() if r == "已开启")
            same_n = sum(1 for r in results.values() if r == "已在保活中")
            miss_n = len(results) - ok_n - same_n
            target_cnt = len(self.targets)
            mparts: List[str] = []
            if ok_n:
                mparts.append(f"已开启 {ok_n} 台保活")
            if same_n:
                mparts.append(f"{same_n} 台原本就在保活中（无需重复开启）")
            if miss_n:
                mparts.append(f"{miss_n} 台未找到/未开启")
            msg = "，".join(mparts) if mparts else "未指定有效的云电脑"
        # 必须在释放 self.op_lock 后再写盘：save() 会遍历所有账号获取各自 op_lock，锁内写盘会导致多账号交叉死锁
        self.store.save()
        log.info("[保活目标更新 %s] 目标数=%d，模式=%s，本次操作=%s", self.username, target_cnt, mode, results)
        return {"ok": True, "results": results, "msg": msg}

    def stop_targets(self, usids: List[Any]) -> Dict[str, Any]:
        with self.op_lock:
            stopped = []
            not_running = []
            for raw_id in usids:
                target_usid = None
                for uid in self.targets:
                    if uid == raw_id or str(uid) == str(raw_id):
                        target_usid = uid
                        break
                if target_usid is not None:
                    self._stop_subsessions_locked(target_usid)
                    self.targets.pop(target_usid, None)
                    stopped.append(str(target_usid))
                else:
                    not_running.append(str(raw_id))
            self._sync_saved_targets_locked()
            target_cnt = len(self.targets)
        # 释放 op_lock 后再写盘，避免多账号并发启停互相等待对方 op_lock 造成死锁
        self.store.save()
        log.info("[停止保活 %s] 本次请求 %d 台，实际停止 %d 台（%s），原本未在保活 %d 台（不关机云电脑）",
                 self.username, len(usids), len(stopped), ",".join(stopped) or "无", len(not_running))
        msg = f"已停止 {len(stopped)} 台云电脑的保活（云电脑本身不关机）" if stopped else "所选机器当前均未开启保活，无需停止"
        if stopped and not_running:
            msg += f"（其中 {len(not_running)} 台原本就未在保活）"
        return {"ok": True, "stopped": stopped, "not_running": not_running, "msg": msg}

    def resume_targets(self, usids: List[Any]) -> None:
        with self.op_lock:
            for uid in list(self.targets.keys()):
                if uid in usids or str(uid) in {str(x) for x in usids}:
                    self.targets[uid]["paused"] = False
                    self.targets[uid]["pause_reason"] = ""
                    self.targets[uid]["pause_kind"] = ""
                    self.targets[uid]["next_resume_ts"] = 0.0
                    self.targets[uid]["next_hb_ts"] = 0.0
            self._sync_saved_targets_locked()
            self._sync_subsessions_locked()
        # 释放 op_lock 后再写盘，避免多账号交叉锁死
        self.store.save()

    def manual_heartbeat(self, usids: List[Any]) -> None:
        def work() -> None:
            for raw_id in usids:
                with self.op_lock:
                    target_usid = None
                    for uid in list(self.targets.keys()):
                        if str(uid) == str(raw_id):
                            target_usid = uid
                            break
                    usid = target_usid if target_usid is not None else raw_id
                try:
                    vm_info = self.find_vm(usid) or {}
                    cur_st = vm_info.get("vmStatus")
                    show_st = str(vm_info.get("vmStatusShow") or "")
                    if cur_st is not None and not core.is_vm_running_status(cur_st, show_st) and (time.time() - float(self.vms_ts or 0.0)) > 15.0:
                        try:
                            self.refresh_vms()
                        except Exception:
                            pass
                        vm_info = self.find_vm(usid) or vm_info
                        cur_st = vm_info.get("vmStatus")
                        show_st = str(vm_info.get("vmStatusShow") or "")
                    if cur_st is not None and not core.is_vm_running_status(cur_st, show_st):
                        label = show_st or ("未启动" if cur_st == 0 else f"未就绪({cur_st})")
                        with self.op_lock:
                            self.manual_results[str(usid)] = {
                                "ts": time.time(), "code": "off",
                                "msg": f"机器当前为「{label}」状态，已拦截未发送心跳（关机/未就绪时平台心跳结果无意义）"
                            }
                        log.info("[手动测心跳拦截-未运行 %s usid=%s] 当前状态「%s」(vmStatus=%s)，未向平台发送空心跳", self.username, usid, label, cur_st)
                        continue
                    with LogScope(aid=self.id, usid=str(usid)):
                        d = self.soho.heartbeat(usid)
                        code = d.get("code")
                        msg = str(d.get("msg") or "")
                        log.info("[手动测心跳 %s usid=%s] code=%s msg=%s", self.username, usid, code, msg[:120])
                    now_m = time.time()
                    resumed_now = False
                    need_save_m = False
                    is_ok_hb = (code == core.CODE_SUCCESS) or (code in core.LOCK_SCREEN_CODES)
                    with self.op_lock:
                        self.manual_results[str(usid)] = {"ts": now_m, "code": code, "msg": msg}
                        if target_usid is not None and target_usid in self.targets:
                            tgt = self.targets[target_usid]
                            tgt["last_hb_ts"] = now_m
                            tgt["last_hb_code"] = code
                            tgt["last_hb_msg"] = msg[:120]
                            if code == core.CODE_SUCCESS:
                                tgt["hb_ok"] = int(tgt.get("hb_ok") or 0) + 1
                                self.stats["hb_ok"] = int(self.stats.get("hb_ok") or 0) + 1
                            elif code in core.LOCK_SCREEN_CODES:
                                tgt["hb_lock"] = int(tgt.get("hb_lock") or 0) + 1
                                self.stats["hb_lock"] = int(self.stats.get("hb_lock") or 0) + 1
                            elif code == core.CODE_OTHER_LOGIN:
                                tgt["hb_err"] = int(tgt.get("hb_err") or 0) + 1
                                self.stats["hb_err"] = int(self.stats.get("hb_err") or 0) + 1
                            if is_ok_hb and tgt.get("paused") and tgt.get("pause_kind") == "other_login":
                                tgt["paused"] = False
                                tgt["pause_kind"] = ""
                                tgt["pause_reason"] = ""
                                tgt["next_resume_ts"] = 0.0
                                tgt["next_hb_ts"] = now_m + self._next_hb_interval_sec()
                                need_save_m = True
                                resumed_now = True
                                if str(tgt.get("mode")) == "auto":
                                    self._sync_subsessions_locked()
                    if need_save_m:
                        self.store.save()
                    if resumed_now:
                        log.info("[手动测心跳恢复 %s] usid=%s 手动心跳已测通（code=%s），已自动解除占用暂歇并恢复 %s 保活",
                                 self.username, usid, code, "开机" if (self.targets.get(target_usid) or {}).get("mode") == "auto" else "仅心跳")
                except Exception as e:
                    with self.op_lock:
                        self.manual_results[str(usid)] = {"ts": time.time(), "code": -1, "msg": str(e)[:120]}

        threading.Thread(target=work, daemon=True, name=f"hbnow-{self.id}").start()

    def _ensure_sc_session_locked(self, usid: Any, vm: dict) -> None:
        cur = self.sc_map.get(usid)
        if cur and cur[2].is_alive():
            return
        ev = threading.Event()
        sess = WebScSession(self, self.soho, vm, ev, self.args_ns)
        th = threading.Thread(target=lambda fn=sess.run, a=self.id, u=usid: _run_scoped(fn, a, u), daemon=True, name=f"sc-http-{usid}")
        self.sc_map[usid] = (sess, ev, th)
        th.start()

    def _ensure_zte_session_locked(self, usid: Any, vm: dict) -> None:
        cur = self.zte_map.get(usid)
        if cur and cur[1].is_alive():
            return
        sdk_paths, bridge_js = get_zte_sdk_shared()
        sess = core.ZteSdkSession(self.soho, vm, sdk_paths, bridge_js, self.args_ns)
        th = threading.Thread(target=lambda fn=sess.run, a=self.id, u=usid: _run_scoped(fn, a, u), daemon=True, name=f"zte-sdk-{usid}")
        self.zte_map[usid] = (sess, th)
        th.start()

    def _stop_subsessions_locked(self, usid: Any) -> None:
        sc_item = self.sc_map.pop(usid, None)
        if sc_item:
            sess, ev, th = sc_item
            ev.set()
            sess.stop_event.set()

            def cleanup_sc(s: WebScSession = sess, t: threading.Thread = th) -> None:
                t.join(timeout=8.0)
                try:
                    if s.sp.session:
                        s.sp.session.close()
                except Exception:
                    pass

            threading.Thread(target=cleanup_sc, daemon=True, name=f"sc-clean-{usid}").start()

        zte_item = self.zte_map.pop(usid, None)
        if zte_item:
            sess, th = zte_item
            sess.stop_event.set()

            def cleanup_zte(s: core.ZteSdkSession = sess, t: threading.Thread = th) -> None:
                t.join(timeout=8.0)
                if t.is_alive():
                    try:
                        s._kill_bridge(graceful=True)
                    except Exception:
                        pass

            threading.Thread(target=cleanup_zte, daemon=True, name=f"zte-clean-{usid}").start()
            self._schedule_zte_pc_logout(usid)

    def _schedule_zte_pc_logout(self, uid: Any) -> None:
        """中兴 auto 桌面会话断开后，后台延时调用官方同款 logout/v2 清理平台残留登录设备标记（防假 4043）。"""
        def work() -> None:
            for delay_s in (3.0, 15.0):
                if self.loop_stop.wait(timeout=delay_s):
                    return
                with self.op_lock:
                    if self.state != "online":
                        return
                    t = self.targets.get(uid)
                    # 用户若已重新开启 auto 桌面连接或已有新 ZTE 桥接，绝不能注销其会话
                    if (t is not None and str(t.get("mode")) == "auto" and not t.get("paused")) or uid in self.zte_map:
                        return
                try:
                    r = self.soho.api_request("/cc/cloudPc/logout/v2", {"userServiceId": uid})
                    log.info("[中兴断开注销设备 %s] usid=%s logout/v2 code=%s msg=%s（对齐官方断开流程，清理残留登录标记防假4043）",
                             self.username, uid, r.get("code"), str(r.get("msg") or "")[:80])
                except Exception as e:
                    log.warning("[中兴断开注销设备异常 %s] usid=%s err=%s", self.username, uid, str(e)[:100])
            with self.op_lock:
                t = self.targets.get(uid)
                need_probe = bool(t is not None and str(t.get("mode")) == "hb" and t.get("paused") and t.get("pause_kind") == "other_login")
            if need_probe:
                try:
                    self._heartbeat_one_inner(uid, is_probe=True)
                except Exception:
                    pass
        threading.Thread(target=work, daemon=True, name=f"zte-logout-{self.id}-{uid}").start()

    def _sync_subsessions_locked(self) -> None:
        # 停掉已不在 targets 或已改模式的残留子会话（注意：HTTP 心跳因 4043 暂停不影响 SC 纯 HTTP 保活线程）
        for usid in list(self.sc_map.keys()):
            t = self.targets.get(usid)
            if not t or t["mode"] != "auto":
                self._stop_subsessions_locked(usid)
        for usid in list(self.zte_map.keys()):
            t = self.targets.get(usid)
            if not t or t["mode"] != "auto":
                self._stop_subsessions_locked(usid)

        # 检查永久失败并回填状态（ZTE SDK 若只是 4043 被客户端占用，同样走自动恢复；被禁用/7000079 则不自动重试）
        for usid, (sess, th) in list(self.zte_map.items()):
            if sess.blocked_reason:
                t = self.targets.get(usid)
                if t:
                    t["note"] = sess.blocked_reason
                    t["paused"] = True
                    t["pause_reason"] = sess.blocked_reason
                    t["last_hb_msg"] = ""
                    is_occ = ("4043" in sess.blocked_reason or "其他设备" in sess.blocked_reason) and "禁用" not in sess.blocked_reason
                    t["pause_kind"] = "other_login" if is_occ else "zte_blocked"
                    t["next_resume_ts"] = (time.time() + self.other_login_retry_min * 60.0) if (is_occ and self.auto_resume_other_login) else 0.0
                    log.error("[ZTE目标暂停 %s] %s (kind=%s)", usid, sess.blocked_reason, t["pause_kind"])
                self.zte_map.pop(usid, None)

        # 为新的 auto 目标补齐 SC / ZTE 会话
        for usid, t in self.targets.items():
            if t["paused"] or t["mode"] != "auto":
                continue
            vm = self.find_vm(usid)
            if not vm:
                continue
            spu = str(vm.get("spuCode") or "")
            if spu.startswith("sc-"):
                self._ensure_sc_session_locked(usid, vm)
            elif spu.startswith("zte-"):
                self._ensure_zte_session_locked(usid, vm)
            else:
                t["note"] = f"未知线路 {spu or '?'} 不支持 SDK 自动开机，仅 HTTP 心跳"

    # ── 主调度循环 ──

    def _worker_loop(self, loop_stop: Optional[threading.Event] = None) -> None:
        with LogScope(aid=self.id, usid=""):
            self._worker_loop_inner(loop_stop)

    def _worker_loop_inner(self, loop_stop: Optional[threading.Event] = None) -> None:
        if loop_stop is None:
            loop_stop = self.loop_stop
        last_poll = 0.0

        while not loop_stop.is_set():
            now = time.time()
            with self.op_lock:
                if self.state != "online":
                    break
                st_iv = max(15.0, min(600.0, float(self.status_interval)))

            if now - last_poll >= st_iv:
                last_poll = now
                try:
                    tc = self.soho.token_check()
                    if tc.get("code") in core.UNTOKEN_CODES or tc.get("code") == getattr(core, "H5_LOGINED_CODE", 4201):
                        self._mark_auth_expired(tc.get("code"), str(tc.get("msg") or ""))
                        return
                    if tc.get("code") != core.CODE_SUCCESS:
                        log.warning("[状态巡检 %s] token/checkToken 返回 code=%s（若是 token 失效会自动重登）",
                                    self.username, tc.get("code"))
                    vms_now = self.refresh_vms()
                    with self.op_lock:
                        if self.state != "online":
                            return
                    # 断连策略缓存 10 分钟刷新一次（仅针对保活目标）
                    with self.op_lock:
                        active_usids = list(self.targets.keys())
                        stale_usids = [
                            u for u in active_usids
                            if now - self.disconnect_cache.get(str(u), (0, ""))[0] > 600
                        ]
                    for u in stale_usids:
                        try:
                            dt = self.soho.api_request("/cc/cloudPc/getDisconnectTime/v1", {"userServiceId": u})
                            if dt.get("code") == core.CODE_SUCCESS and (dt.get("data") or {}).get("message"):
                                with self.op_lock:
                                    self.disconnect_cache[str(u)] = (time.time(), str(dt["data"]["message"]))
                        except Exception:
                            pass
                    # 同步子会话存活与 paused 状态
                    with self.op_lock:
                        self._sync_subsessions_locked()
                    _ = vms_now
                except Exception as e:
                    log.warning("[状态巡检异常 %s] %s", self.username, e)

            now_hb = time.time()
            snapshot = []
            with self.op_lock:
                # 每台机器独立排期：next_hb_ts<=0 表示新开启/刚恢复，下一拍立即发一次
                for uid, t in self.targets.items():
                    if t.get("paused"):
                        continue
                    nxt = float(t.get("next_hb_ts") or 0.0)
                    if nxt <= 0.0 or now_hb >= nxt:
                        t["next_hb_ts"] = now_hb + self._next_hb_interval_sec()  # 先预占位防慢请求重入
                        snapshot.append((uid, False))
                if self.auto_resume_other_login:
                    for uid, t in self.targets.items():
                        if t.get("paused") and t.get("pause_kind") == "other_login":
                            nxt_r = float(t.get("next_resume_ts") or 0.0)
                            if nxt_r <= 0:
                                nxt_r = now_hb + self.other_login_retry_min * 60.0
                                t["next_resume_ts"] = nxt_r
                            if now_hb >= nxt_r:
                                snapshot.append((uid, True))

            for uid, is_probe in snapshot:
                if loop_stop.is_set():
                    break
                self._heartbeat_one(uid, is_probe=is_probe)

            loop_stop.wait(0.5)

    def _next_hb_interval_sec(self) -> float:
        base = max(10.0, min(300.0, float(self.hb_interval)))
        try:
            pct = max(0.0, min(80.0, float(getattr(self, "hb_jitter_pct", 20.0)))) / 100.0
        except Exception:
            pct = 0.2
        if pct <= 0.0:
            return base
        # 下限保护 5 秒，避免极小间隔或极端参数刷平台接口
        return max(5.0, round(base * random.uniform(1.0 - pct, 1.0 + pct), 2))

    def _heartbeat_one(self, uid: Any, is_probe: bool = False) -> None:
        with LogScope(aid=self.id, usid=str(uid)):
            self._heartbeat_one_inner(uid, is_probe)

    def _heartbeat_one_inner(self, uid: Any, is_probe: bool = False) -> None:
        retry_sec = self.other_login_retry_min * 60.0
        vm_info = self.find_vm(uid) or {}
        cur_st = vm_info.get("vmStatus")
        show_st = str(vm_info.get("vmStatusShow") or "")
        if cur_st is not None and not core.is_vm_running_status(cur_st, show_st) and (time.time() - float(self.vms_ts or 0.0)) > 15.0:
            # 非运行缓存超过 15 秒先在锁外刷新一次，避免仅心跳(hb)模式无 SC 刷新列表时按旧关机状态空等
            try:
                self.refresh_vms()
            except Exception:
                pass
            vm_info = self.find_vm(uid) or vm_info
            cur_st = vm_info.get("vmStatus")
            show_st = str(vm_info.get("vmStatusShow") or "")
        if cur_st is not None and not core.is_vm_running_status(cur_st, show_st):
            # 未运行（vmStatus=0 初始态 / EMPTY / 关机 / 休眠）时不发空 HTTP 心跳，避免撞出假 4043「已分配/占用」
            label = show_st or ("未启动" if cur_st == 0 else f"未就绪({cur_st})")
            with self.op_lock:
                tgt = self.targets.get(uid)
                unpaused_now = False
                if tgt is not None:
                    if str(tgt.get("mode")) == "hb":
                        tgt["last_hb_msg"] = f"机器当前「{label}」，仅心跳模式不自动开机，待运行后自动恢复心跳"
                    else:
                        tgt["last_hb_msg"] = f"机器当前「{label}」，由开机线程负责拉起，待进入运行中后发 HTTP 心跳"
                    if is_probe:
                        tgt["next_resume_ts"] = time.time() + 30.0
                    else:
                        tgt["next_hb_ts"] = time.time() + min(12.0, self._next_hb_interval_sec())
                    # 之前因 vmStatus=0 空心跳撞到 4043 被误暂停的，解除误暂停让 SC/ZTE 开机线程正常拉起
                    if tgt.get("paused") and tgt.get("pause_kind") == "other_login":
                        tgt["paused"] = False
                        tgt["pause_kind"] = ""
                        tgt["pause_reason"] = ""
                        tgt["next_resume_ts"] = 0.0
                        tgt["next_hb_ts"] = time.time() + 10.0
                        unpaused_now = True
            if unpaused_now:
                self.store.save()
                log.info("[解除误暂停 %s] usid=%s 实测机器处于「%s」而非被客户端占用，已恢复保活目标并交由开机线程拉起",
                         self.username, uid, label)
                with self.op_lock:
                    self._sync_subsessions_locked()
            return
        need_save = False
        code = None
        msg = ""
        is_exc = False
        try:
            d = self.soho.heartbeat(uid)
            code = d.get("code")
            msg = str(d.get("msg") or "")
            if code in core.UNTOKEN_CODES or code == getattr(core, "H5_LOGINED_CODE", 4201):
                self._mark_auth_expired(code, msg)
                return
            if code == core.CODE_OTHER_LOGIN:
                is_hb_mode = False
                with self.op_lock:
                    _t0 = self.targets.get(uid)
                    if _t0 is not None and str(_t0.get("mode")) == "hb":
                        is_hb_mode = True
                if is_hb_mode:
                    # 平台会话同步偶发瞬时 4043 抖动：hb 模式隔 2.5 秒复测一次，仍 4043 才判占用，避免误暂停 2 分钟
                    time.sleep(2.5)
                    try:
                        d2 = self.soho.heartbeat(uid)
                        c2 = d2.get("code")
                        m2 = str(d2.get("msg") or "")
                        if c2 in core.UNTOKEN_CODES or c2 == getattr(core, "H5_LOGINED_CODE", 4201):
                            self._mark_auth_expired(c2, m2)
                            return
                        if c2 == core.CODE_OTHER_LOGIN:
                            log.info("[4043占用复核 %s] usid=%s 间隔2.5秒连续2次返回4043，确认进入占用暂歇", self.username, uid)
                        else:
                            log.info("[4043瞬时抖动自愈 %s] usid=%s 首次4043，2.5秒复查 code=%s 已正常，保持心跳不暂停", self.username, uid, c2)
                        code, msg = c2, m2
                    except Exception as e2:
                        log.warning("[4043复查异常 %s] usid=%s err=%s", self.username, uid, str(e2)[:80])
            with self.op_lock:
                tgt = self.targets.get(uid)
                if tgt is None:
                    return
                tgt["last_hb_ts"] = time.time()
                tgt["last_hb_code"] = code
                tgt["last_hb_msg"] = msg[:120]
                if code == core.CODE_SUCCESS:
                    tgt["hb_ok"] += 1
                    self.stats["hb_ok"] += 1
                    if tgt.get("paused") and tgt.get("pause_kind") == "other_login":
                        tgt["paused"] = False
                        tgt["pause_kind"] = ""
                        tgt["pause_reason"] = ""
                        tgt["next_resume_ts"] = 0.0
                        tgt["next_hb_ts"] = time.time() + self._next_hb_interval_sec()
                        need_save = True
                        if tgt.get("mode") == "auto":
                            self._sync_subsessions_locked()
                        log.info("[自动恢复保活 %s] usid=%s 检测到客户端已断开占用，HTTP 心跳自动恢复（code=2000，累计 %d 次）", self.username, uid, tgt["hb_ok"])
                    elif not is_probe:
                        log.info("[心跳 OK %s] usid=%s code=2000（累计 %d 次）", self.username, uid, tgt["hb_ok"])
                elif code == core.CODE_OTHER_LOGIN:
                    tgt["hb_err"] += 1
                    self.stats["hb_err"] += 1
                    tgt["paused"] = True
                    tgt["pause_kind"] = "other_login"
                    tgt["pause_reason"] = f"客户端/其他设备登录占用中（HTTP 心跳 {code}：{msg[:50]}）"
                    tgt["next_resume_ts"] = (time.time() + retry_sec) if self.auto_resume_other_login else 0.0
                    if is_probe:
                        log.info("[占用自动探测 %s] usid=%s 仍处于占用状态（code=4043），继续等待下一轮自动恢复（间隔 %.0f 分钟）", self.username, uid, self.other_login_retry_min)
                    else:
                        log.warning("[HTTP心跳 4043 暂歇防顶号 %s] usid=%s msg=%s（SC/SDK 专用保活通道不受影响；%s）",
                                    self.username, uid, msg[:100], f"已开启每 {self.other_login_retry_min:.0f} 分钟自动探测恢复" if self.auto_resume_other_login else "自动恢复已关闭")
                elif code in core.LOCK_SCREEN_CODES:
                    tgt["hb_lock"] += 1
                    self.stats["hb_lock"] += 1
                    if tgt.get("paused") and tgt.get("pause_kind") == "other_login":
                        tgt["paused"] = False
                        tgt["pause_kind"] = ""
                        tgt["pause_reason"] = ""
                        tgt["next_resume_ts"] = 0.0
                        tgt["next_hb_ts"] = time.time() + self._next_hb_interval_sec()
                        need_save = True
                        if tgt.get("mode") == "auto":
                            self._sync_subsessions_locked()
                        log.info("[自动恢复保活 %s] usid=%s 占用已解除（锁屏/免密提示 code=%s），HTTP 心跳自动恢复", self.username, uid, code)
                    elif tgt["hb_lock"] <= 2 or tgt["hb_lock"] % 10 == 0:
                        # 与官方一致：4039~4042（官方 LOCK_SCREEN 枚举，含真机无密码解锁提示 4041）继续下一拍，日志节流避免刷屏
                        log.info("[心跳已送达-锁屏/免密提示 %s] usid=%s code=%s（继续保活，锁屏/免密提示累计 %d 次）",
                                 self.username, uid, code, tgt["hb_lock"])
                else:
                    tgt["hb_err"] += 1
                    self.stats["hb_err"] += 1
                    if is_probe and tgt.get("paused"):
                        tgt["next_resume_ts"] = time.time() + retry_sec
                    log.warning("[心跳异常 %s] usid=%s code=%s msg=%s", self.username, uid, code, msg[:120])
        except Exception as e:
            with self.op_lock:
                tgt = self.targets.get(uid)
                if tgt is not None:
                    tgt["hb_err"] += 1
                    code = -1
                    tgt["last_hb_ts"] = time.time()
                    tgt["last_hb_code"] = code
                    tgt["last_hb_msg"] = str(e)[:120]
                    if is_probe and tgt.get("paused"):
                        tgt["next_resume_ts"] = time.time() + retry_sec
            log.warning("[心跳异常 %s] usid=%s 抛错：%s", self.username, uid, e)
            msg = str(e)
            is_exc = True
        with self.op_lock:
            tgt_end = self.targets.get(uid)
            if tgt_end is not None and not is_probe and not tgt_end.get("paused"):
                # 每次心跳完成（或异常返回）后重新摇一次随机间隔排下一拍，多台机器不会长期同步齐发
                tgt_end["next_hb_ts"] = time.time() + self._next_hb_interval_sec()
        if need_save:
            try:
                self.store.save()
            except Exception:
                pass
        if not is_probe:
            try:
                get_push_mgr().on_hb_beat(self, uid, code, code == core.CODE_OTHER_LOGIN, str(msg or ""), is_exc=is_exc)
            except Exception:
                pass

    # ── 序列化给前端（绝不泄露密码/token） ──

    def snapshot(self) -> Dict[str, Any]:
        with self.op_lock:
            vms_out = []
            now = time.time()
            for v in self.vms_cache:
                usid = v.get("userServiceId")
                spu = str(v.get("spuCode") or "")
                line_type = "sc" if spu.startswith("sc-") else ("zte" if spu.startswith("zte-") else "other")
                st = v.get("vmStatus")
                vm_show = str(v.get("vmStatusShow") or "").strip()
                if vm_show:
                    status_text = vm_show
                elif core.is_vm_running_status(st, vm_show):
                    status_text = "运行中"
                elif st in core.VM_CLOSED_CODES:
                    status_text = "已关机"
                elif st == core.VM_SLEEP_CODE:
                    status_text = "休眠中"
                elif st == 0:
                    status_text = "未启动"
                elif st in getattr(core, "VM_EMPTY_CODES", set()):
                    status_text = f"未就绪({st})"
                else:
                    status_text = f"状态码{st}" if st is not None else "未知"
                is_off = not core.is_vm_running_status(st, vm_show)
                t = self.targets.get(usid)
                sess_info: Dict[str, Any] = {}
                if usid in self.sc_map:
                    sess_info["sc_status"] = self.sc_map[usid][0].status_text
                    sess_info["sc_alive"] = self.sc_map[usid][2].is_alive()
                if usid in self.zte_map:
                    zs = self.zte_map[usid][0]
                    sess_info["zte"] = {
                        "connected": bool(zs.connected),
                        "blocked_reason": zs.blocked_reason,
                        "last_i_code": zs.last_i_code,
                        "last_msg": zs.last_msg,
                        "alive": self.zte_map[usid][1].is_alive(),
                    }
                # 显示名称字段
                label_name = str(v.get("vmName") or v.get("userServiceName") or v.get("instanceName") or "未命名")
                spec_name = str(v.get("spuName") or v.get("productName") or v.get("packageName")
                                or v.get("vmTypeName") or v.get("vmType") or "")
                dc = self.disconnect_cache.get(str(usid), (0, ""))[1]
                mr = self.manual_results.get(str(usid)) or self.manual_results.get(usid)
                vm_sp = parse_vm_spec(v)
                alias = self.vm_aliases.get(str(usid), "")
                hay_parts = [
                    str(usid), label_name, alias, spec_name, spu, vm_sp["short"], vm_sp["compact"],
                    vm_sp["detail"], str(v.get("skuSpec") or ""), str(v.get("cpu") or ""), str(v.get("memory") or ""),
                ]
                vms_out.append({
                    "usid": str(usid),
                    "name": label_name,
                    "spec": spec_name,
                    "alias": alias,
                    "spec_short": vm_sp["short"],
                    "spec_compact": vm_sp["compact"],
                    "spec_detail": vm_sp["detail"],
                    "sku_spec": vm_sp["sku_spec"],
                    "spec_hay": " ".join(x for x in hay_parts if x).lower(),
                    "spuCode": spu,
                    "line_type": line_type,
                    "vmStatus": st,
                    "status_text": status_text,
                    "remain_info": self._remain_info_locked(v, now),
                    "is_off": is_off,
                    "disconnect_msg": dc,
                    "target": ({
                        "mode": t["mode"],
                        "paused": bool(t["paused"]),
                        "pause_reason": t["pause_reason"],
                        "pause_kind": t.get("pause_kind", ""),
                        "next_resume_in": (max(0, int(round(float(t.get("next_resume_ts") or 0.0) - now)))
                                           if (t.get("paused") and t.get("next_resume_ts")) else None),
                        "note": t["note"],
                        "hb_ok": t["hb_ok"],
                        "hb_lock": t["hb_lock"],
                        "hb_err": t["hb_err"],
                        "last_hb_ts": t["last_hb_ts"],
                        "next_hb_in": (max(0, int(round(float(t.get("next_hb_ts") or 0.0) - now)))
                                       if (not t.get("paused") and t.get("next_hb_ts")) else None),
                        "last_hb_ago": int(now - t["last_hb_ts"]) if t["last_hb_ts"] else None,
                        "last_hb_code": t["last_hb_code"],
                        "last_hb_msg": t["last_hb_msg"],
                    } if t else None),
                    "session": sess_info,
                    "manual": mr,
                })
            active_cnt = sum(1 for t in self.targets.values() if not t.get("paused"))
            paused_cnt = sum(1 for t in self.targets.values() if t.get("paused"))
            line_sum = self._compute_line_summary(self.vms_cache)
            return {
                "id": self.id,
                "line_summary": line_sum,
                "username": self.username,
                "user_name": self.user_name,
                "sub_account": self.sub_account,
                "remark": self.remark,
                "hb_interval": self.hb_interval,
                "hb_jitter_pct": self.hb_jitter_pct,
                "auto_resume_other_login": bool(self.auto_resume_other_login),
                "auto_keepalive_on_login": bool(self.auto_keepalive_on_login),
                "other_login_retry_min": self.other_login_retry_min,
                "status_interval": self.status_interval,
                "state": self.state,
                "state_msg": self.state_msg,
                "auth_expired": bool(self.auth_expired),
                "has_password_saved": bool(self.password),
                "sms_phone": self.sms_phone,
                "captcha_img": self.captcha_img if self.state == "need_captcha" else "",
                "vms_updated_ago": int(time.time() - self.vms_ts) if self.vms_ts else None,
                "vm_count": len(self.vms_cache),
                "active_target_count": active_cnt if self.state == "online" else 0,
                "paused_target_count": paused_cnt,
                "stats": dict(self.stats),
                "vms": vms_out,
            }

    def force_stop(self) -> None:
        self.loop_stop.set()
        with self.op_lock:
            for usid in list(self.targets.keys()):
                self._stop_subsessions_locked(usid)
            self.targets.clear()


class AccountStore:
    def __init__(self, path: Path, client_exe: str = "") -> None:
        self.path = path
        self.client_exe = client_exe
        self.runtimes: Dict[str, AccountRuntime] = {}
        self.order: List[str] = []
        self.lock = threading.Lock()
        self._io_lock = threading.Lock()
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            arr = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(arr, list):
                return
            for item in arr:
                if not isinstance(item, dict) or not item.get("id"):
                    continue
                rt = AccountRuntime(self, item)
                if rt.id not in self.runtimes:
                    self.runtimes[rt.id] = rt
                    self.order.append(rt.id)
        except Exception as e:
            log.warning("读取账号配置失败：%s", e)

    def get(self, aid: str) -> Optional[AccountRuntime]:
        with self.lock:
            return self.runtimes.get(aid)

    def save(self) -> None:
        # 严禁在持有任何 rt.op_lock 时调用本方法：遍历各账号 to_store_dict() 需拿对方 op_lock，否则多账号并发写盘会交叉死锁。
        # 锁顺序严格为 self._io_lock（串行写）-> store.lock（仅取列表后释放）-> 各 rt.op_lock（在 to_store_dict 内短暂持有）。
        with self._io_lock:
            with self.lock:
                rts = [self.runtimes[aid] for aid in self.order if aid in self.runtimes]
            arr = [rt.to_store_dict() for rt in rts]
            payload = json.dumps(arr, ensure_ascii=False, indent=2)
            atomic_write_text(self.path, payload)

    def add(self, username: str, password: str, remark: str, sub_account: bool, hb_interval: Any,
            allow_empty_password: bool = False, sms_phone: str = "") -> AccountRuntime:
        username = username.strip()
        if not username:
            raise BadRequestError("云电脑账号不能为空")
        if not password and not allow_empty_password:
            raise BadRequestError("云电脑账号密码不能为空（未设置密码请切换「短信验证码登录」）")
        if len(username) > 128:
            raise BadRequestError("云电脑账号过长")
        hb_iv = safe_float(hb_interval, 30.0, 10.0, 300.0, "心跳间隔")
        with self.lock:
            # 去重检查与插入必须在同一把 store.lock 内完成，否则并发请求会插进多份同名账号
            for rt in self.runtimes.values():
                if rt.username == username and rt.sub_account == bool(sub_account):
                    raise RuntimeError(f"账号 {username} 已在列表中（如密码或备注有变，请用「重新登录」或「编辑」更新）")
            data = {
                "id": secrets.token_hex(6),
                "username": username,
                "sms_phone": sms_phone,
                "sub_account": bool(sub_account),
                "remark": clean_remark(remark),
                "hb_interval": hb_iv,
                "status_interval": 30.0,
                "sc_refresh_interval": 180.0,
            }
            rt = AccountRuntime(self, data)
            rt.password = password
            rt.soho.password = password or None
            register_secret(password)
            self.runtimes[rt.id] = rt
            self.order.append(rt.id)
        self.save()
        return rt

    def remove(self, aid: str) -> None:
        with self.lock:
            rt = self.runtimes.pop(aid, None)
            if aid in self.order:
                self.order.remove(aid)
        if rt:
            rt.force_stop()
            # 清理该账号的 token 缓存文件，避免删除后残留敏感凭证
            try:
                if rt.state_path.exists():
                    rt.state_path.unlink()
            except Exception:
                pass
            self.save()

    def auto_resume_all(self) -> None:
        """WebApp 启动后自动尝试登录并恢复之前在保活的账号。"""
        with self.lock:
            rts = [self.runtimes[aid] for aid in self.order if aid in self.runtimes]
        for rt in rts:
            has_saved = bool(rt.saved_targets)
            cached = core.load_state(rt.state_path)
            if rt.password or cached.get("soho_token"):
                log.info("启动自动恢复账号 %s（恢复保活目标=%s）", rt.username, has_saved)
                try:
                    rt.start_login_async()
                except Exception as e:
                    log.warning("自动恢复账号 %s 失败：%s", rt.username, e)

    def snapshot(self) -> List[dict]:
        with self.lock:
            rts = [self.runtimes[aid] for aid in self.order if aid in self.runtimes]
        return [rt.snapshot() for rt in rts]


# ─────────────────────────────────────────────────────────────────────────────
# 6. 公网隧道管理（Cloudflare Quick Tunnel 一键开启 / 自定义 frp）
# ─────────────────────────────────────────────────────────────────────────────

class TunnelManager:
    def __init__(self, web_port: int) -> None:
        self.web_port = web_port
        self.proc: Optional[subprocess.Popen] = None
        self.state = "stopped"     # stopped | starting | running | error
        self.url = ""
        self.error_msg = ""
        self.mode = "quick"
        self.logs: collections.deque = collections.deque(maxlen=500)
        self.lock = threading.Lock()
        self.run_id = 0            # 代次号：每次新启动/停止都自增，旧线程发现 run_id 过期立即自行退出

    def _is_current(self, run_id: int) -> bool:
        with self.lock:
            return run_id == self.run_id and self.state != "stopped"

    def _find_tool(self, name: str) -> Optional[Path]:
        cand = TOOLS_DIR / f"{name}.exe"
        if cand.exists():
            return cand
        found = shutil.which(name)
        if found:
            return Path(found)
        return None

    def _download_cloudflared(self, dest: Path) -> None:
        dest.parent.mkdir(parents=True, exist_ok=True)
        mirrors = [
            "https://gh-proxy.com/https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe",
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe",
        ]
        last_err = ""
        for url in mirrors:
            try:
                with requests.get(url, stream=True, timeout=90) as r:
                    r.raise_for_status()
                    tmp = dest.with_suffix(f".exe.{os.getpid()}.download")
                    with open(tmp, "wb") as f:
                        for chunk in r.iter_content(1024 * 512):
                            if chunk:
                                f.write(chunk)
                    tmp.replace(dest)
                return
            except Exception as e:
                last_err = str(e)
        raise RuntimeError(f"下载 cloudflared 失败：{last_err}")

    def start_quick(self) -> Tuple[bool, str]:
        old_proc = None
        with self.lock:
            if self.state in ("starting", "running"):
                return True, "隧道已在运行或启动中"
            if self.proc and self.proc.poll() is None:
                old_proc = self.proc
            self.proc = None
            self.run_id += 1
            run_id = self.run_id
            self.state = "starting"
            self.url = ""
            self.error_msg = ""
            self.mode = "quick"
            self.logs.clear()
        if old_proc:
            try:
                old_proc.terminate()
            except Exception:
                pass
        threading.Thread(target=self._run_quick, args=(run_id,), daemon=True, name="cf-quick-tunnel").start()
        return True, "正在启动 Cloudflare 公网隧道，一般 5~20 秒内生成公网网址"

    def _run_quick(self, run_id: Optional[int] = None) -> None:
        if run_id is None:
            run_id = self.run_id
        try:
            cf = self._find_tool("cloudflared")
            if not cf:
                cf = TOOLS_DIR / "cloudflared.exe"
                log.info("[公网隧道] 本地未找到 cloudflared，开始自动下载...")
                self._download_cloudflared(cf)
            if not self._is_current(run_id):
                log.info("[公网隧道] 下载完成前已被用户取消启动")
                return
            log.info("[公网隧道] 使用 cloudflared：%s", cf)
            cmd = [str(cf), "tunnel", "--url", f"http://127.0.0.1:{self.web_port}",
                   "--no-autoupdate", "--protocol", "http2"]
            proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            with self.lock:
                if run_id != self.run_id or self.state == "stopped":
                    # 用户在 Popen 创建前/瞬间点了停止：立刻把新进程杀掉，绝不挂进当前状态
                    try:
                        proc.terminate()
                    except Exception:
                        pass
                    return
                self.proc = proc
            buf = b""
            url_re = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")
            cancelled = False
            while True:
                if not self._is_current(run_id):
                    cancelled = True
                    try:
                        proc.terminate()
                    except Exception:
                        pass
                    break
                chunk = proc.stdout.read1(4096) if proc.stdout else b""
                if not chunk:
                    if proc.poll() is not None:
                        break
                    time.sleep(0.05)
                    continue
                buf = (buf + chunk)[-8192:]
                # cloudflared 进度输出常带 \r 刷新，按行和 \r 一起切分
                parts = re.split(rb"[\r\n]+", buf)
                buf = parts.pop() or b""
                for raw in parts:
                    line = scrub(raw.decode("utf-8", errors="replace").strip())
                    if not line:
                        continue
                    self.logs.append(line)
                    m = url_re.search(line)
                    if m and self._is_current(run_id):
                        with self.lock:
                            if run_id == self.run_id and self.state != "stopped":
                                self.url = m.group(0)
                                self.state = "running"
                                self.error_msg = ""
                                log.info("[公网隧道已就绪] %s（请使用 Web 管理员密码登录）", self.url)
            if cancelled:
                return
            # 若进程退出但上面切分 buffer 里还有残余行
            tail = scrub(buf.decode("utf-8", errors="replace").strip())
            if tail:
                self.logs.append(tail)
                m = url_re.search(tail)
                if m:
                    with self.lock:
                        if run_id == self.run_id and self.state not in ("stopped",):
                            self.url = m.group(0)
                            self.state = "running"
            with self.lock:
                if run_id != self.run_id or self.state == "stopped":
                    return
                if self.state != "running":
                    self.state = "error"
                    recent = "\n".join(self.logs)
                    if "429" in recent:
                        self.error_msg = "Cloudflare 免费临时隧道对当前云电脑的公网出口 IP 限流（HTTP 429，共享出口 IP 申请人数多所致）。可点按钮稍后重试；若需要长期稳定的公网地址，建议在「远程与设置」里填你自己的 frp 服务器。"
                    else:
                        self.error_msg = "隧道进程已退出且未拿到公网网址，可点「查看隧道诊断日志」展开原因后重试"
                    log.warning("[公网隧道] 启动未成功或已断开：%s", self.error_msg)
                else:
                    # 曾进入 running，后来 cloudflared 异常退出 → 如实标记断开而不是假装还在运行
                    self.state = "error"
                    self.url = ""
                    self.error_msg = "公网隧道连接已断开（cloudflared 进程退出），请点按钮重新开启"
                    log.warning("[公网隧道] %s", self.error_msg)
        except Exception as e:
            with self.lock:
                if run_id == self.run_id and self.state != "stopped":
                    self.state = "error"
                    self.error_msg = f"启动隧道异常：{type(e).__name__}: {e}"
                    log.warning("[公网隧道] %s", self.error_msg)

    def start_frp(self, server: str, port: Any, token: str, remote_port: Any, frpc_path: str) -> Tuple[bool, str]:
        # 参数校验在生成配置之前完成，抛 BadRequestError 由路由转成干净 400
        server = (server or "").strip()
        token = (token or "").strip()
        if not server or "\n" in server or "\r" in server or any(c.isspace() for c in server):
            raise BadRequestError("请填写正确的 frp 服务器地址（不能含空格或换行）")
        if "\n" in token or "\r" in token:
            raise BadRequestError("frp token 不能包含换行")
        port_i = safe_int(port, 7000, 1, 65535, "frp 服务器端口")
        rport_i = safe_int(remote_port, 0, 1, 65535, "远程映射端口")

        with self.lock:
            if self.state in ("starting", "running") or (self.proc and self.proc.poll() is None):
                return False, "已有隧道在运行或启动中，请先停止当前隧道"
        exe = Path(frpc_path) if frpc_path.strip() else (self._find_tool("frpc"))
        if not exe or not exe.exists():
            return False, "未找到 frpc.exe，请将 frpc.exe 放到 tools\\frpc.exe 或填写完整路径"
        ini = TOOLS_DIR / "frpc_cmcc_web.ini"
        lines = [
            "[common]",
            f"server_addr = {server}",
            f"server_port = {port_i}",
        ]
        if token:
            lines.append(f"token = {token}")
            register_secret(token)
        lines += [
            "",
            "[cmcc_web]",
            "type = tcp",
            "local_ip = 127.0.0.1",
            f"local_port = {self.web_port}",
            f"remote_port = {rport_i}",
            "",
        ]
        atomic_write_text(ini, "\n".join(lines))
        try:
            proc = subprocess.Popen(
                [str(exe), "-c", str(ini)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception as e:
            return False, f"启动 frpc 失败：{e}"
        with self.lock:
            self.run_id += 1
            run_id = self.run_id
            self.proc = proc
            self.mode = "frp"
            self.state = "running"
            self.url = f"http://{server}:{rport_i}"
            self.error_msg = ""
            self.logs.clear()
        # 必须持续排空 stdout，否则 Windows 管道缓冲（约 4KB）写满后 frpc 会被卡死
        threading.Thread(target=self._drain_frp, args=(proc, run_id), daemon=True,
                         name="frp-stdout-drain").start()
        log.info("[frp 隧道已启动] 远程映射地址 %s（配置文件 %s）", self.url, ini)
        return True, "frpc 已启动"

    def _drain_frp(self, proc: subprocess.Popen, run_id: int) -> None:
        buf = b""
        try:
            while True:
                chunk = proc.stdout.read1(4096) if proc.stdout else b""
                if not chunk:
                    if proc.poll() is not None:
                        break
                    time.sleep(0.05)
                    continue
                buf = (buf + chunk)[-16384:]
                parts = re.split(rb"[\r\n]+", buf)
                buf = parts.pop() or b""
                for raw in parts:
                    line = scrub(raw.decode("utf-8", errors="replace").strip())
                    if line:
                        self.logs.append(line)
            tail = scrub(buf.decode("utf-8", errors="replace").strip())
            if tail:
                self.logs.append(tail)
        except Exception as e:
            self.logs.append(f"[stdout 读取结束] {e}")
        rc = proc.poll()
        with self.lock:
            if self.proc is proc and run_id == self.run_id and self.state in ("starting", "running"):
                self.state = "error"
                self.url = ""
                last_lines = [x for x in list(self.logs)[-3:] if x]
                hint = ("；最近输出：" + " | ".join(last_lines))[:260] if last_lines else ""
                self.error_msg = f"frpc 进程已退出（退出码 {rc}），远程映射当前不可用。请检查服务器/端口/token 是否匹配或被占用{hint}"
                log.warning("[frp 隧道退出] %s", self.error_msg)

    def stop(self) -> None:
        with self.lock:
            p = self.proc
            was_active = self.state != "stopped" or p is not None
            self.run_id += 1
            self.proc = None
            self.state = "stopped"
            self.url = ""
            self.error_msg = ""
        if p and p.poll() is None:
            try:
                p.terminate()
                p.wait(timeout=4)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        if was_active:
            log.info("[公网隧道] 已停止")

    def snapshot(self) -> Dict[str, Any]:
        with self.lock:
            if self.proc is not None and self.proc.poll() is not None and self.state in ("starting", "running"):
                # 进程意外退出（非用户主动 stop）
                self.state = "error"
                self.url = ""
                if self.mode == "frp":
                    last_lines = [x for x in list(self.logs)[-3:] if x]
                    hint = ("；最近输出：" + " | ".join(last_lines))[:260] if last_lines else ""
                    self.error_msg = f"frpc 进程已退出，请检查服务器/端口/token 配置{hint}"
                else:
                    self.error_msg = "隧道进程提前退出，请重试或查看隧道日志"
            return {
                "state": self.state,
                "url": self.url,
                "mode": self.mode,
                "error_msg": self.error_msg,
                "logs": list(self.logs)[-30:],
            }


# ── 推送服务（PushPlus / Server酱 / 企微 / 钉钉 / 飞书 / Bark / 自定义 Webhook） ──

PUSH_CHANNEL_TYPES = {
    "pushplus": "PushPlus（微信）",
    "serverchan": "Server酱 Turbo（微信）",
    "wxwork": "企业微信群机器人",
    "dingtalk": "钉钉群机器人",
    "feishu": "飞书群机器人",
    "bark": "Bark（iOS）",
    "custom": "自定义 Webhook",
}

PUSH_DEFAULT_CFG: Dict[str, Any] = {
    "enabled": False,
    "freq_mode": "interval",       # interval=定时汇总；each=每次保活后推送（受 min_each_sec 节流）
    "interval_min": 30,            # 定时汇总间隔（分钟）
    "min_each_sec": 300,           # each 模式下两次推送的最小间隔（秒），防免费额度秒光
    "time_limit_enabled": True,    # 是否启用允许推送时间段
    "push_start": "07:00",         # 允许推送开始时间 HH:MM
    "push_end": "23:00",           # 允许推送结束时间 HH:MM（支持跨零点；start==end 表示全天）
    "push_on_event": True,         # 异常事件（登录失效/连续心跳失败>=3次）即时推送
    "event_bypass_quiet": False,   # 异常事件是否突破免打扰时间段立即推送
    "channels": [],
}


def _hhmm_to_min(s: str) -> int:
    m = re.fullmatch(r"([01]\d|2[0-3]):([0-5]\d)", str(s or "").strip())
    if not m:
        raise BadRequestError("推送时间格式不正确，请使用 HH:MM（24 小时制，如 07:00、23:30）")
    return int(m.group(1)) * 60 + int(m.group(2))


def is_in_push_window(cfg: Dict[str, Any], now: Optional[float] = None) -> bool:
    """判断当前时间是否在允许推送的时间段内（支持跨零点，start==end 表示全天允许）。"""
    if not cfg.get("time_limit_enabled", True):
        return True
    try:
        sm = _hhmm_to_min(cfg.get("push_start") or "07:00")
        em = _hhmm_to_min(cfg.get("push_end") or "23:00")
    except BadRequestError:
        return True
    if sm == em:
        return True
    lt = time.localtime(now if now is not None else time.time())
    cm = lt.tm_hour * 60 + lt.tm_min
    if sm < em:
        return sm <= cm < em
    return cm >= sm or cm < em


def utf8_clip(text: str, max_bytes: int) -> str:
    raw = str(text or "").encode("utf-8", errors="ignore")
    if len(raw) <= max_bytes:
        return str(text or "")
    cut = raw[:max_bytes]
    while cut:
        try:
            return cut.decode("utf-8") + "\n...(内容较长已截断)"
        except UnicodeDecodeError:
            cut = cut[:-1]
    return ""


def _mask_url_for_log(u: str) -> str:
    try:
        sp = urllib.parse.urlsplit(u)
        path = sp.path or "/"
        if len(path) > 18:
            path = path[:8] + "***" + path[-4:]
        return f"{sp.scheme}://{sp.netloc}{path}"
    except Exception:
        return "url"


def send_push_channel(ch: Dict[str, Any], title: str, content: str) -> Tuple[bool, str]:
    """向单个渠道发送推送，返回 (是否成功, 说明信息)。异常不会外抛。"""
    ctype = str(ch.get("type") or "").strip()
    token = str(ch.get("token") or "").strip()
    secret = str(ch.get("secret") or "").strip()
    custom_url = str(ch.get("url") or "").strip()
    try:
        if ctype == "pushplus":
            if not token:
                return False, "未填写 PushPlus Token"
            url = custom_url or "https://www.pushplus.plus/send"
            payload = {"token": token, "title": title, "content": content, "template": "txt"}
            r = requests.post(url, json=payload, timeout=10)
            try:
                j = r.json()
            except Exception:
                return False, f"HTTP {r.status_code} 非 JSON 响应"
            if r.status_code == 200 and j.get("code") == 200:
                return True, "PushPlus 发送成功"
            return False, f"PushPlus 返回失败：HTTP {r.status_code} code={j.get('code')} msg={str(j.get('msg') or '')[:100]}"

        if ctype == "serverchan":
            if not token:
                return False, "未填写 Server酱 SendKey"
            base = (custom_url or "https://sctapi.ftqq.com").rstrip("/")
            if not base.endswith(".send") and token:
                url = f"{base}/{token}.send"
            else:
                url = base
            r = requests.post(url, data={"title": title[:32], "desp": content[:32000]}, timeout=10)
            try:
                j = r.json()
            except Exception:
                return False, f"HTTP {r.status_code} 非 JSON 响应"
            if r.status_code == 200 and (j.get("code") == 0 or (j.get("data") or {}).get("errno") == 0):
                return True, "Server酱 发送成功"
            return False, f"Server酱 返回失败：HTTP {r.status_code} code={j.get('code') or (j.get('data') or {}).get('errno')} msg={str(j.get('message') or j.get('msg') or '')[:100]}"

        if ctype == "wxwork":
            url = custom_url
            if not url.startswith(("http://", "https://")):
                return False, "未填写有效的企业微信 Webhook 地址"
            r = requests.post(url, json={"msgtype": "markdown", "markdown": {"content": utf8_clip(content, 3900)}}, timeout=10)
            try:
                j = r.json()
            except Exception:
                return False, f"HTTP {r.status_code} 非 JSON 响应"
            if r.status_code == 200 and j.get("errcode") == 0:
                return True, "企业微信发送成功"
            return False, f"企业微信返回失败：HTTP {r.status_code} errcode={j.get('errcode')} msg={str(j.get('errmsg') or '')[:100]}"

        if ctype == "dingtalk":
            url = custom_url
            if not url.startswith(("http://", "https://")):
                return False, "未填写有效的钉钉 Webhook 地址"
            if secret:
                ts = str(int(time.time() * 1000))
                sign_str = f"{ts}\n{secret}".encode("utf-8")
                digest = hmac.new(secret.encode("utf-8"), sign_str, hashlib.sha256).digest()
                sign = urllib.parse.quote(base64.b64encode(digest).decode("ascii"), safe="")
                sep = "&" if "?" in url else "?"
                url = f"{url}{sep}timestamp={ts}&sign={sign}"
            body_md = f"### {title}\n\n{content}"
            r = requests.post(url, json={"msgtype": "markdown", "markdown": {"title": title, "text": utf8_clip(body_md, 18000)}}, timeout=10)
            try:
                j = r.json()
            except Exception:
                return False, f"HTTP {r.status_code} 非 JSON 响应"
            if r.status_code == 200 and j.get("errcode") == 0:
                return True, "钉钉发送成功"
            return False, f"钉钉返回失败：HTTP {r.status_code} errcode={j.get('errcode')} msg={str(j.get('errmsg') or '')[:100]}"

        if ctype == "feishu":
            url = custom_url
            if not url.startswith(("http://", "https://")):
                return False, "未填写有效的飞书 Webhook 地址"
            r = requests.post(url, json={"msg_type": "text", "content": {"text": f"{title}\n{utf8_clip(content, 18000)}"}}, timeout=10)
            try:
                j = r.json()
            except Exception:
                return False, f"HTTP {r.status_code} 非 JSON 响应"
            if r.status_code == 200 and (j.get("code") == 0 or j.get("StatusCode") == 0):
                return True, "飞书发送成功"
            return False, f"飞书返回失败：HTTP {r.status_code} code={j.get('code', j.get('StatusCode'))} msg={str(j.get('msg') or j.get('StatusMessage') or '')[:100]}"

        if ctype == "bark":
            url = custom_url
            key = token
            if not url and key.startswith(("http://", "https://")):
                url = key.rstrip("/")
            if not url:
                if not key:
                    return False, "未填写 Bark Key 或推送地址"
                url = f"https://api.day.app/{urllib.parse.quote(key, safe='')}"
            r = requests.post(url, json={"title": title, "body": utf8_clip(content, 8000), "group": "移动云电脑保活"}, timeout=10)
            try:
                j = r.json()
            except Exception:
                return False, f"HTTP {r.status_code} 非 JSON 响应"
            if r.status_code == 200 and j.get("code", 200) in (200, 0):
                return True, "Bark 发送成功"
            return False, f"Bark 返回失败：HTTP {r.status_code} msg={str(j.get('message') or '')[:100]}"

        if ctype == "custom":
            if not custom_url.startswith(("http://", "https://")):
                return False, "未填写有效的自定义 Webhook URL（需 http/https 开头）"
            r = requests.post(custom_url, json={"title": title, "content": content, "text": content}, timeout=10)
            if 200 <= r.status_code < 300:
                return True, f"自定义 Webhook 发送成功（HTTP {r.status_code}）"
            return False, f"自定义 Webhook 返回 HTTP {r.status_code}：{r.text[:120]}"

        return False, f"不支持的推送渠道类型：{ctype}"
    except requests.RequestException as e:
        log.warning("[推送失败] 渠道=%s 网络异常：%s（%s）", ctype, str(e)[:150], _mask_url_for_log(custom_url))
        return False, f"网络请求失败：{str(e)[:140]}"
    except Exception as e:
        log.exception("[推送失败] 渠道=%s 异常", ctype)
        return False, f"发送异常：{str(e)[:120]}"


def sanitize_push_config(raw: Any, prev_cfg: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        raise BadRequestError("推送配置格式不正确")
    prev_cfg = prev_cfg or {}
    prev_ch_map = {str(c.get("id")): c for c in (prev_cfg.get("channels") or []) if isinstance(c, dict) and c.get("id")}
    out: Dict[str, Any] = {}
    out["enabled"] = bool(raw.get("enabled", False))
    freq_mode = str(raw.get("freq_mode") or "interval")
    if freq_mode not in ("interval", "each"):
        raise BadRequestError("推送频度模式只能是 interval（定时）或 each（每次保活后）")
    out["freq_mode"] = freq_mode
    out["interval_min"] = safe_int(raw.get("interval_min"), 30, 1, 1440, "定时推送间隔分钟")
    out["min_each_sec"] = safe_int(raw.get("min_each_sec"), 300, 30, 3600, "每次保活推送最小间隔秒数")
    out["time_limit_enabled"] = bool(raw.get("time_limit_enabled", True))
    ps = str(raw.get("push_start") or "07:00").strip()
    pe = str(raw.get("push_end") or "23:00").strip()
    _hhmm_to_min(ps)
    _hhmm_to_min(pe)
    out["push_start"] = ps
    out["push_end"] = pe
    out["push_on_event"] = bool(raw.get("push_on_event", True))
    out["event_bypass_quiet"] = bool(raw.get("event_bypass_quiet", False))

    chans_in = raw.get("channels") or []
    if not isinstance(chans_in, list):
        raise BadRequestError("推送渠道列表格式不正确")
    if len(chans_in) > 20:
        raise BadRequestError("推送渠道最多 20 个")
    clean_chans = []
    seen_ids = set()
    for c in chans_in:
        if not isinstance(c, dict):
            continue
        ctype = str(c.get("type") or "").strip()
        if ctype not in PUSH_CHANNEL_TYPES:
            raise BadRequestError(f"不支持的推送渠道类型：{ctype or '(空)'}")
        cid = re.sub(r"[^A-Za-z0-9_-]", "", str(c.get("id") or ""))[:40] or ("ch_" + secrets.token_hex(4))
        if cid in seen_ids:
            cid = cid[:30] + "_" + secrets.token_hex(3)
        seen_ids.add(cid)
        url = str(c.get("url") or "").strip()[:600]
        if url and not url.startswith(("http://", "https://")):
            raise BadRequestError(f"渠道「{c.get('name') or ctype}」的地址必须以 http:// 或 https:// 开头")
        token = str(c.get("token") or "").strip()[:300]
        if not token and cid in prev_ch_map:
            token = str(prev_ch_map[cid].get("token") or "")
        clean_chans.append({
            "id": cid,
            "type": ctype,
            "name": str(c.get("name") or "").strip()[:40] or PUSH_CHANNEL_TYPES[ctype],
            "enabled": bool(c.get("enabled", True)),
            "token": token,
            "secret": str(c.get("secret") or "").strip()[:120],
            "url": url,
        })
    out["channels"] = clean_chans
    return out


class PushManager:
    """后台推送调度器：定时/每次保活汇总 + 异常即时告警，支持免打扰时间段。"""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.last_summary_ts = time.time()
        self.hb_seq = 0
        self.last_pushed_hb_seq = 0
        self.consec_fail: Dict[str, int] = {}
        self.fail_alert_ts: Dict[str, float] = {}
        self.auth_alert_ts: Dict[str, float] = {}
        self.pending_events: List[Tuple[float, str]] = []
        self.last_results: Dict[str, Dict[str, Any]] = {}
        self.skipped_quiet = 0
        self._wake = threading.Event()
        self._started = False
        self._force_auth_ts = {}
        self._summary_inflight = False
        self._event_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="push-event")

    def _cfg(self) -> Dict[str, Any]:
        ctx = globals().get("CTX")
        if ctx is None or ctx.auth is None:
            return dict(PUSH_DEFAULT_CFG)
        cfg = dict(PUSH_DEFAULT_CFG)
        saved = ctx.auth.cfg.get("push_config")
        if isinstance(saved, dict):
            cfg.update(saved)
        if not isinstance(cfg.get("channels"), list):
            cfg["channels"] = []
        return cfg

    def start(self) -> None:
        with self.lock:
            if self._started:
                return
            self._started = True
        th = threading.Thread(target=self._loop, daemon=True, name="push-scheduler")
        th.start()

    def _loop(self) -> None:
        while True:
            try:
                self._tick(time.time())
            except Exception as e:
                log.exception("[推送调度] 周期检查异常：%s", e)
            self._wake.wait(3.0)
            self._wake.clear()

    def status_meta(self) -> Dict[str, Any]:
        cfg = self._cfg()
        now = time.time()
        with self.lock:
            in_win = is_in_push_window(cfg, now)
            next_in = None
            if cfg.get("enabled") and cfg.get("freq_mode") == "interval":
                due = self.last_summary_ts + float(cfg.get("interval_min") or 30) * 60.0
                if in_win:
                    next_in = max(0, int(round(due - now)))
                else:
                    next_in = 0  # 进入允许时段立即补发
            return {
                "in_window": in_win,
                "last_summary_ts": self.last_summary_ts if self.last_summary_ts else None,
                "next_summary_in": next_in,
                "last_results": dict(self.last_results),
                "skipped_quiet": self.skipped_quiet,
            }

    def public_config(self) -> Dict[str, Any]:
        cfg = self._cfg()
        chans_out = []
        for ch in cfg.get("channels") or []:
            item = dict(ch)
            tok = str(item.get("token") or "")
            item["token_set"] = bool(tok)
            item["token_tail"] = tok[-4:] if len(tok) >= 4 else ("****" if tok else "")
            item["token"] = ""  # 不在接口响应中明文回传 Token
            item["type_name"] = PUSH_CHANNEL_TYPES.get(ch.get("type"), ch.get("type"))
            chans_out.append(item)
        out = dict(cfg)
        out["channels"] = chans_out
        return out

    def save_config(self, raw_cfg: Any) -> Dict[str, Any]:
        ctx = globals().get("CTX")
        if ctx is None:
            raise BadRequestError("Web 服务尚未初始化完成，请稍后重试")
        with ctx.auth.lock:
            prev = self._cfg()
            clean = sanitize_push_config(raw_cfg, prev)
            ctx.auth.cfg["push_config"] = clean
            ctx.auth.save()
        with self.lock:
            # 保存后按新频度重新计时，避免保存瞬间触发一条意料外的推送；可用「立即推送」手动触发
            self.last_summary_ts = time.time()
        self._wake.set()
        log.info("[推送设置] 已保存：启用=%s 频度=%s 时间段限制=%s 渠道数=%d",
                 clean["enabled"], clean["freq_mode"], clean["time_limit_enabled"], len(clean["channels"]))
        return self.public_config()

    def _tick(self, now: float) -> None:
        cfg = self._cfg()
        if not cfg.get("enabled"):
            return
        chans = [c for c in cfg.get("channels") or [] if c.get("enabled")]
        if not chans:
            return
        # 清理已恢复账号的登录失效告警去重计时，下次再失效可重新告警（仅在存在待去重告警时拉快照，避免每 3 秒全量遍历所有账号）
        with self.lock:
            has_auth_keys = bool(self.auth_alert_ts)
        if has_auth_keys:
            try:
                ctx = globals().get("CTX")
                online_aids = {a["id"] for a in (ctx.store.snapshot() if ctx else []) if a.get("state") == "online" and not a.get("auth_expired")}
                with self.lock:
                    for aid in list(self.auth_alert_ts.keys()):
                        if aid in online_aids:
                            self.auth_alert_ts.pop(aid, None)
            except Exception:
                pass

        in_win = is_in_push_window(cfg, now)
        due = False
        reason = ""
        with self.lock:
            if cfg.get("freq_mode") == "each":
                gap = max(30.0, float(cfg.get("min_each_sec") or 300))
                if self.hb_seq > self.last_pushed_hb_seq and now - self.last_summary_ts >= gap:
                    due = True
                    reason = f"每次保活推送（距上次推送已超过最小间隔 {int(gap)} 秒）"
            else:
                iv = float(cfg.get("interval_min") or 30) * 60.0
                if now - self.last_summary_ts >= iv:
                    due = True
                    reason = f"定时汇总（每 {int(cfg.get('interval_min') or 30)} 分钟）"

        if not due:
            return
        if not in_win:
            # 免打扰时段内不更新 last_summary_ts，进入允许时段后第一时间补发一份最新报告
            return

        with self.lock:
            if self._summary_inflight:
                return
            self._summary_inflight = True

        def _summary_job():
            try:
                self.send_summary_to_channels(cfg, chans, reason, mark_summary_done=True)
            except Exception as e:
                log.warning("[推送调度] 汇总发送异常：%s", e)
            finally:
                with self.lock:
                    self._summary_inflight = False

        threading.Thread(target=_summary_job, daemon=True, name="push-summary-job").start()

    def _account_label(self, a: Dict[str, Any]) -> str:
        remark = str(a.get("remark") or "").strip()
        uname = str(a.get("username") or "")
        return f"{remark}（{uname}）" if remark else uname

    def _vm_label(self, v: Dict[str, Any]) -> str:
        if v.get("alias"):
            return str(v["alias"])
        spec = str(v.get("spec_compact") or v.get("spec_short") or "").strip()
        name = str(v.get("name") or "云电脑").strip()
        base = f"{spec}·{name}" if spec and spec not in name else (spec or name)
        return f"{base}（ID {v.get('usid')}）"

    def build_summary(self, reason: str) -> Tuple[str, str, int, List[str]]:
        now_s = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        ctx = globals().get("CTX")
        accounts = ctx.store.snapshot() if ctx is not None else []
        lock_codes = getattr(core, "LOCK_SCREEN_CODES", {4039, 4040, 4041, 4042})

        anomalies: List[str] = []
        account_blocks: List[str] = []
        total_online = 0
        running_cnt = 0

        for a in accounts:
            disp = self._account_label(a)
            st = a.get("state")
            auth_bad = bool(a.get("auth_expired"))
            is_online = st == "online"
            if is_online:
                total_online += 1
            if auth_bad:
                head_state = "❌ 登录已失效"
            elif is_online:
                head_state = "🟢 在线"
            else:
                head_state = f"🟡 未在线（{st}）"
            lines = [f"■ 账号：{disp}  {head_state}"]

            tgt_vms = [v for v in a.get("vms") or [] if v.get("target")]
            # 若账号刚挂起且 vms_cache 中部分目标暂未展示，也如实提示挂起目标数
            if auth_bad:
                code_m = str(a.get("state_msg") or "")
                anomalies.append(f"[账号登录失效] {disp}：{code_m[:110]}")

            if not tgt_vms:
                saved_n = int(a.get("active_target_count") or 0) + int(a.get("paused_target_count") or 0)
                if auth_bad:
                    lines.append(f"  · 保活已挂起（重登后自动恢复），账号详情请登录网页处理")
                elif saved_n:
                    lines.append(f"  · 当前账号下无已展开的保活设备明细（未在线）")
                else:
                    lines.append("  · 未开启任何设备保活")
            for v in tgt_vms:
                t = v["target"] or {}
                succ = int(t.get("hb_ok") or 0) + int(t.get("hb_lock") or 0)
                hb_err = int(t.get("hb_err") or 0)
                code = t.get("last_hb_code")
                label = self._vm_label(v)
                status_line = ""
                if not is_online:
                    if auth_bad:
                        status_line = f"⚠【异常-登录失效挂起】保活暂停中，需重新登录恢复 | 历史成功 {succ} 次"
                    else:
                        status_line = f"⏸ 账号未在线，保活未运行 | 历史成功 {succ} 次"
                elif t.get("paused"):
                    pk = str(t.get("pause_kind") or "")
                    reason_s = str(t.get("pause_reason") or "")[:70]
                    if pk == "other_login":
                        status_line = f"⏸ 客户端/其他设备占用暂停（防顶号中，断开后自动恢复） | 成功 {succ} 次"
                    else:
                        status_line = f"⚠【异常-保活暂停】{reason_s} | 成功 {succ} 次 | 累计异常 {hb_err} 次"
                        anomalies.append(f"[保活暂停] {disp} - {label}：{reason_s}")
                elif v.get("is_off"):
                    off_txt = str(v.get("status_text") or "已关机")
                    if t.get("mode") == "auto":
                        status_line = f"🔄 机器当前「{off_txt}」，开机保活拉起中，拉起后自动恢复心跳 | 历史成功 {succ} 次"
                    else:
                        status_line = f"⏸ 机器当前「{off_txt}」（仅心跳模式不自动开机） | 历史成功 {succ} 次"
                elif (hb_age := (time.time() - float(t.get("last_hb_ts") or 0.0)) if t.get("last_hb_ts") else 999999.0) > max(240.0, float(a.get("hb_interval") or 30.0) * 6.0):
                    status_line = f"⚠【异常-心跳超时未推进】已约 {int(hb_age // 60)} 分钟未完成心跳（最后 code={code}） | 成功 {succ} 次"
                    anomalies.append(f"[心跳超时未推进] {disp} - {label}：约 {int(hb_age // 60)} 分钟未完成心跳")
                elif code == 2000:
                    running_cnt += 1
                    status_line = f"✅ 保活正常（心跳 2000） | 成功 {succ} 次"
                elif code in lock_codes:
                    running_cnt += 1
                    status_line = f"✅ 保活正常（锁屏/免密提示已送达 code={code}，正常续拍） | 成功 {succ} 次"
                elif code is not None and t.get("last_hb_ts"):
                    code_desc = f"心跳请求异常：{str(t.get('last_hb_msg') or '')[:50]}" if code == -1 else f"心跳返回 code={code} {str(t.get('last_hb_msg') or '')[:50]}"
                    status_line = f"❌【异常-保活失败】{code_desc} | 成功 {succ} 次 | 异常 {hb_err} 次"
                    anomalies.append(f"[保活失败] {disp} - {label}：{code_desc}")
                else:
                    stxt = v.get("session", {}).get("sc_status") or v.get("status_text") or "准备中"
                    status_line = f"🔄 开机/连接准备中（{stxt}） | 成功 {succ} 次"
                lines.append(f"  · {label}：{status_line}")

            account_blocks.append("\n".join(lines))

        # 期间发生过但可能已在免打扰时段抑制的异常事件，一并并入报告
        with self.lock:
            evs = list(self.pending_events)[-12:]
        ev_lines = []
        if evs:
            ev_lines.append("【近期异常事件记录】")
            for txt in evs:
                ev_lines.append(f"  - {txt}")

        has_err = bool(anomalies) or any("【异常" in b for b in account_blocks)
        title = ("【异常】移动云电脑保活报告" if has_err else "移动云电脑保活报告") + f" - {len(accounts)}个账号"
        header = [
            f"汇总时间：{now_s}（{reason}）",
            f"账号在线：{total_online}/{len(accounts)} | 保活运行正常：{running_cnt} 台 | 异常项：{len(anomalies)} 项",
        ]
        parts = ["\n".join(header)]
        if anomalies:
            an_b = ["⚠ 异常清单（请优先处理）："]
            for i, an in enumerate(anomalies[:30], 1):
                an_b.append(f"  {i}. {an}")
            parts.append("\n".join(an_b))
        parts.append("\n\n".join(account_blocks) if account_blocks else "当前还没有添加移动云电脑账号。")
        if ev_lines:
            parts.append("\n".join(ev_lines))
        parts.append("说明：成功次数 = code 2000 正常心跳 + 4039~4042 锁屏/免密提示已送达心跳累计（官方客户端对这些码同样继续心跳保活，本次服务运行期间统计）。")
        return title, "\n\n".join(parts), len(anomalies), anomalies

    def _deliver(self, cfg: Dict[str, Any], chans: List[Dict[str, Any]], title: str, content: str) -> Tuple[bool, List[str]]:
        # 多渠道并发投递：单个慢/失效 webhook 不再与其他渠道耗时叠加（总耗时约等于最慢单个渠道而非求和）
        raw_results: List[Optional[Tuple[bool, str]]] = [None] * len(chans)

        def _send_one(idx: int, ch: Dict[str, Any]) -> Tuple[int, Tuple[bool, str]]:
            try:
                ok, msg = send_push_channel(ch, title, content)
            except Exception as e:
                ok, msg = False, f"发送异常：{str(e)[:120]}"
            return idx, (ok, msg)

        if len(chans) == 1:
            _, raw_results[0] = _send_one(0, chans[0])
        elif chans:
            with ThreadPoolExecutor(max_workers=min(8, len(chans)), thread_name_prefix="push-deliver") as pool:
                futs = [pool.submit(_send_one, i, ch) for i, ch in enumerate(chans)]
                for fut in futs:
                    try:
                        idx, res = fut.result(timeout=25.0)
                        raw_results[idx] = res
                    except Exception as e:
                        log.warning("[推送并发] 获取渠道结果异常：%s", e)
        lines = []
        any_ok = False
        for ch, res in zip(chans, raw_results):
            ok, msg = res if res is not None else (False, "发送超时或结果异常")
            cname = ch.get("name") or PUSH_CHANNEL_TYPES.get(ch.get("type"), ch.get("type"))
            with self.lock:
                self.last_results[str(ch.get("id"))] = {"ok": ok, "msg": msg, "ts": time.time(), "name": cname}
            lines.append(f"{cname}：{'✅' if ok else '❌'} {msg}")
            if ok:
                any_ok = True
            else:
                log.warning("[推送失败] 渠道=%s(%s) %s", cname, ch.get("type"), msg)
        return any_ok, lines

    def send_summary_to_channels(self, cfg: Dict[str, Any], chans: List[Dict[str, Any]], reason: str, mark_summary_done: bool = True) -> Tuple[bool, str]:
        title, content, _, _ = self.build_summary(reason)
        any_ok, lines = self._deliver(cfg, chans, title, content)
        if mark_summary_done:
            with self.lock:
                self.last_summary_ts = time.time()
                self.last_pushed_hb_seq = self.hb_seq
                if any_ok:
                    # 至少一个渠道收到才清空待补报事件；全部失败则保留，等下次成功汇总一并带上
                    self.pending_events.clear()
                elif len(self.pending_events) > 60:
                    self.pending_events = self.pending_events[-60:]
        msg = "\n".join(lines)
        log.info("[推送汇总] 触发=%s 结果=%s", reason, "部分成功" if any_ok else "全部失败")
        return any_ok, msg

    def send_now_manual(self) -> Tuple[bool, str]:
        cfg = self._cfg()
        chans = [c for c in cfg.get("channels") or [] if c.get("enabled")]
        if not chans:
            return False, "还没有启用任何推送渠道，请先添加并勾选启用渠道后保存。"
        return self.send_summary_to_channels(cfg, chans, "手动立即推送", mark_summary_done=True)

    def on_hb_beat(self, rt: "AccountRuntime", uid: Any, code: Any, is_other_login: bool, msg: str, is_exc: bool = False) -> None:
        """在每次非探测心跳完成后调用（不持有账号 op_lock）。"""
        cfg = self._cfg()
        key = f"{rt.id}:{uid}"
        now = time.time()
        with self.lock:
            self.hb_seq += 1
        is_ok = (not is_exc) and (code == core.CODE_SUCCESS or code in getattr(core, "LOCK_SCREEN_CODES", {4039, 4040, 4041, 4042}))
        if is_ok or is_other_login:
            with self.lock:
                self.consec_fail[key] = 0
            if self.hb_seq > self.last_pushed_hb_seq:
                self._wake.set()
            return

        with self.lock:
            cnt = self.consec_fail.get(key, 0) + 1
            self.consec_fail[key] = cnt
            last_alert = self.fail_alert_ts.get(key, 0.0)
        if cfg.get("push_on_event") and cnt >= 3 and now - last_alert >= 1800.0:
            with self.lock:
                self.fail_alert_ts[key] = now
            desc = f"{time.strftime('%m-%d %H:%M:%S')} 账户「{rt.remark or rt.username}」设备 usid={uid} 心跳连续失败 {cnt} 次（code={code or '异常'} {msg[:60]}）"
            with self.lock:
                self.pending_events.append((now, desc))
                if len(self.pending_events) > 60:
                    self.pending_events = self.pending_events[-60:]
            self._emit_event(cfg, f"【保活异常告警】{rt.remark or rt.username}", desc)
        elif self.hb_seq > self.last_pushed_hb_seq:
            self._wake.set()

    def on_auth_expired_event(self, rt: "AccountRuntime", code: Any, msg: str) -> None:
        cfg = self._cfg()
        now = time.time()
        with self.lock:
            last = self.auth_alert_ts.get(rt.id, 0.0)
            if now - last < 6 * 3600.0:
                return
            self.auth_alert_ts[rt.id] = now
        label = f"{rt.remark}（{rt.username}）" if rt.remark else str(rt.username)
        desc = f"{time.strftime('%m-%d %H:%M:%S')} 账号「{label}」登录状态已失效（code={code} {str(msg)[:80]}），网页保活已挂起，需重新登录恢复。"
        with self.lock:
            self.pending_events.append((now, desc))
            if len(self.pending_events) > 60:
                self.pending_events = self.pending_events[-60:]
        if cfg.get("push_on_event"):
            self._emit_event(cfg, f"【登录失效告警】{label}", desc)

    def _emit_event(self, cfg: Dict[str, Any], title: str, desc: str) -> None:
        if not cfg.get("enabled"):
            return
        chans = [c for c in cfg.get("channels") or [] if c.get("enabled")]
        if not chans:
            return
        in_win = is_in_push_window_safe(cfg)
        if not in_win and not cfg.get("event_bypass_quiet"):
            log.info("[推送事件] 当前处于免打扰时段，事件已记录并留待下一份汇总补报：%s", desc[:60])
            return
        content = f"发生时间：{time.strftime('%Y-%m-%d %H:%M:%S')}\n\n{desc}\n\n处理建议：\n- 登录失效：打开 Web 控制台重新扫码/短信/密码登录，成功后会自动恢复原保活目标。\n- 保活连续失败：检查该平台服务状态或云电脑是否处于异常状态，也可查看实时日志。"
        if self._started:
            # 后台线程池投递：即使 webhook 超时也不会拖慢心跳线程或登录失效处理
            self._event_pool.submit(self._safe_deliver_event, cfg, chans, title, content)
        else:
            self._deliver(cfg, chans, title, content)

    def _safe_deliver_event(self, cfg: Dict[str, Any], chans: List[Dict[str, Any]], title: str, content: str) -> None:
        try:
            self._deliver(cfg, chans, title, content)
        except Exception as e:
            log.warning("[推送事件] 后台投递异常：%s", e)


def is_in_push_window_safe(cfg: Dict[str, Any]) -> bool:
    try:
        return is_in_push_window(cfg)
    except Exception:
        return True


class ZteWindowMinimizer:
    """中兴 auto 保活弹窗自动最小化守护（只最小化、绝不关闭窗口）。

    安全边界（绝不误伤用户自己打开的官方客户端窗口）：
    1. 只处理当前本服务处于 mode=='auto' 且未暂停、且存在活跃官方 SDK 桥接会话的目标；
    2. 只处理窗口所属进程的 exe 名严格等于 uSmartView_VDI_Client.exe，且属于桥接子进程树
       （或命令行 --vmid 精确等于该活跃 auto 目标 usid 的孤儿窗口进程）；
    3. 只对未拥有者（无 owner）、非 WS_CHILD、可见且尺寸 >=200x120 的顶层窗口执行 ShowWindow(SW_MINIMIZE)；
    4. 每个窗口句柄每次出现只自动最小化一次：用户主动从任务栏点开查看时不会反复强抢最小化。
    """

    class _PE32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]

    def __init__(self) -> None:
        self.seen_hwnds: set = set()
        self.seen_lock = threading.Lock()
        self.wake = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self.minimize_count = 0
        self.last_minimize_ts = 0.0
        self.last_active_auto_zte = 0

    def start(self) -> None:
        if sys.platform != "win32":
            return
        with self.seen_lock:
            if self.thread and self.thread.is_alive():
                return
            th = threading.Thread(target=self._loop, daemon=True, name="zte-auto-minimize")
            self.thread = th
            th.start()

    @staticmethod
    def config_enabled() -> bool:
        ctx = globals().get("CTX")
        if ctx is None or getattr(ctx, "auth", None) is None:
            return True
        try:
            with ctx.auth.lock:
                return ctx.auth.cfg.get("zte_auto_minimize", True) is not False
        except Exception:
            return True

    def public_info(self) -> Dict[str, Any]:
        return {
            "auto_minimize": self.config_enabled(),
            "minimize_count": int(self.minimize_count),
            "last_minimize_ts": float(self.last_minimize_ts),
            "active_auto_zte": int(self.last_active_auto_zte),
        }

    def on_config_changed(self, enabled: bool) -> None:
        if enabled:
            with self.seen_lock:
                self.seen_hwnds.clear()
        self.wake.set()

    @staticmethod
    def _toolhelp_procs() -> List[Tuple[int, int, str]]:
        k32 = ctypes.windll.kernel32
        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)
        if not snap or snap == wintypes.HANDLE(-1).value:
            return []
        out: List[Tuple[int, int, str]] = []
        try:
            pe = ZteWindowMinimizer._PE32W()
            pe.dwSize = ctypes.sizeof(pe)
            k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(ZteWindowMinimizer._PE32W)]
            k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(ZteWindowMinimizer._PE32W)]
            ok = k32.Process32FirstW(snap, ctypes.byref(pe))
            while ok:
                out.append((int(pe.th32ProcessID), int(pe.th32ParentProcessID), str(pe.szExeFile or "")))
                ok = k32.Process32NextW(snap, ctypes.byref(pe))
        finally:
            k32.CloseHandle(snap)
        return out

    def _collect_active_pairs(self) -> Dict[str, int]:
        """返回活跃 ZTE auto 目标 usid(str) -> 当前桥接进程 PID。桥接进程已退出时本轮跳过。"""
        ctx = globals().get("CTX")
        if ctx is None or getattr(ctx, "store", None) is None:
            return {}
        pairs: Dict[str, int] = {}
        try:
            with ctx.store.lock:
                rts = list(ctx.store.runtimes.values())
        except Exception:
            return {}
        for rt in rts:
            try:
                with rt.op_lock:
                    for usid, t in list(rt.targets.items()):
                        if t.get("paused") or t.get("mode") != "auto":
                            continue
                        item = rt.zte_map.get(usid)
                        if not item:
                            continue
                        sess = item[0]
                        p = getattr(sess, "proc", None)
                        if p is not None and p.poll() is None:
                            pairs[str(usid)] = int(p.pid)
            except Exception:
                continue
        return pairs

    def _find_candidate_pids(self, pairs: Dict[str, int]) -> Dict[int, str]:
        """返回 {pid: usid}，pid 均严格为 uSmartView_VDI_Client.exe。"""
        try:
            procs = self._toolhelp_procs()
        except Exception:
            return {}
        by_pid = {pid: (ppid, name) for pid, ppid, name in procs}
        children: Dict[int, List[int]] = {}
        for pid, (ppid, _name) in by_pid.items():
            children.setdefault(ppid, []).append(pid)

        descendants: set = set()
        queue = list(pairs.values())
        seen_root = set(queue)
        while queue:
            cur = queue.pop(0)
            descendants.add(cur)
            for ch in children.get(cur, []):
                if ch not in seen_root:
                    seen_root.add(ch)
                    queue.append(ch)

        out: Dict[int, str] = {}
        pid_to_usid = {}
        for u, bpid in pairs.items():
            pid_to_usid[bpid] = u

        # 父子链直接匹配（优先，严格不碰官方客户端进程树之外的桌面）
        for pid, (ppid, name) in by_pid.items():
            if name.lower() != "usmartview_vdi_client.exe":
                continue
            if pid in descendants:
                # 找到属于哪个 usid 的桥接子树
                cur = ppid
                hop = 0
                matched_u = ""
                while cur and hop < 16:
                    if cur in pid_to_usid:
                        matched_u = pid_to_usid[cur]
                        break
                    nxt = by_pid.get(cur, (0, ""))[0]
                    if nxt == cur:
                        break
                    cur = nxt
                    hop += 1
                out[pid] = matched_u
        # psutil 可用时补充 --vmid 兜底（针对中间 startclient.exe 已退出导致父 PID 链断裂的情况）
        need_usids = {u for u, u2 in out.items() if not u2}
        if need_usids or True:
            try:
                import psutil  # type: ignore
                for p in psutil.process_iter(["pid", "name"]):
                    try:
                        if str(p.info["name"] or "").lower() != "usmartview_vdi_client.exe":
                            continue
                        pid = int(p.info["pid"])
                        if pid in out and out[pid]:
                            continue
                        cmd = p.cmdline()
                        if not cmd:
                            continue
                        matched_u = ""
                        for i, arg in enumerate(cmd):
                            a = str(arg)
                            for u in pairs:
                                if a == u and i > 0 and str(cmd[i - 1]).lower() in ("--vmid",):
                                    matched_u = u
                                elif a.lower().startswith("--vmid=") and a.split("=", 1)[1] == u:
                                    matched_u = u
                            if matched_u:
                                break
                        if matched_u:
                            out[pid] = matched_u
                    except Exception:
                        continue
            except Exception:
                pass
        # 仅保留匹配到活跃 usid 的 PID（找不到归属的不动，宁可不最小化也不误最小化）
        return {pid: u for pid, u in out.items() if u in pairs}

    @staticmethod
    def _enum_visible_top_hwnds(pids: set) -> List[Tuple[int, int]]:
        if not pids:
            return []
        u32 = ctypes.windll.user32
        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
        results: List[Tuple[int, int]] = []
        u32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        u32.GetWindowThreadProcessId.restype = wintypes.DWORD
        u32.GetWindow.argtypes = [wintypes.HWND, wintypes.UINT]
        u32.GetWindow.restype = wintypes.HWND
        u32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
        u32.GetWindowLongW.restype = ctypes.c_long
        u32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]

        def _cb(hwnd, lparam):
            pid_v = wintypes.DWORD(0)
            u32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_v))
            if int(pid_v.value) not in pids:
                return True
            if not u32.IsWindowVisible(hwnd):
                return True
            if u32.GetWindow(hwnd, 4):  # GW_OWNER
                return True
            style = u32.GetWindowLongW(hwnd, -16)  # GWL_STYLE
            if style & 0x40000000:  # WS_CHILD
                return True
            rc = wintypes.RECT()
            if u32.GetWindowRect(hwnd, ctypes.byref(rc)):
                w = rc.right - rc.left
                h = rc.bottom - rc.top
                if w < 200 or h < 120:
                    return True
            results.append((int(hwnd), int(pid_v.value)))
            return True

        cb_ref = WNDENUMPROC(_cb)
        u32.EnumWindows(cb_ref, 0)
        return results

    def _loop(self) -> None:
        u32 = ctypes.windll.user32
        u32.IsWindow.argtypes = [wintypes.HWND]
        u32.IsWindow.restype = wintypes.BOOL
        u32.IsIconic.argtypes = [wintypes.HWND]
        u32.IsIconic.restype = wintypes.BOOL
        u32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
        u32.ShowWindow.restype = wintypes.BOOL
        u32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]

        while True:
            try:
                self.wake.wait(2.0)
                self.wake.clear()
                enabled = self.config_enabled()
                pairs = self._collect_active_pairs()
                self.last_active_auto_zte = len(pairs)
                with self.seen_lock:
                    self.seen_hwnds = {h for h in self.seen_hwnds if u32.IsWindow(wintypes.HWND(h))}
                    if not enabled or not pairs:
                        continue
                    cand = self._find_candidate_pids(pairs)
                    if not cand:
                        continue
                    hwnds = self._enum_visible_top_hwnds(set(cand.keys()))
                    for hwnd, pid in hwnds:
                        if hwnd in self.seen_hwnds:
                            continue
                        # 先标记 seen，避免同一轮重复处理；未最小化的才执行最小化
                        already_min = bool(u32.IsIconic(wintypes.HWND(hwnd)))
                        self.seen_hwnds.add(hwnd)
                        if already_min:
                            continue
                        u32.ShowWindow(wintypes.HWND(hwnd), 6)  # SW_MINIMIZE
                        self.minimize_count += 1
                        self.last_minimize_ts = time.time()
                        buf = ctypes.create_unicode_buffer(128)
                        u32.GetWindowTextW(wintypes.HWND(hwnd), buf, 128)
                        log.info("[中兴窗口最小化] 目标 %s 的桌面窗口已自动最小化到任务栏（hwnd=%s pid=%s 标题=%s）；点任务栏图标可查看，请勿点 X 关窗",
                                 cand.get(pid, ""), hwnd, pid, (buf.value or "")[:40])
            except Exception as e:
                log.warning("[中兴窗口最小化] 巡检异常：%s", e)


ZTE_MINIMIZER: Optional[ZteWindowMinimizer] = None
ZTE_MIN_INIT_LOCK = threading.Lock()


def get_zte_minimizer() -> ZteWindowMinimizer:
    global ZTE_MINIMIZER
    with ZTE_MIN_INIT_LOCK:
        if ZTE_MINIMIZER is None:
            ZTE_MINIMIZER = ZteWindowMinimizer()
        ZTE_MINIMIZER.start()
        return ZTE_MINIMIZER


def get_zte_policy_public() -> Dict[str, Any]:
    try:
        return get_zte_minimizer().public_info()
    except Exception:
        return {"auto_minimize": True, "minimize_count": 0, "last_minimize_ts": 0.0, "active_auto_zte": 0}


PUSH_MGR: Optional[PushManager] = None
PUSH_MGR_INIT_LOCK = threading.Lock()


LOG_CLEAN_PRESET_HOURS = (1.0, 6.0, 10.0, 24.0, 48.0, 72.0, 168.0, 720.0)


def _line_epoch_ts(line: str) -> Optional[float]:
    m = re.match(r"^\s*(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})", line or "")
    if not m:
        return None
    try:
        return time.mktime(time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S"))
    except Exception:
        return None


def _filter_log_file_lines(raw: bytes, cutoff_ts: float) -> Tuple[bytes, int, int]:
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines(True)
    out: List[str] = []
    removed = 0
    cur_keep = True
    saw_ts = False
    for ln in lines:
        ts = _line_epoch_ts(ln)
        if ts is not None:
            saw_ts = True
            cur_keep = ts >= cutoff_ts
        if cur_keep:
            out.append(ln)
        else:
            removed += 1
    # 若整份文件没有可解析时间戳，为稳妥起见不误删内容
    if not saw_ts:
        return raw, 0, len(lines)
    return "".join(out).encode("utf-8"), removed, len(out)


class LogCleaner:
    """按保留时长自动清理过期日志：内存缓冲、正在打开的活动 .log 文件（持 handler 锁安全重写）、过期轮转备份。"""

    def __init__(self, ctx=None, base_dir: Optional[Path] = None, mem_log=None) -> None:
        self.ctx = ctx if ctx is not None else CTX
        self.base_dir = Path(base_dir) if base_dir is not None else BASE_DIR
        self.mem_log = mem_log if mem_log is not None else MEM_LOG
        self.stop_ev = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self.lock = threading.Lock()  # 防止后台定时清理与手动「立即清理」并发执行
        self.last_auto_run_ts = time.time()  # 服务启动后先计时，避免启动瞬间马上重写日志文件

    def get_cfg(self) -> Dict[str, Any]:
        cfg = {"enabled": True, "hours": 168.0}
        try:
            saved = self.ctx.auth.cfg.get("log_clean_cfg")
            if isinstance(saved, dict):
                if "enabled" in saved:
                    cfg["enabled"] = bool(saved.get("enabled"))
                if "hours" in saved:
                    try:
                        h = float(saved.get("hours"))
                        if 0.1 <= h <= 720.0:
                            cfg["hours"] = round(h, 3)
                    except Exception:
                        pass
        except Exception:
            pass
        return cfg

    def current_cutoff_ts(self) -> float:
        cfg = self.get_cfg()
        if not cfg["enabled"]:
            return 0.0
        return time.time() - cfg["hours"] * 3600.0

    def status_meta(self) -> Dict[str, Any]:
        meta = self.ctx.auth.cfg.get("log_clean_meta") if isinstance(self.ctx.auth.cfg.get("log_clean_meta"), dict) else {}
        cutoff = self.current_cutoff_ts()
        next_in = None
        if self.get_cfg()["enabled"]:
            iv = self.check_interval_sec()
            next_in = max(0, int(self.last_auto_run_ts + iv - time.time()))
        return {
            "last_run_ts": float(meta.get("last_run_ts") or 0.0),
            "last_stats": meta.get("last_stats") if isinstance(meta.get("last_stats"), dict) else {},
            "cutoff_ts": cutoff,
            "next_auto_in_sec": next_in,
        }

    def check_interval_sec(self) -> float:
        h = self.get_cfg()["hours"]
        # 保留 1 小时时每 15 分钟检查一次；更长保留期最多每 1 小时检查一次（最少 5 分钟）
        return max(300.0, min(3600.0, h * 3600.0 / 4.0))

    def start(self) -> None:
        if self.thread and self.thread.is_alive():
            return
        self.thread = threading.Thread(target=self._loop, name="log-cleaner", daemon=True)
        self.thread.start()

    def _loop(self) -> None:
        while not self.stop_ev.wait(30.0):
            try:
                cfg = self.get_cfg()
                if not cfg["enabled"]:
                    continue
                if time.time() - self.last_auto_run_ts >= self.check_interval_sec():
                    self.clean_now(manual=False)
            except Exception:
                log.exception("日志自动清理异常")

    def save_config(self, raw: Any) -> Dict[str, Any]:
        if not isinstance(raw, dict):
            raise BadRequestError("清理设置格式不正确")
        enabled = bool(raw.get("enabled", True))
        try:
            hours = float(raw.get("hours", 168.0))
        except Exception:
            raise BadRequestError("清理时长（小时）必须是数字")
        if not (0.1 <= hours <= 720.0):
            raise BadRequestError("清理保留时长需在 0.1 ~ 720 小时之间（0.1小时≈6分钟，168小时=7天，720小时=30天）")
        hours = round(hours, 3)
        cfg = {"enabled": enabled, "hours": hours}
        self.ctx.auth.cfg["log_clean_cfg"] = cfg
        self.ctx.auth.save()
        # 修改设置后重置下次自动检查计时，避免保存后马上触发意外清理
        self.last_auto_run_ts = time.time()
        return cfg

    def clean_now(self, manual: bool = True) -> Dict[str, Any]:
        with self.lock:
            cfg = self.get_cfg()
            hours = cfg["hours"]
            cutoff_ts = time.time() - hours * 3600.0
            t0 = time.time()

            # 1. 清理内存日志缓冲（页面实时日志、账号/设备日志筛选的数据源）
            removed_mem = 0
            ml = self.mem_log
            if ml is not None:
                with ml.mlock:
                    before = len(ml.buf)
                    kept = [it for it in ml.buf if float(it.get("ts") or 0) >= cutoff_ts]
                    removed_mem = before - len(kept)
                    ml.buf.clear()
                    ml.buf.extend(kept)

            # 2. 收集当前进程里所有活动的日志文件 handler（按 baseFilename 去重）
            handlers_by_path: Dict[str, Any] = {}
            try:
                loggers = [logging.getLogger()] + [
                    v for v in list(logging.root.manager.loggerDict.values()) if isinstance(v, logging.Logger)
                ]
                for lg in loggers:
                    for h in list(getattr(lg, "handlers", []) or []):
                        bf = getattr(h, "baseFilename", None)
                        if bf and str(bf).lower().endswith(".log"):
                            handlers_by_path[str(Path(bf).resolve())] = h
            except Exception:
                pass

            candidate_paths = set(handlers_by_path.keys())
            for fname in ("cmcc_webapp.log", "cmcc_keepalive.log"):
                candidate_paths.add(str((self.base_dir / fname).resolve()))

            removed_file_lines = 0
            cleaned_files = []
            for fp_str in sorted(candidate_paths):
                fp = Path(fp_str)
                try:
                    if not fp.exists():
                        continue
                    h = handlers_by_path.get(fp_str)
                    if h is not None and hasattr(h, "lock"):
                        with h.lock:
                            raw = fp.read_bytes()
                            new_bytes, rm_lines, _ = _filter_log_file_lines(raw, cutoff_ts)
                            if rm_lines > 0 or len(new_bytes) != len(raw):
                                tmp = fp.with_name(fp.name + ".clean_tmp")
                                tmp.write_bytes(new_bytes)
                                try:
                                    if h.stream is not None:
                                        try:
                                            h.stream.flush()
                                        except Exception:
                                            pass
                                        try:
                                            h.stream.close()
                                        except Exception:
                                            pass
                                    os.replace(str(tmp), str(fp))
                                finally:
                                    if h.stream is None or h.stream.closed:
                                        try:
                                            h.stream = h._open()  # type: ignore[attr-defined]
                                        except Exception:
                                            pass
                            elif h.stream is None or h.stream.closed:
                                h.stream = h._open()  # type: ignore[attr-defined]
                    else:
                        raw = fp.read_bytes()
                        new_bytes, rm_lines, _ = _filter_log_file_lines(raw, cutoff_ts)
                        if rm_lines > 0 or len(new_bytes) != len(raw):
                            tmp = fp.with_name(fp.name + ".clean_tmp")
                            tmp.write_bytes(new_bytes)
                            os.replace(str(tmp), str(fp))
                    removed_file_lines += rm_lines
                    if rm_lines > 0:
                        cleaned_files.append(fp.name)
                except Exception as e:
                    log.warning("清理日志文件 %s 失败：%s", fp, e)

            # 3. 清理过期的轮转备份（如 cmcc_webapp.log.1/.2/.3），只删修改时间早于保留线的封闭旧文件
            removed_backup_files = 0
            try:
                for bp in list(self.base_dir.glob("*.log.*")):
                    mname = re.match(r"^(cmcc_webapp|cmcc_keepalive)\.log\.(\d+)$", bp.name)
                    if not mname or not bp.is_file():
                        continue
                    if str(bp.resolve()) in handlers_by_path:
                        continue
                    try:
                        if bp.stat().st_mtime < cutoff_ts:
                            bp.unlink()
                            removed_backup_files += 1
                    except Exception:
                        pass
            except Exception:
                pass

            stats = {
                "manual": bool(manual),
                "ts": t0,
                "hours": hours,
                "removed_mem": removed_mem,
                "removed_file_lines": removed_file_lines,
                "removed_backup_files": removed_backup_files,
                "duration_ms": round((time.time() - t0) * 1000, 1),
            }
            self.last_auto_run_ts = time.time()
            try:
                meta = self.ctx.auth.cfg.get("log_clean_meta") if isinstance(self.ctx.auth.cfg.get("log_clean_meta"), dict) else {}
                meta = dict(meta)
                meta["last_run_ts"] = stats["ts"]
                meta["last_stats"] = stats
                if not manual:
                    meta["auto_runs"] = int(meta.get("auto_runs") or 0) + 1
                self.ctx.auth.cfg["log_clean_meta"] = meta
                self.ctx.auth.save()
            except Exception:
                pass
            log.info("日志%s清理完成（保留近 %g 小时）：清理过期内存日志 %d 条、文件日志 %d 行、过期轮转备份 %d 个，耗时 %sms",
                     "手动" if manual else "自动", hours, removed_mem, removed_file_lines, removed_backup_files, stats["duration_ms"])
            return stats


LOG_CLEANER: Optional[LogCleaner] = None
LOG_CLEANER_INIT_LOCK = threading.Lock()


def get_log_cleaner() -> LogCleaner:
    global LOG_CLEANER
    with LOG_CLEANER_INIT_LOCK:
        if LOG_CLEANER is None:
            LOG_CLEANER = LogCleaner()
            LOG_CLEANER.start()
        return LOG_CLEANER


def get_push_mgr() -> PushManager:
    global PUSH_MGR
    with PUSH_MGR_INIT_LOCK:
        if PUSH_MGR is None:
            PUSH_MGR = PushManager()
            PUSH_MGR.start()
        return PUSH_MGR


# ─────────────────────────────────────────────────────────────────────────────
# 7. HTTP 服务器与 API 路由
# ─────────────────────────────────────────────────────────────────────────────

class WebServer(ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = True


class AppContext:
    def __init__(self, auth: WebAuth, store: AccountStore, tunnel: TunnelManager, port: int) -> None:
        self.auth = auth
        self.store = store
        self.tunnel = tunnel
        self.port = port


CTX: AppContext
HTTPD_REF: Dict[str, Any] = {"httpd": None}


def lan_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("223.5.5.5", 80))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"CMCCWeb/{WEB_BUILD}"

    def log_message(self, fmt: str, *args: Any) -> None:
        # 避免访问日志刷屏，仅 DEBUG 输出
        log.debug("[HTTP] " + fmt, *args)

    def _client_ip(self) -> str:
        return str(self.client_address[0])

    def _safe_write(self, body: bytes) -> None:
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionError, OSError):
            self.close_connection = True

    def _send_json(self, obj: dict, status: int = 200, extra_headers: Optional[List[Tuple[str, str]]] = None) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self._safe_write(body)

    def _send_html(self, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
        self.end_headers()
        self._safe_write(body)

    def _read_json(self) -> dict:
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return {}
        try:
            length = int(raw_len)
        except ValueError:
            self.close_connection = True
            raise BadRequestError("Content-Length 格式不合法")
        if length < 0:
            self.close_connection = True
            raise BadRequestError("Content-Length 不能为负数")
        if length == 0:
            return {}
        if length > 1024 * 1024:
            self.close_connection = True
            raise PayloadTooLargeError("请求体过大（上限 1MB）")
        raw = self.rfile.read(length)
        if len(raw) < length:
            self.close_connection = True
            raise BadRequestError("请求体未完整到达")
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise BadRequestError("JSON 格式错误")
        if obj is None:
            return {}
        if not isinstance(obj, dict):
            raise BadRequestError("请求体必须是 JSON 对象")
        return obj

    def _origin_ok(self) -> bool:
        """跨站 POST 防护（配合 Cookie SameSite=Lax）：若带 Origin 头，必须与请求 Host 一致。"""
        origin = self.headers.get("Origin", "")
        if not origin or origin.lower() == "null":
            return not origin  # 同源导航或普通非浏览器 API 不带 Origin；origin='null' 的跨源沙箱拒绝
        try:
            o_host = urllib.parse.urlsplit(origin).netloc.lower()
            req_host = str(self.headers.get("Host") or "").lower()
            return bool(o_host) and o_host == req_host
        except Exception:
            return False

    def _authed(self) -> bool:
        if CTX.auth.check_request(self.headers, self.path):
            return True
        self._send_json({"ok": False, "msg": "未登录或登录已过期", "need_login": True}, status=401)
        return False

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        try:
            if path in ("/", "/index.html"):
                self._send_html(INDEX_HTML.replace("__WEB_BUILD__", WEB_BUILD).replace("__APP_VERSION__", core.VERSION))
                return
            if path == "/api/ping":
                self._send_json({"ok": True, "app": APP_NAME, "build": WEB_BUILD})
                return
            if path == "/api/me":
                if CTX.auth.check_request(self.headers, path):
                    self._send_json({
                        "ok": True, "user": CTX.auth.cfg["admin_user"],
                        "must_change_pw": bool(CTX.auth.cfg.get("must_change_pw", False)),
                        "build": WEB_BUILD,
                    })
                else:
                    self._send_json({"ok": False, "need_login": True}, status=401)
                return
            if not path.startswith("/api/"):
                self._send_json({"ok": False, "msg": "Not found"}, status=404)
                return
            if not self._authed():
                return

            if path == "/api/state":
                tns = CTX.tunnel.snapshot()
                self._send_json({
                    "ok": True,
                    "build": WEB_BUILD,
                    "server_time": time.time(),
                    "lan_url": f"http://{lan_ip()}:{CTX.port}",
                    "local_url": f"http://127.0.0.1:{CTX.port}",
                    "tunnel": tns,
                    "zte_policy": get_zte_policy_public(),
                    "accounts": CTX.store.snapshot(),
                })
                return
            if path == "/api/logs":
                try:
                    since = int((qs.get("since") or ["0"])[0] or 0)
                except ValueError:
                    since = 0
                items, last_seq = MEM_LOG.query(since=since, limit=1000)
                self._send_json({"ok": True, "logs": items, "last_seq": last_seq, "cutoff_ts": get_log_cleaner().current_cutoff_ts()})
                return
            if path == "/api/logs/download":
                data = LOG_FILE.read_bytes() if LOG_FILE.exists() else b""
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="cmcc_webapp_log.txt"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self._safe_write(data)
                return
            if path == "/api/settings/api_token":
                self._send_json({"ok": True, "api_token": CTX.auth.cfg.get("api_token")})
                return
            if path == "/api/settings/push":
                pm = get_push_mgr()
                self._send_json({"ok": True, "push": pm.public_config(), "meta": pm.status_meta()})
                return
            if path == "/api/settings/log_clean":
                lc = get_log_cleaner()
                self._send_json({"ok": True, "clean": lc.get_cfg(), "meta": lc.status_meta()})
                return
            self._send_json({"ok": False, "msg": "接口不存在"}, status=404)
        except (BadRequestError, PayloadTooLargeError) as e:
            self._send_json({"ok": False, "msg": str(e)}, status=413 if isinstance(e, PayloadTooLargeError) else 400)
        except (BrokenPipeError, ConnectionError):
            self.close_connection = True
        except Exception as e:
            log.exception("GET 接口异常 %s", path)
            self._send_json({"ok": False, "msg": "服务器处理请求时出错，详情见运行日志"}, status=500)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        try:
            if not self._origin_ok():
                raise BadRequestError("跨站请求来源不被允许（Origin 校验失败）")
            body = self._read_json()
            if path == "/api/login":
                u = str(body.get("username") or "")
                p = str(body.get("password") or "")
                ok, msg = CTX.auth.verify(u, p, self._client_ip())
                if not ok:
                    self._send_json({"ok": False, "msg": msg}, status=401)
                    return
                tok = CTX.auth.make_token()
                cookie_val = f"cmcc_session={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age={7*86400}"
                log.info("Web 管理员登录成功（IP=%s）", self._client_ip())
                self._send_json({"ok": True, "user": CTX.auth.cfg["admin_user"],
                                 "must_change_pw": bool(CTX.auth.cfg.get("must_change_pw"))},
                                extra_headers=[("Set-Cookie", cookie_val)])
                return
            if path == "/api/logout":
                self._send_json({"ok": True}, extra_headers=[
                    ("Set-Cookie", "cmcc_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
                ])
                return
            if not self._authed():
                return

            if path == "/api/change_password":
                ok, msg = CTX.auth.change_password(str(body.get("old_password") or ""),
                                                   str(body.get("new_password") or ""))
                if ok:
                    tok = CTX.auth.make_token()
                    cookie_val = f"cmcc_session={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age={7*86400}"
                    log.info("Web 管理员密码已修改")
                    self._send_json({"ok": True, "msg": "密码修改成功"}, extra_headers=[("Set-Cookie", cookie_val)])
                else:
                    self._send_json({"ok": False, "msg": msg})
                return

            if path == "/api/qr/create":
                self._send_json(create_qr_session())
                return
            if path == "/api/qr/poll":
                self._send_json(poll_qr_session(str(body.get("qr_id") or "").strip()))
                return
            if path == "/api/qr/complete":
                _, payload = complete_qr_login(str(body.get("qr_id") or "").strip(), body)
                self._send_json(payload)
                return

            if path == "/api/sms/send":
                phone = validate_phone_number(str(body.get("phone") or ""))
                res = send_sms_via_client(get_sms_pre_client(), phone)
                self._send_json(res)
                return

            if path == "/api/import_client_token":
                try:
                    cred = read_official_client_credentials()
                except Exception as e:
                    self._send_json({"ok": False, "msg": str(e)})
                    return
                uname = cred["username"] or cred["phone"] or cred["userId"]
                phone = cred["phone"] if cred["phone"].isdigit() else ""
                with CTX.store.lock:
                    existing = next((r for r in CTX.store.runtimes.values()
                                     if r.username == uname or (phone and (r.sms_phone == phone or r.username == phone))), None)
                rt = existing
                created_new = False
                old_so = None
                if rt is None:
                    rt = CTX.store.add(uname, "", "导入官方客户端", False, 30,
                                       allow_empty_password=True, sms_phone=phone)
                    created_new = True
                else:
                    old_so = (rt.soho.soho_token, rt.soho.user_id, rt.soho.user_name, rt.soho.device_id)
                rt.soho.device_id = cred["deviceId"] or rt.soho.device_id
                rt.soho.soho_token = cred["sohoToken"]
                rt.soho.user_id = cred["userId"]
                rt.soho.user_name = cred["username"] or uname
                register_secret(cred["sohoToken"])
                try:
                    probe_resp = rt.soho.api_request(core.URLS["LIST_V6"], {"pageNum": 1})
                except Exception as e:
                    probe_resp = {"code": -1, "msg": str(e)}
                if probe_resp.get("code") != core.CODE_SUCCESS:
                    rt.soho.soho_token = ""
                    rt.soho.user_id = ""
                    if created_new:
                        CTX.store.remove(rt.id)
                    elif old_so:
                        rt.soho.soho_token, rt.soho.user_id, rt.soho.user_name, rt.soho.device_id = old_so
                    self._send_json({"ok": False, "msg": "官方客户端当前保存的登录凭证在服务端已失效（code=" +
                                                     str(probe_resp.get("code")) + "），请换用「短信验证码登录」。"})
                    return
                rt._save_token_cache()
                CTX.store.save()
                def _finish_import(r: AccountRuntime = rt) -> None:
                    try:
                        r._on_login_ok()
                        CTX.store.save()
                    except Exception as ex:
                        with r.op_lock:
                            r.state = "error"
                            r.state_msg = f"导入后初始化失败：{ex}"
                threading.Thread(target=_finish_import, daemon=True, name=f"imp-ok-{rt.id}").start()
                log.info("[导入凭证] 成功从本机官方客户端导入账号 %s（新建=%s）", rt.username, created_new)
                msg = (f"已从官方客户端导入账号「{uname}」登录凭证，正在上线"
                       + ("（列表中已有同名账号，已更新它的登录状态）" if not created_new else ""))
                self._send_json({"ok": True, "id": rt.id, "msg": msg})
                return

            if path == "/api/accounts/add":
                if str(body.get("login_type") or "password").strip().lower() == "sms":
                    phone = validate_phone_number(str(body.get("phone") or body.get("username") or ""))
                    sms_code = str(body.get("sms_code") or "").strip()
                    if not sms_code.isdigit() or not (4 <= len(sms_code) <= 8):
                        raise BadRequestError("请输入 4~8 位数字的短信验证码")
                    pre_client = get_sms_pre_client()
                    try:
                        info = sms_login_via_client(pre_client, phone, sms_code)
                    except Exception as e:
                        self._send_json({"ok": False, "msg": f"短信登录未成功，未添加账号：{e}"})
                        return
                    with CTX.store.lock:
                        existing = next((r for r in CTX.store.runtimes.values()
                                         if r.username == phone and not r.sub_account), None)
                    reused = existing is not None
                    if existing is None:
                        rt = CTX.store.add(phone, "", str(body.get("remark") or ""), False,
                                           body.get("hb_interval"), allow_empty_password=True, sms_phone=phone)
                    else:
                        rt = existing
                        rt.sms_phone = phone
                        remark_in = clean_remark(body.get("remark"))
                        if remark_in and not rt.remark:
                            rt.remark = remark_in
                    soho_sms = rt.soho
                    soho_sms.device_id = pre_client.device_id
                    soho_sms.session.cookies.update(pre_client.session.cookies)
                    soho_sms.soho_token = str(info.get("sohoToken") or "")
                    soho_sms.user_id = str(info.get("userId") or "")
                    soho_sms.user_name = str(info.get("username") or info.get("phone") or phone)
                    register_secret(soho_sms.soho_token)
                    rt._save_token_cache()
                    CTX.store.save()
                    def _finish_sms_add(r: AccountRuntime = rt) -> None:
                        try:
                            r._on_login_ok()
                            CTX.store.save()
                        except Exception as ex:
                            with r.op_lock:
                                r.state = "error"
                                r.state_msg = f"登录后初始化失败：{ex}"
                    threading.Thread(target=_finish_sms_add, daemon=True, name=f"sms-add-{rt.id}").start()
                    msg = ("该手机号账号已在列表中，已通过短信验证码登录上线" if reused
                           else f"短信登录成功！已添加账号「{phone}」，正在加载云电脑列表...")
                    self._send_json({"ok": True, "id": rt.id, "msg": msg, "login_started": True})
                    return
                rt = CTX.store.add(
                    str(body.get("username") or ""),
                    str(body.get("password") or ""),
                    str(body.get("remark") or ""),
                    bool(body.get("sub_account")),
                    body.get("hb_interval"),
                )
                ok, msg = rt.start_login_async()
                self._send_json({"ok": True, "id": rt.id, "login_started": ok,
                                 "msg": msg or ("已添加并启动登录" if ok else "已添加")})
                return

            m = re.match(r"^/api/accounts/([A-Za-z0-9]+)/(.+)$", path)
            if m:
                aid, sub = m.group(1), m.group(2)
                rt = CTX.store.get(aid)
                if not rt:
                    self._send_json({"ok": False, "msg": "账号不存在或已删除"}, status=404)
                    return

                if sub == "login":
                    ok, msg = rt.start_login_async(str(body.get("password") or ""),
                                                   str(body.get("captcha_code") or "").strip())
                    self._send_json({"ok": ok, "msg": msg})
                    return
                if sub == "sms_send":
                    phone = str(body.get("phone") or rt.sms_phone or rt.username).strip()
                    res = rt.send_sms_code(phone)
                    self._send_json(res)
                    return
                if sub == "sms_login":
                    phone = str(body.get("phone") or rt.sms_phone or rt.username).strip()
                    ok, msg = rt.sms_login_async(phone, str(body.get("sms_code") or ""))
                    self._send_json({"ok": ok, "msg": msg})
                    return
                if sub == "refresh_captcha":
                    try:
                        rt.refresh_captcha()
                        self._send_json({"ok": True})
                    except Exception as e:
                        self._send_json({"ok": False, "msg": str(e)})
                    return
                if sub == "logout":
                    rt.logout_account()
                    self._send_json({"ok": True})
                    return
                if sub == "edit":
                    # 先解析并校验全部参数到局部变量：任一字段非法抛 400 时不污染内存也不写盘（原子更新）
                    new_rk = clean_remark(body.get("remark")) if "remark" in body else None
                    new_hb = safe_float(body.get("hb_interval"), 30.0, 10.0, 300.0, "心跳间隔") if "hb_interval" in body else None
                    new_jit = safe_float(body.get("hb_jitter_pct"), 20.0, 0.0, 80.0, "心跳随机浮动幅度") if "hb_jitter_pct" in body else None
                    if "auto_resume_other_login" in body and not isinstance(body.get("auto_resume_other_login"), bool):
                        raise BadRequestError("auto_resume_other_login 必须为布尔值")
                    new_auto_ol = body.get("auto_resume_other_login") if "auto_resume_other_login" in body else None
                    if "auto_keepalive_on_login" in body and not isinstance(body.get("auto_keepalive_on_login"), bool):
                        raise BadRequestError("auto_keepalive_on_login 必须为布尔值")
                    new_auto_ka_login = body.get("auto_keepalive_on_login") if "auto_keepalive_on_login" in body else None
                    new_ol_min = safe_float(body.get("other_login_retry_min"), 2.0, 1.0, 120.0, "自动恢复检测间隔分钟") if "other_login_retry_min" in body else None
                    new_st = safe_float(body.get("status_interval"), 30.0, 15.0, 600.0, "状态巡检间隔") if "status_interval" in body else None
                    new_pw = str(body["password"]) if body.get("password") else None
                    touch_resume_probe = ("auto_resume_other_login" in body) or ("other_login_retry_min" in body)
                    with rt.op_lock:
                        if new_rk is not None:
                            old_rk = str(rt.remark or "")
                            rt.remark = new_rk
                            if old_rk != new_rk:
                                log.info("[账号备注 %s] 显示名称改为「%s」", rt.username, new_rk or "(默认账号名)")
                        if new_hb is not None:
                            rt.hb_interval = new_hb
                        if new_jit is not None:
                            rt.hb_jitter_pct = new_jit
                        if new_hb is not None or new_jit is not None:
                            now_e = time.time()
                            for _t in rt.targets.values():
                                if not _t.get("paused"):
                                    # 保留更近的原排期，最迟不超过一拍新随机间隔；避免刚发完心跳 1~2 秒又连发
                                    cur_nxt = float(_t.get("next_hb_ts") or 0.0)
                                    _t["next_hb_ts"] = min(cur_nxt, now_e + rt._next_hb_interval_sec()) if cur_nxt > now_e else now_e
                        if new_auto_ol is not None:
                            rt.auto_resume_other_login = new_auto_ol
                        if new_auto_ka_login is not None:
                            rt.auto_keepalive_on_login = new_auto_ka_login
                        if new_ol_min is not None:
                            rt.other_login_retry_min = new_ol_min
                        if touch_resume_probe:
                            for _t in rt.targets.values():
                                if _t.get("paused") and _t.get("pause_kind") == "other_login":
                                    _t["next_resume_ts"] = (time.time() + 5.0) if rt.auto_resume_other_login else 0.0
                        if new_st is not None:
                            rt.status_interval = new_st
                        rt.args_ns.sc_refresh_interval = rt.sc_refresh_interval
                        if new_pw:
                            rt.password = new_pw
                            rt.soho.password = new_pw
                            register_secret(rt.password)
                        cur_remark = rt.remark
                    CTX.store.save()
                    self._send_json({"ok": True, "msg": "设置已保存", "remark": cur_remark})
                    return
                if sub == "vm_alias":
                    if "usid" not in body or not isinstance(body.get("usid"), (str, int)):
                        raise BadRequestError("云电脑 ID 格式不正确")
                    if "alias" not in body or not isinstance(body.get("alias"), str):
                        raise BadRequestError("备注名必须是字符串")
                    uid_s = str(body.get("usid")).strip()[:32]
                    alias_s = "".join(ch for ch in body["alias"] if ch.isprintable()).strip()[:30]
                    with rt.op_lock:
                        if alias_s:
                            rt.vm_aliases[uid_s] = alias_s
                        else:
                            rt.vm_aliases.pop(uid_s, None)
                    CTX.store.save()
                    self._send_json({"ok": True, "msg": f"已设置备注：{alias_s}" if alias_s else "已清除该机器的备注"})
                    return
                if sub == "delete":
                    CTX.store.remove(aid)
                    log.info("已删除账号配置：%s（已停止其所有保活子会话）", rt.username)
                    self._send_json({"ok": True})
                    return
                if sub == "refresh":
                    try:
                        with LogScope(aid=rt.id):
                            rt.refresh_vms()
                        self._send_json({"ok": True, "count": len(rt.vms_cache)})
                    except Exception as e:
                        self._send_json({"ok": False, "msg": str(e)})
                    return
                if sub == "action":
                    action = str(body.get("action") or "")
                    raw_usids = body.get("usids")
                    all_flag = isinstance(raw_usids, str) and raw_usids.strip().lower() in ("all", "*", "__all__")
                    usids: List[Any] = []
                    if not all_flag:
                        if not isinstance(raw_usids, list) or not raw_usids:
                            self._send_json({"ok": False, "msg": "请先勾选或指定云电脑"})
                            return
                        usids = [u for u in raw_usids[:500] if isinstance(u, (str, int))]
                        if not usids:
                            self._send_json({"ok": False, "msg": "云电脑 ID 格式不正确"})
                            return
                    mode = str(body.get("mode") or "auto")
                    scope_usid = "" if all_flag else (str(usids[0]) if len(usids) == 1 else "")
                    try:
                        with LogScope(aid=rt.id, usid=scope_usid):
                            if action == "start":
                                if all_flag:
                                    # 一键开启该账号全部机器：列表过期/为空时先向平台拉最新列表，已有保活目标保持原模式
                                    with rt.op_lock:
                                        stale_vms = (time.time() - float(rt.vms_ts or 0) > 15.0) or not rt.vms_cache
                                    if stale_vms:
                                        try:
                                            rt.refresh_vms()
                                        except Exception as e_ref:
                                            log.warning("[一键全部保活 %s] 拉取机器列表异常：%s", rt.username, e_ref)
                                    with rt.op_lock:
                                        all_usids = [v.get("userServiceId") for v in list(rt.vms_cache) if v.get("userServiceId") is not None]
                                    if not all_usids:
                                        self._send_json({"ok": False, "total_vms": 0, "msg": "该账号下暂未查询到云电脑，请确认已订购云电脑或点「刷新列表」后重试"})
                                        return
                                    # 两个按钮语义明确对称：一键全部开启保活=全设 auto，全部仅心跳=全设 hb；
                                    # 已处于相同模式的目标由 start_targets 识别 already_same 跳过（不重启会话、不清零心跳排期）
                                    res_all = rt.start_targets(all_usids, mode=mode)
                                    res_all["total_vms"] = len(all_usids)
                                    self._send_json(res_all)
                                else:
                                    self._send_json(rt.start_targets(usids, mode=mode))
                            elif action == "stop":
                                if all_flag:
                                    with rt.op_lock:
                                        usids = list(rt.targets.keys())
                                    if not usids:
                                        self._send_json({"ok": True, "stopped": [], "msg": "该账号当前没有在保活的目标"})
                                        return
                                self._send_json(rt.stop_targets(usids))
                            elif action == "hb_now":
                                rt.manual_heartbeat(usids)
                                self._send_json({"ok": True, "msg": "已后台发送一次心跳测试，稍等 2~3 秒查看结果"})
                            elif action == "resume":
                                rt.resume_targets(usids)
                                self._send_json({"ok": True, "msg": "已恢复暂停的目标"})
                            else:
                                self._send_json({"ok": False, "msg": "未知操作"})
                    except Exception as e:
                        self._send_json({"ok": False, "msg": str(e)})
                    return

            if path == "/api/tunnel/quick":
                ok, msg = CTX.tunnel.start_quick()
                self._send_json({"ok": ok, "msg": msg})
                return
            if path == "/api/tunnel/frp":
                ok, msg = CTX.tunnel.start_frp(
                    str(body.get("server") or ""), body.get("port"),
                    str(body.get("token") or ""), body.get("remote_port"),
                    str(body.get("frpc_path") or ""),
                )
                self._send_json({"ok": ok, "msg": msg})
                return
            if path == "/api/tunnel/stop":
                CTX.tunnel.stop()
                self._send_json({"ok": True})
                return
            if path == "/api/settings/push":
                raw_cfg = body.get("push") if isinstance(body.get("push"), dict) else body
                pm = get_push_mgr()
                saved_cfg = pm.save_config(raw_cfg)
                self._send_json({"ok": True, "msg": "推送设置已保存", "push": saved_cfg, "meta": pm.status_meta()})
                return
            if path == "/api/settings/log_clean":
                lc = get_log_cleaner()
                saved_cfg = lc.save_config(body.get("clean") if isinstance(body.get("clean"), dict) else body)
                stats = lc.clean_now(manual=True) if body.get("run_now") else None
                self._send_json({"ok": True, "msg": "日志清理设置已保存", "clean": saved_cfg, "meta": lc.status_meta(), "stats": stats})
                return
            if path == "/api/push/test":
                ch_raw = body.get("channel")
                if not isinstance(ch_raw, dict):
                    raise BadRequestError("缺少 channel 参数")
                ctype = str(ch_raw.get("type") or "").strip()
                if ctype not in PUSH_CHANNEL_TYPES:
                    raise BadRequestError("不支持的推送渠道类型")
                pm = get_push_mgr()
                saved_cfg = pm._cfg()
                prev_ch = next((c for c in (saved_cfg.get("channels") or []) if str(c.get("id")) == str(ch_raw.get("id") or "")), None)
                ch_test = {
                    "id": str(ch_raw.get("id") or "") or ("test_" + secrets.token_hex(3)),
                    "type": ctype,
                    "name": str(ch_raw.get("name") or PUSH_CHANNEL_TYPES[ctype])[:40],
                    "token": str(ch_raw.get("token") or "").strip() or str((prev_ch or {}).get("token") or ""),
                    "secret": str(ch_raw.get("secret") or "").strip() or str((prev_ch or {}).get("secret") or ""),
                    "url": str(ch_raw.get("url") or "").strip(),
                }
                if ch_test["url"] and not ch_test["url"].startswith(("http://", "https://")):
                    raise BadRequestError("Webhook/接口地址必须以 http:// 或 https:// 开头")
                test_title = "移动云电脑推送测试"
                test_body = ("这是一条来自 CMCC Web 保活管理端的测试推送。\n"
                             "发送时间：" + time.strftime("%Y-%m-%d %H:%M:%S") + "\n"
                             "如果你看到这条消息，说明该推送渠道配置正确，保活报告与异常告警都会推送到这里。")
                ok, msg = send_push_channel(ch_test, test_title, test_body)
                with pm.lock:
                    pm.last_results[str(ch_test["id"])] = {"ok": ok, "msg": msg, "ts": time.time(), "name": ch_test["name"]}
                self._send_json({"ok": ok, "msg": msg})
                return
            if path == "/api/push/send_now":
                ok, msg = get_push_mgr().send_now_manual()
                self._send_json({"ok": ok, "msg": msg})
                return

            if path == "/api/zte_policy":
                val = body.get("auto_minimize")
                if not isinstance(val, bool):
                    raise BadRequestError("auto_minimize 必须为布尔值")
                with CTX.auth.lock:
                    CTX.auth.cfg["zte_auto_minimize"] = val
                    CTX.auth.save()
                get_zte_minimizer().on_config_changed(val)
                log.info("[中兴窗口策略] ZTE auto 弹窗自动最小化 = %s", "开启" if val else "关闭")
                self._send_json({"ok": True, "auto_minimize": val})
                return

            if path == "/api/server/shutdown":
                self._send_json({"ok": True, "msg": "Web 管理端正在关闭，所有本程序拉起的保活子会话也会一并断开（云电脑不关机）"})
                log.warning("收到管理员「彻底关闭 Web 服务」指令，正在优雅退出...")
                def _sd() -> None:
                    time.sleep(0.6)
                    try:
                        CTX.tunnel.stop()
                        with CTX.store.lock:
                            rts = list(CTX.store.runtimes.values())
                        for rt in rts:
                            rt.force_stop()
                    except Exception:
                        pass
                    if HTTPD_REF["httpd"] is not None:
                        try:
                            HTTPD_REF["httpd"].shutdown()
                        except Exception:
                            pass
                threading.Thread(target=_sd, daemon=True, name="web-shutdown").start()
                return

            self._send_json({"ok": False, "msg": "接口不存在"}, status=404)
        except PayloadTooLargeError as e:
            self.close_connection = True
            self._send_json({"ok": False, "msg": str(e)}, status=413)
        except BadRequestError as e:
            # 400 可能发生在读取请求体之前（如 Origin 拦截），关闭 keep-alive 连接避免未读字节污染下一条请求行
            self.close_connection = True
            self._send_json({"ok": False, "msg": str(e)}, status=400)
        except (BrokenPipeError, ConnectionError):
            self.close_connection = True
        except Exception as e:
            log.exception("POST 接口异常 %s", path)
            self._send_json({"ok": False, "msg": "服务器处理请求时出错，详情见运行日志"}, status=500)


# 前端单页模板（单文件内嵌 HTML/CSS/JS，无需外部静态资源）

INDEX_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN" data-theme="light">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
<link rel="icon" href="data:,">
<title>移动云电脑远程保活管理 __WEB_BUILD__</title>
<style>
:root {
  --bg: #f3f5f9; --card: #ffffff; --card2: #f8fafc; --border: #e2e8f0;
  --text: #0f172a; --muted: #64748b; --primary: #2563eb; --primary-h: #1d4ed8;
  --green: #10b981; --green-bg: #ecfdf5; --green-t: #047857;
  --red: #ef4444; --red-bg: #fef2f2; --red-t: #b91c1c;
  --amber: #f59e0b; --amber-bg: #fffbeb; --amber-t: #b45309;
  --blue-bg: #eff6ff; --blue-t: #1d4ed8; --purple-bg: #f5f3ff; --purple-t: #6d28d9;
  --shadow: 0 1px 3px rgba(15,23,42,.06), 0 4px 14px rgba(15,23,42,.04);
}
[data-theme="dark"] {
  --bg: #0b1120; --card: #131c31; --card2: #1b2640; --border: #263354;
  --text: #e2e8f0; --muted: #94a3b8; --primary: #3b82f6; --primary-h: #2563eb;
  --green-bg: #052e22; --green-t: #34d399;
  --red-bg: #3b1219; --red-t: #f87171;
  --amber-bg: #33220a; --amber-t: #fbbf24;
  --blue-bg: #132852; --blue-t: #60a5fa; --purple-bg: #2a1e5c; --purple-t: #c4b5fd;
  --shadow: 0 1px 3px rgba(0,0,0,.3);
}
* { box-sizing: border-box; }
body { margin: 0; font-family: "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; background: var(--bg); color: var(--text); font-size: 14px; line-height: 1.5; }
button, input, select { font: inherit; }
button { cursor: pointer; }
a { color: var(--primary); text-decoration: none; }

.topbar { position: sticky; top: 0; z-index: 30; background: var(--card); border-bottom: 1px solid var(--border); padding: 10px 18px; display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between; }
.brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 16px; flex-wrap: wrap; }
.ver { font-size: 11px; font-weight: 600; color: var(--blue-t); background: var(--blue-bg); padding: 2px 8px; border-radius: 999px; }
.nav { display: flex; gap: 6px; flex-wrap: wrap; }
.nav button { background: transparent; color: var(--muted); border: 1px solid transparent; padding: 6px 12px; border-radius: 8px; font-weight: 600; }
.nav button.active { background: var(--blue-bg); color: var(--blue-t); }
.nav-right { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }

.wrap { max-width: 1440px; margin: 0 auto; padding: 18px; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 14px; box-shadow: var(--shadow); padding: 16px; margin-bottom: 16px; }
.card-title { font-weight: 700; font-size: 15px; margin-bottom: 10px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.muted { color: var(--muted); font-size: 12px; }
.row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.spread { justify-content: space-between; }
.mt8 { margin-top: 8px; } .mt12 { margin-top: 12px; } .mb12 { margin-bottom: 12px; }

.btn { border: 1px solid var(--border); background: var(--card); color: var(--text); border-radius: 8px; padding: 6px 12px; font-size: 13px; font-weight: 600; transition: all .15s; display: inline-flex; align-items: center; gap: 4px; }
.btn:hover { background: var(--card2); border-color: var(--primary); }
.btn:disabled { opacity: .45; cursor: not-allowed; }
.btn.primary { background: var(--primary); border-color: var(--primary); color: #fff; }
.btn.primary:hover { background: var(--primary-h); }
.btn.success { background: var(--green); border-color: var(--green); color: #fff; }
.btn.danger { color: var(--red-t); border-color: var(--red); background: var(--red-bg); }
.btn.danger-solid { background: #dc2626; border-color: #dc2626; color: #fff; }
.btn.danger-solid:hover { background: #b91c1c; border-color: #b91c1c; }
.btn.busy-tag { opacity: .85; cursor: wait; border-style: dashed; }
.spinner { display: inline-block; width: 11px; height: 11px; border: 2px solid currentColor; border-right-color: transparent; border-radius: 50%; animation: cmccSpin .7s linear infinite; vertical-align: -1px; }
@keyframes cmccSpin { to { transform: rotate(360deg); } }
.btn.sm { padding: 4px 9px; font-size: 12px; border-radius: 7px; }
.btn.ghost { border-color: transparent; background: transparent; color: var(--muted); }

.badge { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 999px; white-space: nowrap; }
.b-green { background: var(--green-bg); color: var(--green-t); }
.b-red { background: var(--red-bg); color: var(--red-t); }
.b-amber { background: var(--amber-bg); color: var(--amber-t); }
.b-blue { background: var(--blue-bg); color: var(--blue-t); }
.b-purple { background: var(--purple-bg); color: var(--purple-t); }
.b-gray { background: var(--card2); color: var(--muted); border: 1px solid var(--border); }

input[type="text"], input[type="password"], input[type="number"], select {
  background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 7px 10px; font-size: 13px; outline: none;
}
input:focus, select:focus { border-color: var(--primary); box-shadow: 0 0 0 3px rgba(37,99,235,.12); }
label.fld { display: block; margin-bottom: 10px; font-size: 13px; font-weight: 600; }
label.fld input, label.fld select { display: block; width: 100%; margin-top: 5px; font-weight: 400; }

.banner { background: var(--amber-bg); color: var(--amber-t); border: 1px solid var(--amber); border-radius: 10px; padding: 10px 14px; margin-bottom: 14px; display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }
.net-grid { display: grid; grid-template-columns: 1fr 1.4fr; gap: 16px; }
@media (max-width: 900px) { .net-grid { grid-template-columns: 1fr; } .wrap { padding: 12px; } }
.url-box { font-family: Consolas, monospace; font-size: 13px; word-break: break-all; background: var(--card2); border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px; }

.acct-head { display: flex; justify-content: space-between; gap: 10px; flex-wrap: wrap; align-items: flex-start; }
.acct-name { font-size: 17px; font-weight: 700; }
.stat-strip { display: flex; flex-wrap: wrap; gap: 8px 18px; font-size: 12px; color: var(--muted); background: var(--card2); border-radius: 10px; padding: 8px 12px; margin: 12px 0; }
.batch-bar { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; padding: 8px 0 12px; border-bottom: 1px dashed var(--border); margin-bottom: 12px; }

.vm-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(420px, 100%), 1fr)); gap: 12px; }
@media (max-width: 520px) { .vm-grid { grid-template-columns: 1fr; } }
.vm-card { background: var(--card2); border: 2.5px solid var(--border); border-radius: 12px; padding: 12px; }
.vm-card.active { border-color: var(--primary); box-shadow: 0 0 0 2px rgba(59,130,246,.22); }
.vm-card.ka-on { border-color: var(--green-t); box-shadow: inset 4px 0 0 var(--green-t), 0 0 0 2px rgba(34,197,94,.3); }
.vm-card.ka-paused { border-color: var(--amber-t); box-shadow: inset 4px 0 0 var(--amber-t), 0 0 0 2px rgba(245,158,11,.32); }
.vm-card.ka-bad { border-color: #ef4444; box-shadow: inset 4px 0 0 #ef4444, 0 0 0 2px rgba(239,68,68,.32); }
.vm-card.ka-bad .ka-box { border-color: rgba(239,68,68,.55); }
.ka-state-bad { font-weight: 800; font-size: 16px; color: var(--red-t); margin-bottom: 5px; }
.ka-state-on { font-weight: 800; font-size: 16px; color: #16a34a; margin-bottom: 5px; }
.ka-state-hb { font-weight: 800; font-size: 16px; color: #0284c7; margin-bottom: 5px; }
[data-theme="dark"] .ka-state-on { color: #4ade80; }
[data-theme="dark"] .ka-state-hb { color: #38bdf8; }
@keyframes cmccCodeBlink { 0%, 100% { opacity: 1; transform: scale(1); } 50% { opacity: .25; transform: scale(.97); } }
.badge.code-badge { font-size: 15px; font-weight: 800; padding: 3px 11px; letter-spacing: .3px; }
.badge.code-ok { background: #dcfce7; color: #15803d; border: 1px solid #16a34a; }
.badge.code-warn { background: #fef08a; color: #854d0e; border: 1px solid #eab308; }
.badge.code-err { background: #fef08a; color: #854d0e; border: 1.5px solid #eab308; box-shadow: 0 0 8px rgba(234,179,8,.35); animation: cmccCodeBlink .85s ease-in-out infinite; }
[data-theme="dark"] .badge.code-ok { background: rgba(34,197,94,.2); color: #4ade80; border-color: rgba(34,197,94,.6); }
[data-theme="dark"] .badge.code-warn { background: rgba(250,204,21,.2); color: #fde047; border-color: rgba(250,204,21,.6); }
[data-theme="dark"] .badge.code-err { background: rgba(250,204,21,.24); color: #fef08a; border-color: #facc15; box-shadow: 0 0 12px rgba(250,204,21,.55); }
.remain-val { font-size: 17px !important; font-weight: 800; color: #0284c7; letter-spacing: .3px; }
.remain-val.zero { color: #ea580c !important; }
[data-theme="dark"] .remain-val { color: #38bdf8 !important; text-shadow: 0 0 10px rgba(56,189,248,.28); }
[data-theme="dark"] .remain-val.zero { color: #fb923c !important; }
.dc-policy-line { font-size: 14.5px; font-weight: 700; color: #c2410c; margin-top: 6px; }
[data-theme="dark"] .dc-policy-line { color: #fdba74; }
.vm-top { display: flex; align-items: flex-start; gap: 8px; flex-wrap: wrap; justify-content: space-between; }
.vm-title { font-weight: 700; font-size: 15px; word-break: break-all; }
.vm-spec-badge { display: inline-flex; align-items: center; font-weight: 800; font-size: 15px; padding: 4px 11px; border-radius: 8px; background: var(--blue-bg); color: var(--blue-t); border: 1px solid var(--blue-t); white-space: nowrap; letter-spacing: .5px; cursor: default; }
.vm-spec-detail { font-size: 12px; color: var(--text); opacity: .85; margin-top: 4px; word-break: break-all; }
.vm-meta { font-size: 11px; color: var(--muted); font-family: Consolas, monospace; margin-top: 4px; word-break: break-all; }
.ka-box { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px; margin-top: 8px; font-size: 12px; }
.vm-actions { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }

.captcha-row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; background: var(--purple-bg); padding: 12px; border-radius: 10px; margin-top: 12px; }
.captcha-row img { height: 44px; border-radius: 6px; cursor: pointer; background: #fff; border: 1px solid var(--border); }

#view-logs, #view-settings { display: none; }
#logBox { background: #0f172a; color: #e2e8f0; font-family: Consolas, "Courier New", monospace; font-size: 12px; border-radius: 10px; padding: 12px; height: 68vh; overflow: auto; white-space: pre-wrap; word-break: break-all; }
.log-INFO { color: #cbd5e1; } .log-WARNING { color: #fbbf24; } .log-ERROR { color: #f87171; } .log-DEBUG { color: #94a3b8; }

.overlay { position: fixed; inset: 0; background: rgba(15,23,42,.55); z-index: 100; display: none; align-items: center; justify-content: center; padding: 16px; }
.overlay.show { display: flex; }
.modal { background: var(--card); border: 1px solid var(--border); border-radius: 16px; width: 100%; max-width: 480px; max-height: 90vh; overflow: auto; padding: 20px; box-shadow: 0 20px 50px rgba(0,0,0,.25); }
.modal h3 { margin: 0 0 14px; font-size: 17px; }

#loginPage { position: fixed; inset: 0; background: linear-gradient(135deg, #1e3a8a, #2563eb 55%, #0ea5e9); z-index: 200; display: flex; align-items: center; justify-content: center; padding: 20px; }
.login-card { background: #fff; color: #0f172a; border-radius: 18px; padding: 30px; width: 100%; max-width: 390px; box-shadow: 0 25px 60px rgba(0,0,0,.25); }
.login-card input { width: 100%; background: #f8fafc; color: #0f172a; border: 1px solid #cbd5e1; margin-top: 6px; }
.login-card label { display: block; margin-bottom: 14px; font-weight: 600; font-size: 13px; }

.toast-wrap { position: fixed; top: 64px; right: 16px; z-index: 300; display: flex; flex-direction: column; gap: 8px; max-width: 90vw; }
.toast { background: #0f172a; color: #fff; padding: 12px 16px; border-radius: 10px; font-size: 13px; font-weight: 600; box-shadow: 0 8px 24px rgba(0,0,0,.28); max-width: 440px; word-break: break-word; border-left: 5px solid #94a3b8; }
.toast.t-ok { background: #15803d; border-left-color: #bbf7d0; }
.toast.t-warn { background: #b45309; border-left-color: #fde68a; }
.toast.t-err { background: #b91c1c; border-left-color: #fecaca; }
.mono { font-family: Consolas, monospace; }

#kaAlertPop { position: fixed; right: 20px; bottom: 20px; z-index: 60; width: 356px; max-width: calc(100vw - 32px); background: var(--card); color: var(--text); border: 2.5px solid #ef4444; border-radius: 12px; overflow: hidden; box-shadow: 0 12px 32px rgba(0,0,0,.4); display: none; }
#kaAlertPop.alert-flash { animation: kaAlertBoxFlash 1.15s ease-in-out infinite; }
@keyframes kaAlertBoxFlash {
  0%, 100% { box-shadow: 0 10px 28px rgba(0,0,0,.38), 0 0 0 0 rgba(239,68,68,.65); border-color: #ef4444; }
  50% { box-shadow: 0 10px 28px rgba(0,0,0,.38), 0 0 0 9px rgba(239,68,68,0); border-color: #f59e0b; }
}
.ka-alert-hd { background: #dc2626; color: #fff; font-weight: 800; font-size: 15px; padding: 10px 12px; display: flex; align-items: center; justify-content: space-between; cursor: pointer; }
.ka-alert-close { background: rgba(255,255,255,.2); color: #fff; border: none; border-radius: 6px; width: 26px; height: 26px; font-size: 19px; line-height: 22px; cursor: pointer; font-weight: 800; }
.ka-alert-close:hover { background: rgba(255,255,255,.35); }
.ka-alert-body { max-height: 300px; overflow-y: auto; padding: 6px; }
.ka-alert-row { padding: 8px 10px; border-radius: 8px; cursor: pointer; border: 1px solid var(--border); margin-bottom: 6px; background: var(--card2); }
.ka-alert-row:hover { border-color: #ef4444; background: rgba(239,68,68,.08); }
.ka-alert-row-top { display: flex; align-items: center; gap: 8px; font-size: 14px; }
.ka-alert-tag { background: #fee2e2; color: #b91c1c; font-size: 11px; font-weight: 700; padding: 1px 7px; border-radius: 999px; }
[data-theme="dark"] .ka-alert-tag { background: rgba(239,68,68,.22); color: #fca5a5; }
.ka-alert-go { margin-left: auto; color: var(--primary); font-size: 12px; font-weight: 700; }
.ka-alert-sub { font-size: 12px; color: var(--muted); margin-top: 4px; line-height: 1.45; }
.ka-alert-ft { padding: 6px 12px 10px; }
.ka-alert-btn { width: 100%; border: none; border-radius: 8px; background: #dc2626; color: #fff; font-size: 14px; font-weight: 800; padding: 8px 10px; cursor: pointer; }
.ka-alert-btn:hover { background: #b91c1c; }
.ka-alert-tip { font-size: 11px; color: var(--muted); text-align: center; margin-top: 6px; }
.vm-card.alert-highlight { outline: 3.5px solid #facc15; outline-offset: 3px; animation: kaCardHlPulse .9s ease-in-out infinite; }
@keyframes kaCardHlPulse { 0%,100% { outline-color: #facc15; } 50% { outline-color: #38bdf8; } }
</style>
</head>
<body>

<div id="loginPage">
  <div class="login-card">
    <div style="font-size:21px;font-weight:800;margin-bottom:6px;">移动云电脑远程保活管理</div>
    <div class="muted" style="margin-bottom:20px;">Web 控制台 __WEB_BUILD__（对齐官方 __APP_VERSION__ 协议）</div>
    <label>管理员账号<input type="text" id="loginUser" value="admin" autocomplete="username"></label>
    <label>管理员密码<input type="password" id="loginPass" placeholder="请输入管理员密码" autocomplete="current-password" onkeydown="if(event.key==='Enter')doLogin()"></label>
    <button class="btn primary" style="width:100%;justify-content:center;padding:10px;font-size:14px;" id="loginBtn" onclick="doLogin()">登录控制台</button>
    <div id="loginErr" style="color:#b91c1c;font-size:12px;margin-top:10px;min-height:18px;"></div>
    <div style="font-size:12px;color:#64748b;margin-top:10px;">初始默认账号 admin / 密码 admin123（登录后请尽快在「远程与设置」修改）。所有 API 均需登录鉴权。</div>
  </div>
</div>

<div id="appShell" style="display:none;">
<div class="topbar">
  <div class="brand">移动云电脑保活控制台 <span class="ver">__WEB_BUILD__</span></div>
  <div class="nav">
    <button id="tab-console" class="active" onclick="switchView('console')">云电脑控制台</button>
    <button id="tab-logs" onclick="switchView('logs')">实时日志</button>
    <button id="tab-settings" onclick="switchView('settings')">远程与设置</button>
  </div>
  <div class="nav-right">
    <button class="btn sm" onclick="toggleTheme()" id="themeBtn">深色</button>
    <button class="btn sm" onclick="openChangePwModal()">改密码</button>
    <button class="btn sm" onclick="doLogout()">退出</button>
  </div>
</div>

<div class="wrap">
<div id="authBanner" style="display:none;"></div>
  <div id="pwBanner" class="banner" style="display:none;">
    <span>当前仍是默认管理员密码 <b>admin123</b>。若开启公网远程访问，请务必立即修改密码！</span>
    <button class="btn sm primary" onclick="openChangePwModal()">立即修改</button>
  </div>

  <!-- 控制台视图 -->
  <div id="view-console">
    <div class="net-grid">
      <div class="card" style="margin-bottom:0;">
        <div class="card-title">局域网 / 同网段直接访问</div>
        <div class="url-box" id="lanUrlBox">加载中...</div>
        <div class="row mt8">
          <button class="btn sm" onclick="copyText(document.getElementById('lanUrlBox').textContent)">复制地址</button>
          <span class="muted">同一内网/WiFi 下的手机、电脑可直接打开，需输入管理员密码。</span>
        </div>
      </div>
      <div class="card" style="margin-bottom:0;">
        <div class="card-title">公网远程访问（人在外面用手机流量也能管）</div>
        <div id="tunnelBox">加载中...</div>
      </div>
    </div>

    <div class="row spread mt12 mb12" style="margin-top:16px;">
      <div class="row">
        <button class="btn primary" onclick="openAddAccountModal()">+ 添加云电脑账号</button>
        <button class="btn" onclick="manualRefreshAll()">刷新全部列表</button>
        <button class="btn sm" onclick="setAllAcctsCollapsed(false)" title="展开所有账号的设备列表">全部展开</button>
        <button class="btn sm" onclick="setAllAcctsCollapsed(true)" title="收起所有账号，只保留一行摘要">全部收起</button>
        <button class="btn sm" onclick="previewKaAlertPopup()" title="弹出一次演示用的右下角闪烁异常提醒，可点击条目测试跳转到真实机器卡片（不改动任何保活状态）">预览异常提醒</button>
      </div>
      <div class="muted">线路自动识别：<span class="badge b-blue">川云 SC</span> 纯 HTTP 开机不弹窗 · <span class="badge b-amber">中兴 ZTE</span> 默认仅心跳（切开机保活&amp;心跳需确认，弹窗自动最小化勿点 X）</div>
    </div>

    <div id="accountsContainer"><div class="card muted">正在加载账号与云电脑状态...</div></div>
  </div>

  <!-- 日志视图 -->
  <div id="view-logs">
    <div class="card">
      <div class="row mb12" style="background:rgba(56,189,248,.07);border:1px solid rgba(56,189,248,.28);padding:10px 12px;border-radius:10px;flex-wrap:wrap;align-items:center;gap:8px;">
        <span style="font-size:13px;font-weight:800;color:var(--primary);">🧹 日志自动清理</span>
        <span class="muted" style="font-size:12px;">自动清除超过保留时长的日志（默认保留一周）：</span>
        <select id="logCleanPreset" onchange="onLogCleanPresetChange()" style="min-width:170px;">
          <option value="1">保留近 1 小时（1h）</option>
          <option value="6">保留近 6 小时</option>
          <option value="10">保留近 10 小时（10h）</option>
          <option value="24">保留近 24 小时（1 天）</option>
          <option value="48">保留近 48 小时（2 天）</option>
          <option value="72">保留近 72 小时（3 天）</option>
          <option value="168">保留近 7 天（默认一周）</option>
          <option value="720">保留近 30 天</option>
          <option value="custom">自定义小时…</option>
          <option value="off">关闭自动清理</option>
        </select>
        <input type="number" id="logCleanCustomHours" placeholder="输入小时数，如 2、0.5、36" min="0.1" max="720" step="0.1" style="width:190px;display:none;" onchange="saveLogCleanSettings()">
        <button class="btn sm primary" onclick="saveLogCleanSettings(true)">保存设置</button>
        <button class="btn sm" onclick="runLogCleanNow()" title="立即按当前保留时长清理过期日志（不会清空保留期内的正常日志）">立即清理一次</button>
        <div class="muted" id="logCleanStatus" style="font-size:12px;width:100%;margin-top:2px;">正在读取清理配置…</div>
      </div>
      <div class="row mb12" style="background:var(--card2);padding:10px 12px;border-radius:10px;">
        <label style="font-size:13px;font-weight:600;">账号筛选
          <select id="logAccountSel" onchange="onLogAccountChange()" style="min-width:190px;max-width:75vw;margin-left:4px;"></select>
        </label>
        <label style="font-size:13px;font-weight:600;">设备筛选
          <select id="logDeviceSel" onchange="onLogDeviceChange()" style="min-width:250px;max-width:80vw;margin-left:4px;"></select>
        </label>
        <span class="muted" id="logMatchInfo" style="font-size:12px;"></span>
      </div>
      <div class="row spread mb12">
        <div class="row">
          <select id="logLevel" onchange="renderLogs()">
            <option value="ALL">全部级别</option><option value="INFO">INFO 及以上</option>
            <option value="WARNING">WARNING / ERROR</option><option value="ERROR">仅 ERROR</option>
          </select>
          <input type="text" id="logKeyword" placeholder="按关键词过滤（如 4043、getConnectInfo）" style="width:250px;max-width:75vw;" oninput="renderLogs()">
          <label class="row" style="gap:4px;font-size:13px;"><input type="checkbox" id="logAutoScroll" checked>自动滚动</label>
        </div>
        <div class="row">
          <button class="btn sm" id="logPauseBtn" onclick="toggleLogPause()">暂停刷新</button>
          <button class="btn sm" onclick="clearLogView()">清屏显示</button>
          <button class="btn sm primary" onclick="downloadFilteredLogs()">导出当前筛选日志</button>
          <button class="btn sm" onclick="downloadLogs()">下载完整日志</button>
        </div>
      </div>
      <div id="logBox"></div>
    </div>
  </div>

  <!-- 设置视图 -->
  <div id="view-settings">
    <div class="net-grid">
      <div class="card">
        <div class="card-title">修改 Web 管理员密码</div>
        <label class="fld">原密码<input type="password" id="oldPw"></label>
        <label class="fld">新密码（至少 6 位）<input type="password" id="newPw"></label>
        <label class="fld">确认新密码<input type="password" id="newPw2"></label>
        <button class="btn primary" onclick="submitChangePwInline()">保存新密码</button>
      </div>
      <div class="card">
        <div class="card-title">自定义 frp 内网穿透（可选，配合自有 frp 服务器）</div>
        <div class="muted mb12">没有自己的 frp 服务器的话，直接用控制台上方的「一键开启公网 HTTPS 访问」即可，无需填这里。</div>
        <div class="row">
          <input type="text" id="frpServer" placeholder="服务器地址（如 frp.example.com）" style="flex:1;min-width:180px;">
          <input type="number" id="frpPort" placeholder="frp端口 默认7000" style="width:150px;">
        </div>
        <div class="row mt8">
          <input type="password" id="frpToken" placeholder="frp token（无则留空）" style="flex:1;min-width:160px;">
          <input type="number" id="frpRemote" placeholder="映射远程端口 如18081" style="width:190px;">
        </div>
        <label class="fld mt8">frpc.exe 路径（留空自动找 tools\frpc.exe）<input type="text" id="frpPath" placeholder="C:\path\to\frpc.exe"></label>
        <div class="row">
          <button class="btn primary" onclick="startFrp()">启动 frp 隧道</button>
          <button class="btn danger" onclick="stopTunnel()">停止当前所有隧道</button>
        </div>
      </div>
    </div>
    <div class="card">
      <div class="card-title">API Token（供脚本/外部工具免 Cookie 调用）</div>
      <div class="row">
        <div class="url-box" style="flex:1;min-width:240px;color:var(--muted);letter-spacing:1px;" id="apiTokenBox">••••••••••••••••（已隐藏）</div>
        <button class="btn sm" id="apiTokenToggleBtn" onclick="toggleApiToken()">显示</button>
        <button class="btn sm" onclick="copyApiToken()">复制</button>
      </div>
      <div class="muted mt8">调用示例：请求头加 <span class="mono">Authorization: Bearer 上方Token</span> 即可访问 <span class="mono">/api/state</span> 等接口。默认隐藏，点「显示」查看、「隐藏」收起；切到其他标签页或退出登录会自动隐藏（隐藏状态下点「复制」复制的仍是完整 Token）。</div>
    </div>
<div class="card">
      <div class="card-title">中兴 ZTE 保活默认与弹窗窗口策略</div>
      <div class="muted mb12" style="line-height:1.7;">
        中兴 ZTE 机器在「登录后自动开启保活」时<b>默认开启「仅心跳」</b>（只发 HTTP 心跳，不弹官方桌面窗口）；手动点击「开机保活&心跳」「一键全部开启保活&心跳」「选中开机保活&心跳」等按钮要把中兴切为 <code>auto</code> 时，页面会先弹出确认框（内容：「ZTE协议云电脑开启开机保活&amp;心跳会弹窗（自动最小化）占用内存 是否开启」），点「确定」才执行，点「取消」不执行。<br>
        川云 SC 机器登录自动保活仍为默认 <code>auto</code>（纯 HTTP 无窗），点击开启保活也不受中兴确认框影响。
      </div>
      <label style="display:flex;align-items:center;gap:8px;font-weight:700;cursor:pointer;">
        <input type="checkbox" id="zteAutoMinChk" style="width:auto;" onchange="saveZteAutoMinimize(this.checked)"> 中兴 auto 弹窗后自动最小化到任务栏（默认开启，只最小化不关闭）
      </label>
      <div class="muted mt8" style="font-size:12px;">开启后，脚本拉起的 ZTE 官方桌面窗口一旦弹出会自动最小化到任务栏，不遮挡桌面；需要看一眼时点任务栏图标还原即可（手动点开查看不会和你抢窗口，<b>请勿点右上角 X 关窗</b>，手动关窗约 30 秒后会自动回弹重连）。</div>
      <div id="zteAutoMinMeta" class="muted mt8" style="font-size:12px;"></div>
    </div>

    <div class="card" id="pushSettingsCard">
      <div class="card-title">推送服务（保活报告 / 异常告警推送到微信、企微、钉钉等）</div>
      <div class="muted mb12" style="line-height:1.7;">
        支持 PushPlus（填入 Token 即推微信）、Server酱、企业微信、钉钉、飞书、Bark 和自定义 Webhook。
        推送内容按「账号（备注名）- 设备保活状态与成功次数」逐台列出，遇到<b>保活失败、账号登录失效、保活异常暂停</b>会在标题和正文开头用【异常】重点标注。
      </div>

      <div class="row" style="align-items:center;flex-wrap:wrap;gap:14px;">
        <label style="display:flex;align-items:center;gap:6px;font-weight:700;cursor:pointer;">
          <input type="checkbox" id="pushEnabledChk"> 启用推送总开关
        </label>
        <label style="display:flex;align-items:center;gap:6px;cursor:pointer;" title="账号登录失效时本网页顶部红色横幅附带的提示音开关（保存在当前浏览器）">
          <input type="checkbox" id="authSoundChk" onchange="toggleAuthSound(this.checked)"> 页面登录失效提示音
        </label>
        <button type="button" class="btn sm" onclick="testAuthBeep()">试听提示音</button>
      </div>

      <hr style="border:none;border-top:1px solid var(--border);margin:12px 0;">

      <div class="row" style="align-items:flex-end;flex-wrap:wrap;">
        <label class="fld" style="min-width:230px;">推送频度
          <select id="pushFreqMode" onchange="onPushFreqUIChange()">
            <option value="interval">按固定时间间隔推送汇总</option>
            <option value="each">每次保活之后推送（带防刷最小间隔）</option>
          </select>
        </label>
        <label class="fld" id="pushIvPresetWrap" style="min-width:170px;">定时推送间隔
          <select id="pushIvPreset" onchange="onPushFreqUIChange()">
            <option value="10">每 10 分钟</option>
            <option value="30">每半小时（30 分钟）</option>
            <option value="60">每小时（60 分钟）</option>
            <option value="custom">自定义分钟数…</option>
          </select>
        </label>
        <label class="fld" id="pushIvCustomWrap" style="display:none;width:160px;">自定义间隔（1~1440 分钟）
          <input type="number" id="pushIvCustom" min="1" max="1440" step="1" value="30">
        </label>
        <label class="fld" id="pushMinEachWrap" style="display:none;width:210px;">最小推送间隔（30~3600 秒）
          <input type="number" id="pushMinEachSec" min="30" max="3600" step="10" value="300">
        </label>
      </div>
      <div id="pushEachWarn" class="muted" style="display:none;color:#b45309;font-size:12px;margin-top:-4px;margin-bottom:8px;">
        ⚠ 防额度耗尽提醒：「每次保活后推送」会在每次心跳结束后触发，并受上方「最小推送间隔」节流（默认 300 秒）。PushPlus 免费版通常每天仅约 200 条额度，间隔设太小（如 30 秒）约 1.5 小时就会耗尽当天额度导致后续推送失败！
      </div>

      <div class="row mt8" style="align-items:center;flex-wrap:wrap;gap:10px;">
        <label style="display:flex;align-items:center;gap:6px;cursor:pointer;">
          <input type="checkbox" id="pushTimeLimitChk" onchange="onPushFreqUIChange()"> 限制推送时间段（时间段外免打扰不推送）
        </label>
        <span id="pushTimeRangeWrap" class="row" style="align-items:center;gap:6px;">
          <input type="time" id="pushStartTime" value="07:00" style="padding:5px 8px;">
          <span class="muted">至</span>
          <input type="time" id="pushEndTime" value="23:00" style="padding:5px 8px;">
        </span>
      </div>
      <div class="muted" style="font-size:12px;">支持跨零点设置（例如 22:00 至 07:00 表示夜间允许时段）；开始与结束设为同一时刻表示全天允许。免打扰时段跳过的汇总不会丢：进入允许时段后会第一时间补发一份最新报告。</div>

      <div class="row mt8" style="align-items:center;flex-wrap:wrap;gap:14px;">
        <label style="display:flex;align-items:center;gap:6px;cursor:pointer;" title="账号登录失效时立即告警；单台机器心跳连续失败满 3 次时告警（同一台 30 分钟内不重复刷屏）">
          <input type="checkbox" id="pushOnEventChk"> 异常事件即时推送（登录失效 / 连续心跳失败≥3次）
        </label>
        <label style="display:flex;align-items:center;gap:6px;cursor:pointer;color:#b45309;" title="默认关闭：免打扰时段内的异常先记录，到允许时段后并入汇总补报">
          <input type="checkbox" id="pushEventBypassQuietChk"> 免打扰时段内也立即推异常（半夜可能响，慎开）
        </label>
      </div>

      <hr style="border:none;border-top:1px solid var(--border);margin:12px 0;">
      <div class="row spread mb12" style="align-items:center;">
        <b>推送渠道列表（可同时推给多个渠道，如同时发 PushPlus + 企微）</b>
        <button type="button" class="btn sm primary" onclick="addPushChannel()">+ 新增推送渠道</button>
      </div>
      <div id="pushChannelsList"><div class="muted">正在加载推送配置...</div></div>

      <div class="row mt12" style="flex-wrap:wrap;gap:10px;align-items:center;">
        <button type="button" class="btn primary" id="pushSaveBtn" onclick="savePushSettings()">保存推送设置</button>
        <button type="button" class="btn" id="pushNowBtn" onclick="sendPushNowManual()">保存并立即推送一次报告</button>
        <button type="button" class="btn sm" onclick="loadPushSettings(true)">重新读取已保存配置</button>
      </div>
      <div id="pushMetaLine" class="muted mt8" style="font-size:12px;">状态读取中...</div>
      <div class="muted mt8" style="font-size:12px;">说明：Token/Key 保存后不再明文回显到网页；已保存的渠道输入框留空表示保持原 Token 不变，填入新值则替换。「测试」按钮会使用当前输入框里填写的内容（未填 Token 则使用已保存的 Token）立即发一条测试消息。</div>
    </div>

    <div class="card">
      <div class="card-title">服务控制</div>
      <div class="row spread">
        <span class="muted">只停某台保活用控制台里的「停止保活」；如需彻底关闭整个 Web 管理后台（含远程关停），点右侧按钮。</span>
        <button class="btn danger" onclick="shutdownWebServer()">彻底关闭 Web 服务</button>
      </div>
    </div>
    <div class="card">
      <div class="card-title">保活边界与安全说明</div>
      <ul class="muted" style="line-height:1.9;padding-left:18px;margin:6px 0 0;">
        <li><b>开机保活（自动识别线路）</b>：川云 <span class="mono">sc-</span> 走开放门户纯 HTTP 开机+保活，不弹窗、不占 10800；中兴 <span class="mono">zte-</span> 调官方原生 SDK 拉起连接（会弹官方 <span class="mono">uSmartView_VDI_Client</span> 桌面窗口，可最小化但<b>不要手动关窗</b>，关窗即断开桌面会话）。</li>
        <li><b>停止保活</b>：仅停止脚本的后台心跳和脚本拉起的连接会话，<b>不会给云电脑执行关机</b>；机器随后按平台自身断连策略（如 30 分钟 / 24 小时）倒计时关机。</li>
        <li><b>4043 防顶号</b>：返回 4043（其他设备登录/已分配/已回收）时自动暂停该机保活以防互踢；确认要自己用时点「恢复」或重新开启即可。</li>
        <li><b>心跳返回 4039~4042（锁屏/免密提示）</b>：官方 2.34.1 归为锁屏类提示码，但部分无密码机器处于解锁状态时也会返回 4041「当前云电脑处于解锁状态,且无密码」。官方客户端对此类码照常继续下一拍心跳（仅 4043 才中断），本程序同样视为正常保活续拍并单独计数，不是故障。</li>
        <li><b>川云 SC 租约续期</b>：SC 开放门户 getConnectInfo 会话租约约 15 分钟到期。本程序每 3 分钟自动续租一次，且服务重启/开启保活时若机器已在运行会立即续租一次，防止租约到期导致云电脑自动关机。此续租走 HTTP 接口，不会弹桌面窗口。</li>
        <li><b>防连点限速与推送真实状态</b>：同一台机器 25 秒内最多调用一次 getConnectInfo（快速连点启停/切模式自动合并）；推送报告中已关机/拉起中/仅心跳未开机的机器会如实标注，不会拿历史心跳码误报为「保活正常」。</li>
        <li><b>SC 过渡态与报错保护</b>：云电脑处于「关机中(21)」等平台过渡状态时，保活等待状态稳定（每 8 秒复查）而不盲目下发开机；SC 开机接口仅在公钥解密类错误时才回退其它公钥，遇到 A2101 等业务状态拒绝直接展示平台真实错误码与原因。</li>
        <li><b>中兴 ZTE 默认仅心跳 + 开机保活弹窗确认 + 弹窗自动最小化</b>：登录自动开启保活时中兴默认用 <code>hb</code>（不弹窗）；手动把中兴切为 <code>auto</code>（单台开机保活、多选批量、横栏一键全部开启、恢复 auto 目标）会先弹出系统确认框「ZTE协议云电脑开启开机保活&amp;心跳会弹窗（自动最小化）占用内存 是否开启」，取消不执行。确认开启后桌面窗口会自动最小化到任务栏（可在设置页「中兴 ZTE 保活默认与弹窗窗口策略」关闭自动最小化）。</li>
        <li><b>一键全部开启保活</b>：每个账号横栏（折叠状态也显示）都有绿色「⚡ 一键全部开启保活」按钮，点击后向平台拉取最新列表并把该账号全部云电脑设为「智能保活 auto」（已在 auto 的保持原排期不重启会话，hb 或暂停中的切换为 auto）；旁边的「全部仅心跳」则对称地把全部目标切为仅心跳 hb。</li>
        <li><b>登录自动开启保活</b>：任意账号登录成功（新添加、重登、扫码/短信/密码登录及服务重启恢复）后，会自动为所有正在运行中的云电脑开启智能保活并恢复历史已保存目标；未在保活列表中的已关机机器不会因此被擅自开机。可在账号「设置」弹窗中单独关闭此开关。</li>
        <li><b>密码保存</b>：云电脑密码仅使用本机 Windows DPAPI 按当前系统用户加密落盘，换机器无法解密；Web 管理员密码使用 PBKDF2 哈希存储。</li>
        <li><b>登录自动识别川云 / 中兴线路</b>：账号登录成功拉取云电脑列表后立即按每台机器的 spuCode（<code>sc-</code> 前缀为川云、<code>zte-</code> 前缀为中兴）识别线路，并在账号横栏名称旁显示徽标（蓝色「川云 SC」/ 橙色「中兴 ZTE」），<b>折叠和展开状态都可见</b>，鼠标悬浮可查看该线路保活方式；若一个账号同时有两种线路则同时显示两个台数徽标，<code>auto</code> 会按每台机器各自自动分流（川云纯 HTTP 不弹窗，中兴官方 SDK 窗口）。</li>
        <li><b>卡片红黄绿颜色规则</b>：<span style="color:var(--red-t);font-weight:700;">红色</span> = 离线未运行（已关机/未就绪/休眠）、开不了机或平台拒绝（如 7000079 桌面被禁用）、心跳异常未正常保活，账号横栏也会汇总「离线/异常」红字；<span style="color:var(--amber-t);font-weight:700;">琥珀色</span> = 客户端占用防顶号暂歇（机器仍在线运行，断开后自动恢复）；<span style="color:var(--green-t);font-weight:700;">绿色</span> = 运行中且保活正常生效。</li>
        <li><b>平台侧禁用</b>：若某台机器被平台返回「已被禁用 / 7000079」等永久拒绝码，属于平台/管理员限制，脚本会如实标记暂停，不做无效死循环。</li>
        <li><b>平台剩余时长与最近变化（只读）</b>：取自列表接口 list/v6 的 <code>remainDurationTime</code>。按时长计费或带分钟额度的套餐返回分钟数，最近变化显示「较上次刷新」与「近 30 分钟窗口」差值（满 30 分钟窗口会标注，未满显示实际覆盖分钟）；普通包月不限时套餐平台返回 null 时显示「不限时」，不扣分钟额度。注意该字段表示套餐分钟额度而非闲置关机倒计时，分钟下降代表正在消耗时长额度；防闲置是否生效请以机器运行状态与实测为准。此字段纯只读展示，不影响任何保活逻辑。</li>
      </ul>
    </div>
  </div>
</div>
</div>

<!-- 通用弹窗 -->
<div class="overlay" id="modalOverlay" onclick="if(event.target===this)closeModal()">
  <div class="modal">
    <h3 id="modalTitle">标题</h3>
    <div id="modalBody"></div>
    <div class="row" style="justify-content:flex-end;margin-top:16px;" id="modalFooter"></div>
  </div>
</div>

<div class="toast-wrap" id="toastWrap"></div>

<div id="kaAlertPop"></div>
<script>
let APP_DATA = null;
let CURRENT_VIEW = 'console';
let SELECTED = new Set();
let CAPTCHA_DRAFT = {};
let PW_DRAFT = {};
let SPEC_FILTER = {};
let VM_BUSY = {};
let BATCH_BUSY = {};
let LOG_ITEMS = [];
let LOG_FILTER_AID = 'ALL';
let LOG_FILTER_USID = 'ALL';
let LOG_ACCT_OPT_SIG = '';
let LOG_DEV_OPT_SIG = '';
let LOG_LAST_SEQ = 0;
let LOG_PAUSED = false;
let LOG_CLEARED_BEFORE = 0;
let MUST_CHANGE_PW = false;

function esc(s) {
  return String(s === null || s === undefined ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

async function sendCardSms(aid) {
  const phone = ((SMS_PHONE_DRAFT[aid] !== undefined ? SMS_PHONE_DRAFT[aid] : (document.getElementById('smphone_' + aid) || {}).value) || '').trim();
  if (!phone) { toast('请先输入手机号', 'warn'); return; }
  SMS_PHONE_DRAFT[aid] = phone;
  const d = await api('/api/accounts/' + aid + '/sms_send', 'POST', { phone });
  if (d.ok) {
    SMS_COOLDOWN['card_' + aid] = Date.now() + (Number(d.cooldown) || 60) * 1000;
    updateSmsCdButtons();
    toast(d.msg || '验证码已发送', 'ok');
  } else {
    toast(d.msg || '发送失败', 'err');
  }
}

async function submitCardSmsLogin(aid) {
  const phone = ((SMS_PHONE_DRAFT[aid] !== undefined ? SMS_PHONE_DRAFT[aid] : (document.getElementById('smphone_' + aid) || {}).value) || '').trim();
  const code = ((SMS_CODE_DRAFT[aid] !== undefined ? SMS_CODE_DRAFT[aid] : (document.getElementById('smcode_' + aid) || {}).value) || '').trim();
  if (!phone || !code) { toast('请填写手机号和短信验证码', 'warn'); return; }
  const d = await api('/api/accounts/' + aid + '/sms_login', 'POST', { phone, sms_code: code });
  toast(d.msg || (d.ok ? '正在登录...' : '登录失败'), d.ok ? 'ok' : 'err');
  if (d.ok) { SMS_CODE_DRAFT[aid] = ''; setTimeout(pollState, 500); }
}

function toast(msg, kindOrErr) {
  const box = document.getElementById('toastWrap');
  const el = document.createElement('div');
  const kind = (typeof kindOrErr === 'string') ? kindOrErr : (kindOrErr ? 'err' : 'ok');
  el.className = 'toast t-' + (['ok', 'warn', 'err'].indexOf(kind) >= 0 ? kind : 'ok');
  el.textContent = msg;
  box.appendChild(el);
  const dur = kind === 'err' ? 6500 : (kind === 'warn' ? 5500 : 4500);
  setTimeout(() => { el.style.opacity = '0'; el.style.transition = 'opacity .3s'; setTimeout(() => el.remove(), 350); }, dur);
}

function copyText(text) {
  if (!text) return;
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(() => toast('已复制')).catch(() => fallbackCopy(text));
  } else { fallbackCopy(text); }
}
function fallbackCopy(text) {
  const ta = document.createElement('textarea');
  ta.value = text; document.body.appendChild(ta); ta.select();
  try { document.execCommand('copy'); toast('已复制'); } catch (e) { toast('复制失败，请手动长按复制', true); }
  ta.remove();
}

function toggleTheme() {
  const root = document.documentElement;
  const next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
  root.setAttribute('data-theme', next);
  document.getElementById('themeBtn').textContent = next === 'dark' ? '浅色' : '深色';
  localStorage.setItem('cmcc_theme', next);
}
(function initTheme() {
  const saved = localStorage.getItem('cmcc_theme');
  const t = saved || (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  document.documentElement.setAttribute('data-theme', t);
  document.addEventListener('DOMContentLoaded', () => {
    const b = document.getElementById('themeBtn');
    if (b) b.textContent = t === 'dark' ? '浅色' : '深色';
  });
})();

async function api(path, method, body) {
  const opt = { method: method || 'GET', headers: {} };
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const r = await fetch(path, opt);
  let d = null;
  try { d = await r.json(); } catch (e) { d = { ok: false, msg: 'HTTP ' + r.status }; }
  if (r.status === 401 && path !== '/api/login') { showLoginPage(); }
  return d;
}

function showLoginPage() {
  hideApiToken(true);
  document.getElementById('loginPage').style.display = 'flex';
  document.getElementById('appShell').style.display = 'none';
  updateAuthBanner();
}
function showApp() {
  document.getElementById('loginPage').style.display = 'none';
  document.getElementById('appShell').style.display = 'block';
}

async function doLogin() {
  const u = document.getElementById('loginUser').value.trim();
  const p = document.getElementById('loginPass').value;
  document.getElementById('loginBtn').disabled = true;
  document.getElementById('loginErr').textContent = '';
  try {
    const d = await api('/api/login', 'POST', { username: u, password: p });
    if (d.ok) {
      document.getElementById('loginPass').value = '';
      MUST_CHANGE_PW = !!d.must_change_pw;
      showApp();
      await pollState();
      startTimersOnce();
    } else {
      document.getElementById('loginErr').textContent = d.msg || '登录失败';
    }
  } catch (e) {
    document.getElementById('loginErr').textContent = '网络错误：' + e;
  }
  document.getElementById('loginBtn').disabled = false;
}

async function doLogout() {
  await api('/api/logout', 'POST', {});
  showLoginPage();
}

function switchView(v) {
  CURRENT_VIEW = v;
  ['console', 'logs', 'settings'].forEach(k => {
    document.getElementById('view-' + k).style.display = k === v ? 'block' : 'none';
    document.getElementById('tab-' + k).className = k === v ? 'active' : '';
  });
  hideApiToken(false);
  if (v === 'logs') { renderLogs(); loadLogCleanSettings(); }
  if (v === 'settings') loadPushSettings(false);
  updateAlertPopup();
}

let pollingState = false;
const ZTE_AUTO_CONFIRM_MSG = 'ZTE协议云电脑开启开机保活&心跳会弹窗（自动最小化）占用内存 是否开启';

function needsZteAutoConfirmForUsids(aid, usidsOrAll, action, mode) {
  const acc = (APP_DATA && APP_DATA.accounts || []).find(x => String(x.id) === String(aid));
  if (!acc) return false;
  let vms = [];
  if (usidsOrAll === 'all') vms = acc.vms || [];
  else {
    const want = (usidsOrAll || []).map(String);
    vms = (acc.vms || []).filter(v => want.indexOf(String(v.usid)) >= 0);
  }
  if (action === 'start') {
    const m = mode || 'auto';
    if (m !== 'auto') return false;
    return vms.some(v => v.line_type === 'zte');
  }
  if (action === 'resume') {
    return vms.some(v => v.line_type === 'zte' && v.target && v.target.mode === 'auto');
  }
  return false;
}

function syncZtePolicyUI(d) {
  const zp = (d && d.zte_policy) || { auto_minimize: true };
  const chk = document.getElementById('zteAutoMinChk');
  if (chk && document.activeElement !== chk) chk.checked = zp.auto_minimize !== false;
  const meta = document.getElementById('zteAutoMinMeta');
  if (meta) {
    const cnt = Number(zp.minimize_count || 0);
    meta.textContent = '当前状态：弹窗自动最小化' + (zp.auto_minimize !== false ? '已开启' : '已关闭') +
      (cnt > 0 ? ' · 本次服务已累计自动最小化 ' + cnt + ' 个窗口' : '') +
      ' · 当前 ZTE auto 桥接会话 ' + Number(zp.active_auto_zte || 0) + ' 个';
  }
}

async function saveZteAutoMinimize(val) {
  try {
    const d = await api('/api/zte_policy', 'POST', { auto_minimize: !!val });
    if (d && d.ok) {
      toast('中兴弹窗自动最小化已' + (val ? '开启（后续弹窗将自动最小化）' : '关闭'), 'ok');
      await pollState();
    } else {
      toast('保存失败：' + ((d && d.msg) || '未知错误'), 'err');
      await pollState();
    }
  } catch (e) {
    toast('保存异常：' + (e && e.message ? e.message : e), 'err');
    await pollState();
  }
}

async function pollState() {
  if (pollingState) return;
  if (document.getElementById('loginPage').style.display !== 'none') return;
  pollingState = true;
  try {
    const d = await api('/api/state');
    if (!d || !d.ok) return;
    APP_DATA = d;
    syncZtePolicyUI(d);
    updateAuthBanner();
    if (CURRENT_VIEW === 'console') renderConsole();
    updateAlertPopup();
  } catch (e) { /* 网络瞬断忽略 */ } finally {
    pollingState = false;
  }
}

let timersStarted = false;
function startTimersOnce() {
  if (timersStarted) return;
  timersStarted = true;
  setInterval(pollState, 3000);
  setInterval(pollLogs, 2000);
  // 初始检查 must_change_pw
  api('/api/me').then(d => {
    if (d && d.ok && d.must_change_pw) { MUST_CHANGE_PW = true; document.getElementById('pwBanner').style.display = 'flex'; }
  });
}

async function pollLogs() {
  try {
    const d = await api('/api/logs?since=' + LOG_LAST_SEQ);
    if (!d || !d.ok) return;
    if (d.cutoff_ts && d.cutoff_ts > 0) {
      LOG_ITEMS = LOG_ITEMS.filter(it => Number(it.ts || 0) >= d.cutoff_ts);
    }
    LOG_ITEMS = LOG_ITEMS.concat(d.logs || []);
    if (LOG_ITEMS.length > 6000) LOG_ITEMS = LOG_ITEMS.slice(-5000);
    LOG_LAST_SEQ = d.last_seq || LOG_LAST_SEQ;
    if (CURRENT_VIEW === 'logs' && !LOG_PAUSED) renderLogs();
  } catch (e) {}
}

let LAST_LOG_HTML = '';

function acctDisplayName(a) {
  return a ? (a.remark ? a.remark + ' · ' + a.username : String(a.username)) : '';
}
function findAcctById(aid) {
  return (APP_DATA.accounts || []).find(a => String(a.id) === String(aid)) || null;
}
function usidToAidFromApp(usid) {
  const u = String(usid || '');
  if (!u) return '';
  for (const a of (APP_DATA.accounts || [])) {
    if ((a.vms || []).some(v => String(v.usid) === u)) return String(a.id);
  }
  return '';
}
function buildLogDevices(aidFilter) {
  // 返回 [{usid, label}]：先列当前已知云电脑，再补日志里出现过但列表里暂没有的设备
  const out = [];
  const seen = new Set();
  for (const a of (APP_DATA.accounts || [])) {
    if (aidFilter !== 'ALL' && String(a.id) !== String(aidFilter)) continue;
    const prefix = (aidFilter === 'ALL') ? (a.username + ' · ') : '';
    for (const v of (a.vms || [])) {
      const u = String(v.usid);
      if (seen.has(u)) continue;
      seen.add(u);
      const nm = v.alias || v.name || '云电脑';
      const sp = v.spec_short ? ('(' + v.spec_short + ')') : '';
      out.push({ usid: u, label: prefix + nm + sp + ' · ' + u });
    }
  }
  for (let i = LOG_ITEMS.length - 1; i >= Math.max(0, LOG_ITEMS.length - 2500); i--) {
    const it = LOG_ITEMS[i];
    const u = String(it.usid || '');
    if (!u || seen.has(u)) continue;
    const itAid = String(it.aid || '') || usidToAidFromApp(u);
    if (aidFilter !== 'ALL' && itAid !== String(aidFilter)) continue;
    seen.add(u);
    out.push({ usid: u, label: (aidFilter === 'ALL' ? ('未知账号 ' + (itAid || '?') + ' · ') : '') + '设备 ' + u + '（近期日志）' });
  }
  return out;
}
function syncLogFilterOptions() {
  const aSel = document.getElementById('logAccountSel');
  const dSel = document.getElementById('logDeviceSel');
  if (!aSel || !dSel) return;
  const accts = APP_DATA.accounts || [];
  let aOpts = [{ value: 'ALL', label: '全部账号（所有日志）' }].concat(accts.map(a => ({ value: String(a.id), label: acctDisplayName(a) })));
  if (LOG_FILTER_AID !== 'ALL' && !aOpts.some(o => o.value === String(LOG_FILTER_AID))) {
    aOpts.push({ value: String(LOG_FILTER_AID), label: '历史账号 ' + LOG_FILTER_AID });
  }
  const aSig = JSON.stringify(aOpts.map(o => [o.value, o.label]));
  if (aSig !== LOG_ACCT_OPT_SIG) {
    LOG_ACCT_OPT_SIG = aSig;
    aSel.innerHTML = aOpts.map(o => '<option value="' + esc(o.value) + '">' + esc(o.label) + '</option>').join('');
  }
  aSel.value = String(LOG_FILTER_AID);

  let dOpts = [];
  if (LOG_FILTER_AID === 'ALL') {
    dOpts = [{ value: 'ALL', label: '全部设备' }];
  } else {
    dOpts = [
      { value: 'ALL', label: '全部设备（该账号全部日志）' },
      { value: '__general__', label: '账号公共日志（登录 / 巡检 / 配置，不含单机）' }
    ];
  }
  dOpts = dOpts.concat(buildLogDevices(LOG_FILTER_AID).map(d => ({ value: d.usid, label: d.label })));
  if (!dOpts.some(o => o.value === String(LOG_FILTER_USID))) {
    dOpts.push({ value: String(LOG_FILTER_USID), label: '设备 ' + LOG_FILTER_USID });
  }
  const dSig = JSON.stringify(dOpts.map(o => [o.value, o.label]));
  if (dSig !== LOG_DEV_OPT_SIG) {
    LOG_DEV_OPT_SIG = dSig;
    dSel.innerHTML = dOpts.map(o => '<option value="' + esc(o.value) + '">' + esc(o.label) + '</option>').join('');
  }
  dSel.value = String(LOG_FILTER_USID);
}
function onLogAccountChange() {
  LOG_FILTER_AID = document.getElementById('logAccountSel').value;
  LOG_FILTER_USID = 'ALL';
  LOG_CLEARED_BEFORE = 0;
  syncLogFilterOptions();
  renderLogs();
}
function onLogDeviceChange() {
  LOG_FILTER_USID = document.getElementById('logDeviceSel').value;
  LOG_CLEARED_BEFORE = 0;
  renderLogs();
}
function viewDeviceLogs(aid, usid) {
  LOG_FILTER_AID = String(aid);
  LOG_FILTER_USID = String(usid);
  LOG_CLEARED_BEFORE = 0;
  switchView('logs');
  renderLogs();
}
function viewAccountLogs(aid) {
  LOG_FILTER_AID = String(aid);
  LOG_FILTER_USID = 'ALL';
  LOG_CLEARED_BEFORE = 0;
  switchView('logs');
  renderLogs();
}

function getFilteredLogItems(respectClear) {
  const lv = document.getElementById('logLevel').value;
  const kw = document.getElementById('logKeyword').value.trim().toLowerCase();
  const rank = { DEBUG: 0, INFO: 1, WARNING: 2, ERROR: 3, CRITICAL: 4 };
  const minR = lv === 'ALL' ? 0 : (rank[lv] || 1);
  const out = [];
  for (let i = LOG_ITEMS.length - 1; i >= 0; i--) {
    const it = LOG_ITEMS[i];
    if (respectClear && it.seq <= LOG_CLEARED_BEFORE) continue;
    if (LOG_FILTER_AID !== 'ALL') {
      let itAid = String(it.aid || '');
      if (!itAid && it.usid) itAid = usidToAidFromApp(it.usid);
      if (itAid !== String(LOG_FILTER_AID)) continue;
    }
    if (LOG_FILTER_USID === '__general__') {
      if (it.usid) continue;
    } else if (LOG_FILTER_USID !== 'ALL') {
      if (String(it.usid || '') !== String(LOG_FILTER_USID)) continue;
    }
    if ((rank[it.level] || 1) < minR) continue;
    if (kw && it.msg.toLowerCase().indexOf(kw) < 0) continue;
    out.push(it);
  }
  out.reverse();
  return out;
}

function renderLogs() {
  syncLogFilterOptions();
  const box = document.getElementById('logBox');
  const matched = getFilteredLogItems(true);
  const items = matched.slice(-800);  // 最多渲染最后 800 条匹配日志，避免手机浏览器卡顿
  const parts = [];
  for (const it of items) {
    const dt = new Date(it.ts * 1000);
    const ts = dt.toLocaleTimeString('zh-CN', { hour12: false }) + '.' + String(dt.getMilliseconds()).padStart(3, '0');
    let tags = '';
    if (LOG_FILTER_AID === 'ALL' && it.aid) {
      const a = findAcctById(it.aid);
      if (a) tags += '<span style="color:#a5b4fc">[' + esc(a.username) + ']</span> ';
    }
    if (it.usid && String(it.usid) !== String(LOG_FILTER_USID)) {
      const spTxt = logSpecText(it);
      const spTip = logSpecTip(it);
      tags += '<span class="log-usid-tag" style="color:#38bdf8' + (spTxt ? ';cursor:help;border-bottom:1px dashed rgba(56,189,248,.55)' : '') + '"' + (spTip ? ' title="' + esc(spTip) + '"' : '') + '>[' + esc(it.usid + (spTxt ? '·' + spTxt : '')) + ']</span> ';
    }
    parts.push('<div class="log-' + esc(it.level) + '">' + esc(ts + ' [' + it.level + '] ') + tags + esc(it.msg) + '</div>');
  }
  const html = parts.join('') || '<div class="muted">暂无匹配日志（可切换上方「账号筛选 / 设备筛选」，或等待该设备产生新日志）</div>';
  if (html !== LAST_LOG_HTML) { box.innerHTML = html; LAST_LOG_HTML = html; }
  const info = document.getElementById('logMatchInfo');
  if (info) info.textContent = '当前筛选共匹配 ' + matched.length + ' 条' + (matched.length > items.length ? '（显示最近 ' + items.length + ' 条）' : '');
  if (document.getElementById('logAutoScroll').checked && !LOG_PAUSED) box.scrollTop = box.scrollHeight;
}
function logSpecLookupVm(usid) {
  if (!usid || typeof APP_DATA === 'undefined' || !APP_DATA || !APP_DATA.accounts) return null;
  const u = String(usid);
  for (const a of APP_DATA.accounts) {
    const vs = a.vms || [];
    for (const v of vs) if (String(v.usid) === u) return { v: v, a: a };
  }
  return null;
}
function logSpecText(it) {
  if (it.spec) return String(it.spec);
  const hit = logSpecLookupVm(it.usid);
  if (!hit) return '';
  const v = hit.v;
  const sp = (v.spec_short && v.spec_short !== '配置待刷新') ? v.spec_short : (v.spec_compact || '');
  const al = String(v.alias || '').trim();
  if (al && sp) return al + '·' + sp;
  return al || sp || String(v.name || '').trim();
}
function logSpecTip(it) {
  if (it.spec_tip) return String(it.spec_tip);
  const hit = logSpecLookupVm(it.usid);
  if (!hit) return '设备 ID：' + String(it.usid || '');
  const v = hit.v, a = hit.a;
  const parts = [];
  if (v.spec_short) parts.push('规格：' + v.spec_short);
  if (v.alias) parts.push('别名：' + v.alias);
  if (v.name) parts.push('名称：' + v.name);
  if (v.spec_detail) parts.push('详细：' + v.spec_detail);
  parts.push('设备 ID：' + v.usid);
  parts.push('所属账号：' + (a.username || '') + (a.remark ? '（' + a.remark + '）' : ''));
  return parts.join('\n');
}
function toggleLogPause() {
  LOG_PAUSED = !LOG_PAUSED;
  document.getElementById('logPauseBtn').textContent = LOG_PAUSED ? '恢复刷新' : '暂停刷新';
}
// ── 日志自动清理前端设置（web36） ──
const LOG_CLEAN_PRESETS = [1, 6, 10, 24, 48, 72, 168, 720];
let LOG_CLEAN_CURRENT = { enabled: true, hours: 168 };

function fmtCleanTs(ts) {
  if (!ts) return '尚未执行过';
  const dt = new Date(ts * 1000);
  return (dt.getMonth() + 1) + '-' + dt.getDate() + ' ' + String(dt.getHours()).padStart(2, '0') + ':' + String(dt.getMinutes()).padStart(2, '0');
}

function renderLogCleanMeta(meta) {
  const el = document.getElementById('logCleanStatus');
  if (!el || !meta) return;
  const ls = meta.last_stats || {};
  const parts = [];
  if (LOG_CLEAN_CURRENT.enabled) {
    parts.push('自动清理已开启（每 ' + (LOG_CLEAN_CURRENT.hours >= 24 ? (LOG_CLEAN_CURRENT.hours / 24) + ' 天' : LOG_CLEAN_CURRENT.hours + ' 小时') + '保留线运行，后台无需开着网页也会执行）');
  } else {
    parts.push('自动清理当前已关闭（仍可点「立即清理一次」手动清理）');
  }
  parts.push('上次清理：' + fmtCleanTs(meta.last_run_ts));
  if (meta.last_run_ts && ls.removed_mem !== undefined) {
    parts.push('清掉过期：内存 ' + (ls.removed_mem || 0) + ' 条 / 文件日志 ' + (ls.removed_file_lines || 0) + ' 行 / 旧备份 ' + (ls.removed_backup_files || 0) + ' 个');
  }
  el.textContent = parts.join(' · ');
}

async function loadLogCleanSettings() {
  try {
    const d = await api('/api/settings/log_clean');
    if (!d || !d.ok) return;
    LOG_CLEAN_CURRENT = d.clean || { enabled: true, hours: 168 };
    const sel = document.getElementById('logCleanPreset');
    const cin = document.getElementById('logCleanCustomHours');
    if (!sel || !cin) return;
    if (!LOG_CLEAN_CURRENT.enabled) {
      sel.value = 'off';
      cin.style.display = 'none';
    } else {
      const h = Number(LOG_CLEAN_CURRENT.hours);
      if (LOG_CLEAN_PRESETS.includes(h)) {
        sel.value = String(h);
        cin.style.display = 'none';
      } else {
        sel.value = 'custom';
        cin.style.display = '';
        cin.value = String(h);
      }
    }
    renderLogCleanMeta(d.meta);
  } catch (e) {}
}

function onLogCleanPresetChange() {
  const sel = document.getElementById('logCleanPreset');
  const cin = document.getElementById('logCleanCustomHours');
  if (sel.value === 'custom') {
    cin.style.display = '';
    cin.focus();
    return;
  }
  cin.style.display = 'none';
  saveLogCleanSettings();
}

async function saveLogCleanSettings(notifyToast) {
  const sel = document.getElementById('logCleanPreset');
  const cin = document.getElementById('logCleanCustomHours');
  let enabled = true, hours = 168;
  if (sel.value === 'off') {
    enabled = false;
    hours = LOG_CLEAN_CURRENT.hours || 168;
  } else if (sel.value === 'custom') {
    hours = Number(cin.value);
    if (!isFinite(hours) || hours < 0.1 || hours > 720) {
      toast('自定义小时需在 0.1 ~ 720 之间（例如 0.5 表示半小时，36 表示一天半）');
      cin.focus();
      return;
    }
  } else {
    hours = Number(sel.value);
  }
  try {
    const d = await api('/api/settings/log_clean', 'POST', { clean: { enabled, hours } });
    if (!d || !d.ok) { toast(d && d.msg ? d.msg : '保存失败'); return; }
    LOG_CLEAN_CURRENT = d.clean;
    if (LOG_CLEAN_CURRENT.enabled && !LOG_CLEAN_PRESETS.includes(Number(LOG_CLEAN_CURRENT.hours))) {
      cin.style.display = '';
      cin.value = String(LOG_CLEAN_CURRENT.hours);
    }
    renderLogCleanMeta(d.meta);
    if (notifyToast !== false) toast(enabled ? ('已保存：自动清理过期日志，保留近 ' + hours + ' 小时') : '已关闭自动清理');
  } catch (e) {
    toast('保存异常：' + e.message);
  }
}

async function runLogCleanNow() {
  // 若当前下拉/自定义框有未保存的新值，先一并保存再立即执行清理
  const sel = document.getElementById('logCleanPreset');
  const cin = document.getElementById('logCleanCustomHours');
  let enabled = LOG_CLEAN_CURRENT.enabled, hours = LOG_CLEAN_CURRENT.hours;
  if (sel && sel.value !== 'custom' && sel.value !== 'off') {
    hours = Number(sel.value); enabled = true;
  } else if (sel && sel.value === 'off') {
    enabled = false;
  } else if (sel && sel.value === 'custom' && cin && cin.value) {
    const v = Number(cin.value);
    if (isFinite(v) && v >= 0.1 && v <= 720) { hours = v; enabled = true; }
  }
  try {
    const d = await api('/api/settings/log_clean', 'POST', { clean: { enabled, hours }, run_now: true });
    if (!d || !d.ok) { toast(d && d.msg ? d.msg : '清理失败'); return; }
    LOG_CLEAN_CURRENT = d.clean;
    renderLogCleanMeta(d.meta);
    const s = d.stats || {};
    toast('清理完成（保留近 ' + hours + ' 小时）：清理过期日志 内存 ' + (s.removed_mem || 0) + ' 条、文件 ' + (s.removed_file_lines || 0) + ' 行、旧备份 ' + (s.removed_backup_files || 0) + ' 个');
    await pollLogs();
    if (CURRENT_VIEW === 'logs') renderLogs();
  } catch (e) {
    toast('清理异常：' + e.message);
  }
}

function clearLogView() { LOG_CLEARED_BEFORE = LOG_LAST_SEQ; renderLogs(); }
function downloadLogs() { window.location.href = '/api/logs/download'; }
function downloadFilteredLogs() {
  const items = getFilteredLogItems(true);
  if (!items.length) { toast('当前筛选条件下没有可导出的日志'); return; }
  const a = LOG_FILTER_AID === 'ALL' ? null : findAcctById(LOG_FILTER_AID);
  const acctDesc = LOG_FILTER_AID === 'ALL' ? '全部账号' : (acctDisplayName(a) || LOG_FILTER_AID);
  let devDesc = '全部设备';
  if (LOG_FILTER_USID === '__general__') devDesc = '账号公共日志';
  else if (LOG_FILTER_USID !== 'ALL') {
    const d = buildLogDevices(LOG_FILTER_AID).find(x => x.usid === String(LOG_FILTER_USID));
    devDesc = d ? d.label : LOG_FILTER_USID;
  }
  const fmtFull = (sec) => {
    const d = new Date(sec * 1000);
    const p = (n, w) => String(n).padStart(w || 2, '0');
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' +
      p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds()) + '.' + p(d.getMilliseconds(), 3);
  };
  const lines = [
    '# CMCC Web 保活筛选日志导出',
    '# 导出时间: ' + fmtFull(Date.now() / 1000),
    '# 账号筛选: ' + acctDesc,
    '# 设备筛选: ' + devDesc,
    '# 日志条数: ' + items.length,
    ''
  ];
  for (const it of items) {
    lines.push(fmtFull(it.ts) + ' [' + it.level + ']' +
      (it.aid ? ' [aid=' + it.aid + ']' : '') + (it.usid ? ' [usid=' + it.usid + (logSpecText(it) ? ' ' + logSpecText(it) : '') + ']' : '') + ' ' + it.msg);
  }
  const blob = new Blob(['\ufeff' + lines.join('\r\n')], { type: 'text/plain;charset=utf-8' });
  const safe = (s) => String(s).replace(/[^\u4e00-\u9fa5a-zA-Z0-9_-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 40);
  const now = new Date();
  const stamp = now.getFullYear() + String(now.getMonth() + 1).padStart(2, '0') + String(now.getDate()).padStart(2, '0') +
    '_' + String(now.getHours()).padStart(2, '0') + String(now.getMinutes()).padStart(2, '0');
  const acctPart = LOG_FILTER_AID === 'ALL' ? '全部账号' : (a ? a.username : LOG_FILTER_AID);
  let devPart = '全部设备';
  if (LOG_FILTER_USID === '__general__') devPart = '账号公共日志';
  else if (LOG_FILTER_USID !== 'ALL') {
    const vm = a ? (a.vms || []).find(v => String(v.usid) === String(LOG_FILTER_USID)) : null;
    const shortNm = vm ? (vm.alias || vm.name || '') : '';
    devPart = shortNm ? (shortNm + '_' + LOG_FILTER_USID) : String(LOG_FILTER_USID);
  }
  const fname = 'CMCC日志_' + safe(acctPart) + '_' + safe(devPart) + '_' + stamp + '.txt';
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url; link.download = fname;
  document.body.appendChild(link); link.click();
  setTimeout(() => { document.body.removeChild(link); URL.revokeObjectURL(url); }, 500);
  toast('已导出 ' + items.length + ' 条筛选日志');
}

function renderTunnel() {
  const t = APP_DATA.tunnel;
  const box = document.getElementById('tunnelBox');
  if (t.state === 'running') {
    box.innerHTML = '<div class="row mb12"><span class="badge b-green">公网已连通（' + (t.mode === 'frp' ? 'frp' : 'Cloudflare HTTPS') + '）</span></div>' +
      '<div class="url-box">' + esc(t.url) + '</div>' +
      '<div class="row mt8"><button class="btn sm primary" onclick="copyTunnelUrl()">复制公网地址（发到自己手机）</button>' +
      '<button class="btn sm" onclick="openTunnelUrl()">新窗口打开</button>' +
      '<button class="btn sm danger" onclick="stopTunnel()">关闭公网入口</button></div>' +
      '<div class="muted mt8">' + (t.mode === 'frp' ? 'frp 转发本身为 HTTP（若 frps 配置了 HTTPS 请用对应 https 地址），需管理员密码登录。' : '公网链路已加密且需管理员密码登录；云电脑若重启或隧道重开，临时域名可能变化。') + '</div>';
  } else if (t.state === 'starting') {
    box.innerHTML = '<div class="row"><span class="badge b-amber">正在建立公网隧道...</span><span class="muted">一般在 5~20 秒内生成网址，页面会自动刷新显示</span></div>' +
      '<div class="row mt8"><button class="btn sm danger" onclick="stopTunnel()">取消启动</button></div>';
  } else {
    box.innerHTML = (t.error_msg ? '<div style="color:var(--red-t);font-size:12px;margin-bottom:8px;">' + esc(t.error_msg) + '</div>' : '') +
      '<div class="row"><button class="btn primary" onclick="startQuickTunnel()">一键开启公网 HTTPS 访问</button>' +
      '<button class="btn sm" onclick="toggleTunnelLogs()">查看隧道诊断日志</button></div>' +
      '<div class="muted mt8">基于 Cloudflare 临时隧道，无需公网 IP / 路由器端口映射。开启后手机 4G/5G 流量直接打开生成的 https:// 链接即可管理（需管理员密码）。</div>' +
      '<pre id="tunLogs" class="mono" style="display:none;font-size:11px;max-height:140px;overflow:auto;background:var(--card2);padding:8px;border-radius:8px;margin-top:8px;">' +
      esc((t.logs || []).join('\n')) + '</pre>';
  }
}
function copyTunnelUrl() { if (APP_DATA && APP_DATA.tunnel && APP_DATA.tunnel.url) copyText(APP_DATA.tunnel.url); }
function openTunnelUrl() {
  if (APP_DATA && APP_DATA.tunnel && APP_DATA.tunnel.url) {
    window.open(APP_DATA.tunnel.url, '_blank', 'noopener');
  }
}
function toggleTunnelLogs() {
  const el = document.getElementById('tunLogs');
  if (el) el.style.display = el.style.display === 'none' ? 'block' : 'none';
}

async function startQuickTunnel() {
  const d = await api('/api/tunnel/quick', 'POST', {});
  toast(d.msg || (d.ok ? '正在启动' : '失败'), !d.ok);
  setTimeout(pollState, 1000);
}
async function startFrp() {
  const body = {
    server: document.getElementById('frpServer').value,
    port: Number(document.getElementById('frpPort').value || 7000),
    token: document.getElementById('frpToken').value,
    remote_port: Number(document.getElementById('frpRemote').value || 0),
    frpc_path: document.getElementById('frpPath').value
  };
  const d = await api('/api/tunnel/frp', 'POST', body);
  toast(d.msg || '', !d.ok);
  setTimeout(pollState, 800);
}
async function stopTunnel() {
  await api('/api/tunnel/stop', 'POST', {});
  toast('已关闭公网隧道');
  setTimeout(pollState, 500);
}

function accountLineBadgeHtml(a) {
  let ls = a.line_summary || null;
  if (!ls || typeof ls !== 'object') {
    let sc = 0, zt = 0, ot = 0;
    for (const v of (a.vms || [])) {
      if (v.line_type === 'sc') sc++; else if (v.line_type === 'zte') zt++; else ot++;
    }
    const tot = sc + zt + ot;
    ls = { kind: tot === 0 ? 'unknown' : (sc && zt ? 'mixed' : (sc ? 'sc' : (zt ? 'zte' : 'other'))),
           sc_count: sc, zte_count: zt, other_count: ot, total: tot };
  }
  const tip = esc(ls.hint || '按平台 spuCode 自动识别线路') + (ls.detail ? (' · ' + ls.detail) : '');
  if (ls.kind === 'sc') {
    return '<span class="badge b-blue" style="font-weight:700;" title="' + tip + '">川云 SC' + (ls.total ? ' · ' + ls.sc_count : '') + '</span>';
  }
  if (ls.kind === 'zte') {
    return '<span class="badge b-amber" style="font-weight:700;" title="' + tip + '">中兴 ZTE' + (ls.total ? ' · ' + ls.zte_count : '') + '</span>';
  }
  if (ls.kind === 'mixed') {
    return '<span title="' + tip + '" style="display:inline-flex;gap:4px;">' +
      '<span class="badge b-blue" style="font-weight:700;">川云 ' + ls.sc_count + '</span>' +
      '<span class="badge b-amber" style="font-weight:700;">中兴 ' + ls.zte_count + '</span></span>';
  }
  return '<span class="badge b-gray" title="' + tip + '">' + esc(ls.label || '线路待识别') + '</span>';
}

function lineBadge(v) {
  if (v.line_type === 'sc') return '<span class="badge b-blue">川云 SC</span>';
  if (v.line_type === 'zte') return '<span class="badge b-amber">中兴 ZTE</span>';
  return '<span class="badge b-gray">' + esc(v.spuCode || '其它线路') + '</span>';
}
function isVmHbBad(t) {
  if (!t || t.paused || t.last_hb_code === null || t.last_hb_code === undefined) return false;
  return ![2000, 4039, 4040, 4041, 4042].includes(Number(t.last_hb_code));
}
function isVmIssue(v) {
  const t = v.target;
  const errPaused = !!t && !!t.paused && t.pause_kind !== 'other_login';
  return !!v.is_off || errPaused || isVmHbBad(t);
}
function statusBadge(v) {
  const t = v.target;
  if (v.is_off) return '<span class="badge b-red">' + esc(v.status_text || '离线') + '</span>';
  if (t && t.paused && t.pause_kind !== 'other_login') return '<span class="badge b-red">保活异常</span>';
  if (isVmHbBad(t)) return '<span class="badge b-red">心跳异常</span>';
  if (t && t.paused && t.pause_kind === 'other_login') return '<span class="badge b-amber">占用暂歇</span>';
  if (v.vmStatus === 1) return '<span class="badge b-green">' + esc(v.status_text) + '</span>';
  return '<span class="badge b-red">' + esc(v.status_text) + '</span>';
}

function accountStateBadge(a) {
  switch (a.state) {
    case 'online': return '<span class="badge b-green">已上线</span>';
    case 'logging_in': return '<span class="badge b-amber">登录中...</span>';
    case 'need_captcha': return '<span class="badge b-purple">需验证码</span>';
    case 'error': return '<span class="badge b-red">登录失败</span>';
    default: return '<span class="badge b-red">离线/未登录</span>';
  }
}

let ACCT_COLLAPSED = {};
try { ACCT_COLLAPSED = JSON.parse(localStorage.getItem('cmcc_acct_collapsed') || '{}') || {}; } catch (e) { ACCT_COLLAPSED = {}; }
function isAcctCollapsed(a) {
  if (Object.prototype.hasOwnProperty.call(ACCT_COLLAPSED, String(a.id))) return !!ACCT_COLLAPSED[String(a.id)];
  // 默认收起在线账号的详细设备列表；离线/待验证码账号默认展开以免挡住登录输入框
  return a.state === 'online';
}
function saveAcctCollapsed() {
  try { localStorage.setItem('cmcc_acct_collapsed', JSON.stringify(ACCT_COLLAPSED)); } catch (e) {}
}
// 展开账号后点击空白位置快速收拢回单行横栏（web33）
function handleBlankCollapseClick(e) {
  if (e && e.button !== undefined && e.button !== 0) return;
  if (!APP_DATA || CURRENT_VIEW !== 'console') return;
  const lp = document.getElementById('loginPage');
  if (lp && lp.style.display !== 'none') return;
  const t = e.target;
  if (!t || !t.closest) return;
  if (t.closest('.overlay, #loginPage, button, a, input, select, textarea, label, [onclick]')) return;
  if (t.closest('.vm-card')) return;
  try {
    const sel = window.getSelection && window.getSelection();
    if (sel && String(sel).length > 0) return;
  } catch (err) {}

  const acctEl = t.closest('[id^="acct_card_"]');
  if (acctEl) {
    const aid = String(acctEl.id).slice('acct_card_'.length);
    const a = (APP_DATA.accounts || []).find(x => String(x.id) === aid);
    if (!a || isAcctCollapsed(a)) return;
    const noOwnText = Array.from(t.childNodes).every(n => n.nodeType !== 3 || !n.textContent.trim());
    const isBlankSurface = t === acctEl || (t.tagName === 'DIV' && !t.classList.contains('overlay') && !t.classList.contains('vm-card') && noOwnText);
    if (!isBlankSurface) return;
    ACCT_COLLAPSED[aid] = true;
    saveAcctCollapsed();
    renderConsole();
    return;
  }

  if (t.id === 'accountsContainer' || t.id === 'view-console' || t.classList.contains('wrap')) {
    const expanded = (APP_DATA.accounts || []).filter(a => !isAcctCollapsed(a));
    if (!expanded.length) return;
    for (const a of expanded) ACCT_COLLAPSED[String(a.id)] = true;
    saveAcctCollapsed();
    renderConsole();
  }
}
document.addEventListener('click', handleBlankCollapseClick);

function toggleAcctCollapse(aid) {
  const a = (APP_DATA.accounts || []).find(x => String(x.id) === String(aid));
  if (!a) return;
  ACCT_COLLAPSED[String(aid)] = !isAcctCollapsed(a);
  saveAcctCollapsed();
  renderConsole();
}
function setAllAcctsCollapsed(flag) {
  for (const a of (APP_DATA.accounts || [])) ACCT_COLLAPSED[String(a.id)] = !!flag;
  saveAcctCollapsed();
  renderConsole();
}

function renderConsole() {
  document.getElementById('lanUrlBox').textContent = APP_DATA.lan_url;
  document.getElementById('pwBanner').style.display = MUST_CHANGE_PW ? 'flex' : 'none';
  renderTunnel();

  // 清理已不存在的选中项
  const validIds = new Set();
  for (const a of APP_DATA.accounts) for (const v of a.vms) validIds.add(v.usid);
  for (const id of Array.from(SELECTED)) if (!validIds.has(id)) SELECTED.delete(id);

  const ae = document.activeElement;
  const activeInContainer = ae && document.getElementById('accountsContainer').contains(ae);
  const activeId = (activeInContainer && ae.id) ? ae.id : '';
  const selStart = (activeId && typeof ae.selectionStart === 'number') ? ae.selectionStart : null;
  const selEnd = (activeId && typeof ae.selectionEnd === 'number') ? ae.selectionEnd : null;
  const c = document.getElementById('accountsContainer');

  if (!APP_DATA.accounts.length) {
    c.innerHTML = '<div class="card" style="text-align:center;padding:36px;"><div style="font-size:16px;font-weight:700;margin-bottom:8px;">还没有添加移动云电脑账号</div>' +
      '<div class="muted" style="margin-bottom:16px;">支持添加多个账号；每个账号下的机器会按平台 spuCode 自动分流川云或中兴保活方案。</div>' +
      '<button class="btn primary" onclick="openAddAccountModal()">+ 立即添加账号</button></div>';
    return;
  }

  let html = '';
  for (const a of APP_DATA.accounts) {
    const collapsed = isAcctCollapsed(a);
    const acctBusy = BATCH_BUSY[a.id] || '';
    const allUsids = a.vms.map(v => v.usid);
    const runningIds = a.vms.filter(v => v.target).map(v => v.usid);
    const vmIssueCount = a.vms.filter(v => isVmIssue(v)).length;
    const selCount = allUsids.filter(id => SELECTED.has(id)).length;
    const allChecked = allUsids.length > 0 && selCount === allUsids.length;
    const hlOn = HIGHLIGHT_ACCT && HIGHLIGHT_ACCT.id === String(a.id) && Date.now() < HIGHLIGHT_ACCT.until;
    html += '<div class="card" id="acct_card_' + esc(a.id) + '" style="' + (collapsed ? 'padding:12px 16px;margin-bottom:8px;' : '') + (hlOn ? 'box-shadow:0 0 0 3px #dc2626,0 0 18px rgba(220,38,38,.45);border-color:#dc2626;' : (a.state === 'offline' || a.state === 'error' || a.state === 'need_captcha' ? 'border-color:#ef4444;' : '')) + '">' +
      '<div class="acct-head" style="align-items:center;"><div style="cursor:pointer;flex:1;min-width:220px;" onclick="toggleAcctCollapse(\'' + a.id + '\')" title="点击展开/收起该账号"><span style="display:inline-block;width:14px;color:var(--primary);font-weight:700;">' + (collapsed ? '▸' : '▾') + '</span><span class="acct-name">' + esc(a.remark || a.username) + '</span> ' + (a.remark ? '<span class="muted" style="font-size:12px;">(' + esc(a.username) + ')</span> ' : '') + accountStateBadge(a) +
      accountLineBadgeHtml(a) +
      (a.state === 'online' && vmIssueCount > 0 ? ' <span class="badge b-red" title="离线、开不了机或心跳异常的设备数量">离线/异常 ' + vmIssueCount + '</span>' : '') +
      (a.sub_account ? ' <span class="badge b-gray">子账号</span>' : '') +
      '<button class="btn sm" style="padding:1px 7px;font-size:11px;margin-left:6px;opacity:.85;" onclick="event.stopPropagation();openRenameAcctModal(\'' + a.id + '\')" title="自定义该账号的显示名称/备注">改备注</button>' +
      (collapsed ? '<span class="muted" style="font-size:12px;margin-left:6px;">云电脑 ' + a.vm_count + ' 台 · ' + (a.state === 'online' ? '保活中 <b style="color:var(--green-t)">' + a.active_target_count + '</b> · 已暂停 <b style="color:' + (a.paused_target_count ? 'var(--red-t)' : 'inherit') + '">' + a.paused_target_count + '</b> · 离线/异常 <b style="color:' + (vmIssueCount ? 'var(--red-t)' : 'inherit') + '">' + vmIssueCount + '</b>' : '<b style="color:#dc2626;">离线/未上线，保活挂起</b>') + '</span>' : '') +
      (!collapsed && a.user_name && a.user_name !== a.username ? ' <span class="muted">平台名: ' + esc(a.user_name) + '</span>' : '') +
      '</div><div class="row">' +
      '<button class="btn sm ' + (collapsed ? 'primary' : '') + '" onclick="toggleAcctCollapse(\'' + a.id + '\')" title="' + (collapsed ? '展开该账号的设备列表' : '点击收起；也可直接点击展开区域的空白缝隙/边距快速收起') + '">' + (collapsed ? '展开 ▼' : '收起 ▲') + '</button>' +
      (a.state === 'online' ? '<button class="btn sm" ' + (acctBusy ? 'disabled style="opacity:.7;"' : 'style="background:#16a34a;border-color:#16a34a;color:#fff;font-weight:700;box-shadow:0 1px 4px rgba(22,163,74,.35);"') + ' onclick="batchAccount(\'' + a.id + '\',\'start\',\'auto\')">' + (acctBusy === 'start' ? '开启中...' : '⚡ 一键全部开启保活&amp;心跳') + '</button>' +
        '<button class="btn sm" ' + (acctBusy ? 'disabled' : '') + ' onclick="batchAccount(\'' + a.id + '\',\'start\',\'hb\')">' + (acctBusy === 'hb' ? '开启中...' : '全部仅心跳') + '</button>' +
        '<button class="btn sm danger" ' + (acctBusy ? 'disabled' : '') + ' onclick="batchAccount(\'' + a.id + '\',\'stop\',\'\')">' + (acctBusy === 'stop' ? '停止中...' : '全部停止保活') + '</button>' +
        (acctBusy ? '<span class="muted" style="font-size:12px;">批量处理中...</span>' : '') : '') +
      '<button class="btn sm" ' + (acctBusy ? 'disabled' : '') + ' onclick="refreshAccount(\'' + a.id + '\')">刷新列表</button>' +
      '<button class="btn sm" onclick="viewAccountLogs(\'' + a.id + '\')">账号日志</button>' +
      '<button class="btn sm" onclick="openEditAccountModal(\'' + a.id + '\')">设置/退出</button>' +
      '</div></div>';
    if (collapsed) {
      html += '</div>';
      continue;
    }
    html += '<div class="stat-strip">' +
      '<span>云电脑 <b>' + a.vm_count + '</b> 台</span>' +
      '<span title="' + esc((a.line_summary && a.line_summary.hint) || '') + '">线路识别: <b style="color:var(--primary);">' + esc((a.line_summary && a.line_summary.detail) || '待识别') + '</b></span>' +
      '<span>保活中 <b style="color:var(--green-t)">' + a.active_target_count + '</b> 台</span>' +
      '<span>已暂停 <b style="color:var(--red-t)">' + a.paused_target_count + '</b> 台</span>' +
      '<span>离线/异常 <b style="color:' + (vmIssueCount ? 'var(--red-t)' : 'inherit') + '">' + vmIssueCount + '</b> 台</span>' +
      '<span>心跳2000: <b>' + a.stats.hb_ok + '</b></span>' +
      '<span>锁屏/免密送达: <b>' + a.stats.hb_lock + '</b></span>' +
      '<span>心跳异常: <b>' + a.stats.hb_err + '</b></span>' +
      '<span>心跳间隔: <b>' + a.hb_interval + (Number(a.hb_jitter_pct) > 0 ? 's ±' + a.hb_jitter_pct + '%（随机）' : 's（固定）') + '</b></span>' +
      (a.vms_updated_ago !== null ? '<span>列表更新于 ' + a.vms_updated_ago + ' 秒前</span>' : '') +
      '</div>';

    if (a.state !== 'online') {
      html += (a.state === 'error' ? '<div style="background:rgba(245,158,11,.12);border:1px solid rgba(245,158,11,.45);border-radius:8px;padding:10px 12px;margin-bottom:10px;font-size:13px;line-height:1.6;">⚠️ ' + esc(a.state_msg || '') + '</div>' : '<div class="muted mb12">' + esc(a.state_msg || '') + '</div>');
      if (a.state === 'need_captcha') {
        html += '<div class="captcha-row">' +
          '<img src="' + esc(a.captcha_img) + '" title="点击刷新验证码" onclick="refreshCaptcha(\'' + a.id + '\')">' +
          '<input type="text" id="vc_' + a.id + '" placeholder="输入图片中字符" value="' + esc(CAPTCHA_DRAFT[a.id] || '') + '" oninput="CAPTCHA_DRAFT[\'' + a.id + '\']=this.value">' +
          '<button class="btn primary sm" onclick="submitAccountLogin(\'' + a.id + '\', true)">提交验证码登录</button>' +
          '<button class="btn sm" onclick="refreshCaptcha(\'' + a.id + '\')">换一张</button></div>';
      } else if (a.state === 'offline' || a.state === 'error') {
        const smsPh = SMS_PHONE_DRAFT[a.id] !== undefined ? SMS_PHONE_DRAFT[a.id] : (a.sms_phone || (/^\d{6,11}$/.test(a.username) ? a.username : ''));
        html += '<div class="row mt8">' +
          '<input type="password" id="pw_' + a.id + '" placeholder="' + (a.has_password_saved ? '留空则使用已保存的密码登录' : '输入云电脑账号密码登录（无密码可用下方短信登录）') + '" style="min-width:230px;" value="' + esc(PW_DRAFT[a.id] || '') + '" oninput="PW_DRAFT[\'' + a.id + '\']=this.value">' +
          '<button class="btn primary sm" onclick="submitAccountLogin(\'' + a.id + '\', false)">密码登录</button></div>' +
          '<div class="row mt8" style="flex-wrap:wrap;gap:6px;">' +
          '<input type="text" id="smphone_' + a.id + '" placeholder="手机号（免密码短信登录）" style="min-width:185px;" value="' + esc(smsPh) + '" oninput="SMS_PHONE_DRAFT[\'' + a.id + '\']=this.value">' +
          '<button type="button" class="btn sm" data-cdkey="card_' + a.id + '" data-orig="获取验证码" onclick="sendCardSms(\'' + a.id + '\')">获取验证码</button>' +
          '<input type="text" id="smcode_' + a.id + '" placeholder="短信验证码" style="width:105px;" inputmode="numeric" value="' + esc(SMS_CODE_DRAFT[a.id] || '') + '" oninput="SMS_CODE_DRAFT[\'' + a.id + '\']=this.value">' +
          '<button class="btn primary sm" onclick="submitCardSmsLogin(\'' + a.id + '\')">短信验证码登录</button>' +
          '<button type="button" class="btn sm" onclick="openCardQrLogin(\'' + a.id + '\')">扫码登录</button></div>';
      }
    } else {
      const bBusy = BATCH_BUSY[a.id] ? 'disabled' : '';
      html += '<div class="batch-bar">' +
        '<label class="row" style="gap:5px;margin-right:8px;font-size:13px;"><input type="checkbox" ' + (allChecked ? 'checked' : '') + ' onchange="toggleSelectAll(' + esc(JSON.stringify(allUsids)) + ', this.checked)">全选</label>' +
        '<span class="muted">已选 ' + selCount + ' 台</span>' +
        (BATCH_BUSY[a.id] ? '<span class="btn sm busy-tag"><span class="spinner"></span>批量处理中...</span>' : '') +
        '<button class="btn sm primary" ' + (selCount && !bBusy ? '' : 'disabled') + ' onclick="doBatchAction(\'' + a.id + '\',\'start\',\'auto\')">选中开机保活&amp;心跳</button>' +
        '<button class="btn sm" ' + (selCount && !bBusy ? '' : 'disabled') + ' onclick="doBatchAction(\'' + a.id + '\',\'start\',\'hb\')">选中仅心跳</button>' +
        '<button class="btn sm" ' + (selCount && !bBusy ? '' : 'disabled') + ' onclick="doBatchAction(\'' + a.id + '\',\'hb_now\',\'\')">选中测一次心跳</button>' +
        '<button class="btn sm danger" ' + (selCount && !bBusy ? '' : 'disabled') + ' onclick="doBatchAction(\'' + a.id + '\',\'stop\',\'\')">选中停止保活</button>' +
        '</div>';

      if (!a.vms.length) {
        html += '<div class="muted">当前未查到云电脑，点右上角「刷新列表」重试。</div>';
      } else {
        const qRaw = (SPEC_FILTER[a.id] || '').trim().toLowerCase();
        const qTokens = qRaw ? qRaw.split(/\s+/).filter(Boolean) : [];
        const matchVm = (v) => {
          const hay = v.spec_hay || '';
          for (const t of qTokens) {
            if (hay.includes(t)) continue;
            const mc = t.match(/^(\d+)\s*\+\s*(\d+)g?$/);
            if (mc && v.spec_compact === (mc[1] + '+' + mc[2])) continue;
            return false;
          }
          return true;
        };
        const shownVms = a.vms.filter(matchVm);
        html += '<div class="row" style="margin-bottom:10px;">' +
          '<input type="text" id="vf_' + esc(a.id) + '" placeholder="快速找机器：输入 2核4G、2+4、16G、备注名或 ID…" value="' + esc(SPEC_FILTER[a.id] || '') + '" oninput="onVmFilterInput(\'' + esc(a.id) + '\', this.value)" style="flex:1;min-width:210px;max-width:460px;">' +
          (qRaw ? '<button class="btn sm" onclick="clearVmFilter(\'' + esc(a.id) + '\')">清空筛选</button>' : '') +
          '<span class="muted">' + (qRaw ? '匹配 ' + shownVms.length + ' / 共 ' + a.vms.length + ' 台' : '共 ' + a.vms.length + ' 台 · 点卡片右上角配置徽标可查看完整参数') + '</span>' +
          '</div>';
        if (!shownVms.length) {
          html += '<div class="muted" style="padding:12px;">没有匹配「' + esc(SPEC_FILTER[a.id] || '') + '」的机器，换个关键词或点「清空筛选」。</div>';
        } else {
          html += '<div class="vm-grid">';
          for (const v of shownVms) html += renderVmCard(a, v);
          html += '</div>';
        }
      }
    }
    html += '</div>';
  }

  c.innerHTML = html;
  if (activeId) {
    const el = document.getElementById(activeId);
    if (el) {
      el.focus();
      if (selStart !== null && el.setSelectionRange) {
        try { el.setSelectionRange(selStart, selEnd); } catch (e) {}
      }
    }
  }
}

function fmtRemainMin(val) {
  const n = Number(val);
  if (!isFinite(n)) return '--';
  const r = Math.round(n * 10) / 10;
  if (r >= 120) {
    const h = Math.floor(r / 60), m = Math.round((r - h * 60) * 10) / 10;
    return m ? (h + ' 小时 ' + m + ' 分') : (h + ' 小时');
  }
  return r + ' 分钟';
}
function fmtRemainDelta(d) {
  const n = Number(d);
  if (!isFinite(n)) return '--';
  if (n === 0) return '<span class="muted">持平（0）</span>';
  const col = n < 0 ? 'var(--amber-t)' : 'var(--green-t)';
  return '<span style="color:' + col + ';font-weight:600;">' + (n > 0 ? '+' : '') + (Math.round(n * 10) / 10) + ' 分钟</span>';
}
function renderRemainLine(v, stIv) {
  const ri = v.remain_info;
  if (!ri) return '';
  const tip = '只读字段：来自平台 list/v6 的 remainDurationTime（当前原始值 ' +
    (ri.value === null || ri.value === undefined ? 'null' : ri.value) +
    '，durationUnit=' + (ri.unit === null || ri.unit === undefined ? 'null' : ri.unit) + '）。' +
    '约每 ' + Math.round(stIv || 30) + ' 秒随机器列表刷新一次；窗口统计保存在内存（最长 6 小时），重启服务后重新累计。不参与任何开关机或心跳逻辑。';
  let valHtml = '', chgHtml = '';
  if (ri.value !== null && ri.value !== undefined) {
    valHtml = Number(ri.value) === 0
      ? '<b class="remain-val zero">0 分钟</b> <span class="muted">(平台返回时长额度为 0)</span>'
      : '<b class="remain-val">' + esc(fmtRemainMin(ri.value)) + '</b>' +
        (String(ri.deducting) === '1' ? ' <span class="muted">(计时扣费中)</span>' : '');
    const prevTxt = ri.delta_prev !== null && ri.delta_prev !== undefined
      ? '较上次刷新 ' + fmtRemainDelta(ri.delta_prev) : '较上次刷新：首个样本';
    let winTxt = '';
    if (ri.win_delta !== null && ri.win_delta !== undefined && ri.win_min >= 1) {
      winTxt = ' · 近 ' + ri.win_min + ' 分钟 ' + (ri.win_full_30m ? '(满30分钟窗口)' : '') + '：' + fmtRemainDelta(ri.win_delta);
    } else {
      winTxt = ' · 窗口统计积累中（已同步 ' + ri.polls + ' 次）';
    }
    chgHtml = prevTxt + winTxt;
  } else {
    valHtml = '<b class="remain-val">不限时</b><span class="muted">（月包/平台未计分钟额度）</span>';
    chgHtml = '月包不按分钟扣时长额度，无需看分钟下降 · 已随列表同步 ' + ri.polls + ' 次';
  }
  return '<div class="mt8" style="font-size:12px;padding:5px 8px;border-radius:6px;background:rgba(148,163,184,.09);border:1px dashed rgba(148,163,184,.30);" title="' + esc(tip) + '">' +
    '<div>平台剩余时长：' + valHtml + '</div>' +
    '<div class="muted" style="margin-top:2px;">最近变化：' + chgHtml + '</div>' +
  '</div>';
}

let HIGHLIGHT_VMS = {};
function renderVmCard(a, v) {
  const t = v.target;
  const isOn = !!t && !t.paused;
  const isAuto = isOn && t.mode === 'auto';
  const isHb = isOn && t.mode === 'hb';
  const errPaused = !!t && t.paused && t.pause_kind !== 'other_login';
  const occPaused = !!t && t.paused && t.pause_kind === 'other_login';
  const isOff = !!v.is_off;
  const hbBad = isVmHbBad(t);
  const isBadCard = isOff || errPaused || hbBad;
  const bkey = a.id + ':' + v.usid;
  const busy = VM_BUSY[bkey] || '';
  let kaHtml = '';
  if (!t) {
    kaHtml = isOff
      ? '<div class="row spread"><span class="badge b-red">离线未保活</span><span class="muted">机器未开机且未开启保活</span></div>'
      : '<div class="row spread"><span class="badge b-amber">未开启保活</span><span class="muted">机器运行中，但未加入保活</span></div>';
  } else if (t.paused) {
    let keepSub = '';
    if (v.session && v.session.sc_status && v.session.sc_alive !== false) keepSub = '<div class="muted mt8" style="color:var(--green-t);font-weight:600;">✓ SC 独立保活通道仍在运行（云端开机保活不受影响）：' + esc(v.session.sc_status) + '</div>';
    if (t.pause_kind === 'other_login') {
      let autoTxt = '';
      if (a.auto_resume_other_login !== false) {
        const nxt = (typeof t.next_resume_in === 'number') ? t.next_resume_in : 0;
        const mm = Math.floor(nxt / 60), ss = nxt % 60;
        const eta = nxt <= 0 ? '即将自动检测' : ('约 ' + (mm > 0 ? mm + ' 分 ' : '') + ss + ' 秒后自动检测');
        autoTxt = '<div class="muted mt8" style="color:var(--amber-t);">如果你正在客户端里使用它，退出/断开后会自动恢复。刚关闭弹窗时平台释放占用可能有几分钟延迟，稍等会自动恢复；也可点下方「测一次心跳」立即实测（测通会自动解除占用状态）。<br>下次自动检测：' + eta + '</div>';
      } else {
        autoTxt = '<div class="muted mt8">已在账号设置中关闭自动恢复；退出客户端后点下方「立即恢复」即可。</div>';
      }
      kaHtml = '<div style="color:var(--amber-t);font-weight:700;margin-bottom:4px;">● 客户端占用中 · HTTP 心跳暂歇防顶号（云电脑保持开机）</div>' + keepSub + autoTxt;
    } else {
      kaHtml = '<div style="color:var(--red-t);font-weight:700;margin-bottom:4px;">! 保活已暂停：' + esc(t.pause_reason || 'HTTP 心跳已暂停') + '</div>' + keepSub +
        (t.note && t.note !== t.pause_reason ? '<div class="muted mt8">' + esc(t.note) + '</div>' : '');
    }
  } else {
    let sub = '';
    if (v.session && v.session.sc_status) sub = 'SC 引擎：' + esc(v.session.sc_status);
    else if (v.session && v.session.zte) {
      const z = v.session.zte;
      if (z.connected) sub = '中兴官方 SDK 会话已连接并保活中';
      else if (z.blocked_reason) sub = 'SDK 已停止：' + esc(z.blocked_reason);
      else sub = '中兴官方 SDK 正在连接/等待开机（' + ((APP_DATA && APP_DATA.zte_policy && APP_DATA.zte_policy.auto_minimize === false) ? '窗口可最小化勿关' : '窗口弹出将自动最小化，勿点 X') + '）';
    } else sub = t.note ? esc(t.note) : '按 spuCode 准备中';
    const chanTxt = (v.line_type === 'sc' ? '纯 HTTP 通道' : (v.line_type === 'zte' ? '官方 SDK 通道' : 'HTTP'));
    if (isOff) {
      kaHtml = '<div class="ka-state-bad">● 离线未在保活中（机器当前「' + esc(v.status_text) + '」，' + (isAuto ? '开机线程尝试拉起中' : '仅心跳模式不负责开机') + '）</div>' +
        '<div class="row spread" style="margin-top:4px;"><span class="muted">' + chanTxt + '</span><span class="badge b-red">未生效</span></div>' +
        '<div class="muted mt8">' + sub + '</div>';
    } else if (hbBad) {
      kaHtml = '<div class="ka-state-bad">! 保活异常：心跳未正常送达（最近 code=' + esc(t.last_hb_code) + '）</div>' +
        '<div class="row spread" style="margin-top:4px;"><span class="muted">' + chanTxt + '</span><span class="badge b-red">异常</span></div>' +
        (t.last_hb_msg ? '<div class="muted mt8">' + esc(t.last_hb_msg) + '</div>' : '');
    } else if (isAuto) {
      kaHtml = '<div class="ka-state-on">● 智能开机保活已开启（自动开机 + 心跳续跳）</div>' +
        '<div class="row spread" style="margin-top:4px;"><span class="muted">' + chanTxt + '</span><span class="badge b-green">生效中</span></div>' +
        '<div class="muted mt8">' + sub + '</div>';
    } else {
      kaHtml = '<div class="ka-state-hb">● 仅 HTTP 心跳保活已开启（不负责自动开机）</div>' +
        (t.note ? '<div class="muted mt8">' + esc(t.note) + '</div>' : '');
    }
  }

  let hbLine = '<span class="muted">尚未发送 HTTP 心跳</span>';
  if (t) {
    if (t.last_hb_code !== null && t.last_hb_code !== undefined) {
      const cls = (t.last_hb_code === 2000 || [4039,4040,4041,4042].includes(Number(t.last_hb_code))) ? 'code-ok' : 'code-err';
      hbLine = '最近心跳 <span class="badge code-badge ' + cls + '">code=' + esc(t.last_hb_code) + '</span> ' + (t.last_hb_ago !== null ? t.last_hb_ago + ' 秒前' : '') +
        ' <span class="muted">(OK ' + t.hb_ok + ' / 锁屏·免密 ' + t.hb_lock + ' / 异常 ' + t.hb_err + ')</span>' +
        (!t.paused && typeof t.next_hb_in === 'number' ? ' <span class="muted" style="color:var(--primary);">· 下次约 ' + t.next_hb_in + 's 后</span>' : '');
      if (t.last_hb_msg && t.last_hb_code !== 2000 && !t.paused && !isOff) hbLine += '<div class="muted mt8">' + esc(t.last_hb_msg) + '</div>';
    } else if (t.last_hb_msg && !t.paused && !isOff) {
      hbLine = '<span class="muted">' + esc(t.last_hb_msg) + '</span>';
    }
  }

  let manualHtml = '';
  if (v.manual && (Date.now() / 1000 - v.manual.ts < 180)) {
    const mOff = String(v.manual.code) === 'off';
    const mCls = mOff ? 'code-warn' : ((v.manual.code === 2000 || [4039,4040,4041,4042].includes(Number(v.manual.code))) ? 'code-ok' : 'code-err');
    const mBadge = mOff ? '未发送' : ('code=' + esc(v.manual.code));
    manualHtml = '<div class="mt8" style="font-size:14px;">手动测心跳结果：<span class="badge code-badge ' + mCls + '">' + mBadge + '</span> ' + esc(v.manual.msg || '') + '</div>';
  }

  const sel = SELECTED.has(v.usid);
  const specTip = v.sku_spec || v.spec_detail || '';
  let actionsHtml = '';
  const disAttr = busy ? ' disabled' : '';
  if (busy) {
    actionsHtml = '<span class="btn sm busy-tag"><span class="spinner"></span>' + esc(busy) + '</span>' +
      '<button class="btn sm" disabled>开机保活&amp;心跳</button><button class="btn sm" disabled>仅心跳</button><button class="btn sm" disabled>停止保活</button>';
  } else if (t && t.paused) {
    const lbl = t.pause_kind === 'other_login' ? '立即重试恢复' : '恢复保活';
    actionsHtml =
      '<button class="btn sm primary" onclick="doVmAction(\'' + a.id + '\',\'' + esc(v.usid) + '\',\'resume\',\'\')">' + lbl + '</button>' +
      (t.pause_kind === 'other_login' ? '' :
        '<button class="btn sm" onclick="doVmAction(\'' + a.id + '\',\'' + esc(v.usid) + '\',\'start\',\'auto\')">切为开机保活&amp;心跳</button>') +
      '<button class="btn sm danger-solid" onclick="doVmAction(\'' + a.id + '\',\'' + esc(v.usid) + '\',\'stop\',\'\')">停止保活</button>';
  } else {
    const btnAuto = (isAuto && !isBadCard)
      ? '<button class="btn sm success" disabled title="这台已经在智能开机保活中">✓ 自动保活中</button>'
      : '<button class="btn sm primary" onclick="doVmAction(\'' + a.id + '\',\'' + esc(v.usid) + '\',\'start\',\'auto\')">开机保活&amp;心跳</button>';
    const btnHb = (isHb && !isBadCard)
      ? '<button class="btn sm success" disabled title="这台已经在仅心跳保活中">✓ 仅心跳中</button>'
      : '<button class="btn sm" onclick="doVmAction(\'' + a.id + '\',\'' + esc(v.usid) + '\',\'start\',\'hb\')">' + (isAuto && !isBadCard ? '改为仅心跳' : '仅心跳') + '</button>';
    const btnStop = t
      ? '<button class="btn sm danger-solid" onclick="doVmAction(\'' + a.id + '\',\'' + esc(v.usid) + '\',\'stop\',\'\')">停止保活</button>'
      : '<button class="btn sm" disabled title="这台当前未开启保活，无需停止">停止保活</button>';
    actionsHtml = btnAuto + btnHb + btnStop;
  }
  const hlVmAlert = !!(HIGHLIGHT_VMS[a.id + ':' + v.usid] && Date.now() < HIGHLIGHT_VMS[a.id + ':' + v.usid]);
  return '<div data-usid="' + esc(v.usid) + '" class="vm-card' + (isBadCard ? ' ka-bad' : (occPaused ? ' ka-paused' : (isOn ? ' ka-on' : ''))) + (hlVmAlert ? ' alert-highlight' : '') + '">' +
    '<div class="vm-top"><div class="row" style="flex:1;">' +
      '<input type="checkbox" ' + (sel ? 'checked' : '') + ' onchange="toggleOne(\'' + esc(v.usid) + '\', this.checked)" style="margin-top:3px;">' +
      '<div><div class="vm-title">' + (v.alias ? '<span style="color:var(--primary);">' + esc(v.alias) + '</span>' : esc(v.name)) + '</div>' +
      (v.alias ? '<div class="muted">原套餐名：' + esc(v.name) + '</div>' : (v.spec ? '<div class="muted">' + esc(v.spec) + '</div>' : '')) + '</div>' +
    '</div><div class="row">' +
      '<span class="vm-spec-badge" title="' + esc(specTip) + '">' + esc(v.spec_short || '配置待刷新') + '</span>' +
      lineBadge(v) + statusBadge(v) + '</div></div>' +
    '<div class="vm-spec-detail">' + esc(v.spec_detail || v.spec || '') + '</div>' +
    '<div class="vm-meta">userServiceId=' + esc(v.usid) + (v.spuCode ? ' · spuCode=' + esc(v.spuCode) : '') + '</div>' +
    (v.disconnect_msg ? '<div class="dc-policy-line">断连关机策略：' + esc(v.disconnect_msg) + '</div>' : '') +
    '<div class="ka-box">' + kaHtml + '</div>' +
    renderRemainLine(v, a.status_interval) +
    '<div class="mt8" style="font-size:14px;">' + hbLine + '</div>' +
    manualHtml +
    '<div class="vm-actions">' +
      actionsHtml +
      (busy ? '' : '<button class="btn sm" onclick="doVmAction(\'' + a.id + '\',\'' + esc(v.usid) + '\',\'hb_now\',\'\')">测一次心跳</button>' +
      '<button class="btn sm" onclick="openVmAliasModal(\'' + esc(a.id) + '\',\'' + esc(v.usid) + '\')">' + (v.alias ? '改备注' : '加备注') + '</button>') +
      '<button class="btn sm" onclick="viewDeviceLogs(\'' + esc(a.id) + '\',\'' + esc(v.usid) + '\')">日志</button>' +
    '</div></div>';
}

function onVmFilterInput(aid, val) {
  SPEC_FILTER[aid] = val;
  renderConsole();
}
function clearVmFilter(aid) {
  delete SPEC_FILTER[aid];
  renderConsole();
  const el = document.getElementById('vf_' + aid);
  if (el) el.focus();
}
function findVmInApp(aid, usid) {
  const a = (APP_DATA.accounts || []).find(x => x.id === aid);
  if (!a) return null;
  return (a.vms || []).find(v => v.usid === String(usid)) || null;
}
function openVmAliasModal(aid, usid) {
  const v = findVmInApp(aid, usid);
  if (!v) { toast('机器信息已变化，请稍后重试', true); return; }
  openModal('机器备注 · ' + (v.spec_short || ''),
    '<div class="muted" style="margin-bottom:8px;">套餐：' + esc(v.name) + ' · userServiceId=' + esc(v.usid) + '</div>' +
    '<div class="muted" style="margin-bottom:10px;">' + esc(v.spec_detail || '') + '</div>' +
    '<label class="fld">自定义备注名（最多 30 个字，留空则恢复原名）' +
    '<input type="text" id="m_vm_alias" maxlength="30" value="' + esc(v.alias || '') + '" placeholder="例如：挂机主力机 / 重庆下载机"></label>',
    [
      { label: '取消', cls: 'btn', fn: closeModal },
      { label: '清除备注', cls: 'btn', fn: async () => { await saveVmAlias(aid, usid, ''); } },
      { label: '保存备注', cls: 'btn primary', fn: async () => {
          await saveVmAlias(aid, usid, document.getElementById('m_vm_alias').value);
        } }
    ]);
  setTimeout(() => { const el = document.getElementById('m_vm_alias'); if (el) el.focus(); }, 30);
}
async function saveVmAlias(aid, usid, alias) {
  try {
    const d = await api('/api/accounts/' + aid + '/vm_alias', 'POST', { usid, alias });
    if (d.ok) { closeModal(); toast(d.msg || '备注已保存'); await pollState(); }
    else toast(d.msg || '保存备注失败', true);
  } catch (e) {
    toast('保存备注失败：' + (e && e.message ? e.message : e), true);
  }
}

function toggleOne(id, checked) {
  if (checked) SELECTED.add(id); else SELECTED.delete(id);
  if (CURRENT_VIEW === 'console') renderConsole();
}
function toggleSelectAll(ids, checked) {
  ids.forEach(id => { if (checked) SELECTED.add(id); else SELECTED.delete(id); });
  if (CURRENT_VIEW === 'console') renderConsole();
}

function vmShortLabel(aid, usid) {
  const v = findVmInApp(aid, usid);
  if (!v) return String(usid);
  return (v.spec_short || v.name) + (v.alias ? ' · ' + v.alias : '');
}
async function runVmApi(aid, usid, action, mode, busyLabel, okToast) {
  const bkey = aid + ':' + usid;
  if (VM_BUSY[bkey]) { toast('这台机器上一条指令还在处理中，请稍候', 'warn'); return; }
  VM_BUSY[bkey] = busyLabel;
  if (CURRENT_VIEW === 'console') renderConsole();
  try {
    const d = await api('/api/accounts/' + aid + '/action', 'POST', { action, usids: [usid], mode });
    if (okToast) okToast(d);
  } catch (e) {
    toast('请求发送失败，未能确认生效：' + (e && e.message ? e.message : e), 'err');
  } finally {
    delete VM_BUSY[bkey];
    // 立即拉一次最新状态刷新按钮，再补一次延时同步 SC 引擎状态
    try { await pollState(); } catch (e) {}
    if (CURRENT_VIEW === 'console' && APP_DATA) renderConsole();
    setTimeout(() => { if (typeof pollState === 'function') pollState(); }, 2000);
  }
}
async function doVmAction(aid, usid, action, mode) {
  if (needsZteAutoConfirmForUsids(aid, [usid], action, mode) && !confirm(ZTE_AUTO_CONFIRM_MSG)) return;
  const label = vmShortLabel(aid, usid);
  if (action === 'stop') {
    const v = findVmInApp(aid, usid);
    if (v && !v.target) { toast('「' + label + '」当前没有开启保活，无需停止', 'warn'); return; }
    if (!confirm('确定停止这台云电脑（' + label + '）的脚本保活吗？\n（不会给云电脑关机）')) return;
    return runVmApi(aid, usid, 'stop', '', '正在停止保活...', (d) => {
      const n = (d.stopped || []).length;
      if (!d.ok) toast('停止未成功：' + (d.msg || '操作失败'), 'err');
      else if (n > 0) toast('已停止「' + label + '」的保活（云电脑不关机）', 'ok');
      else toast(d.msg || ('「' + label + '」原本就未开启保活'), 'warn');
    });
  }
  if (action === 'hb_now') {
    return runVmApi(aid, usid, 'hb_now', mode, '正在测心跳...', (d) => {
      if (d.ok) toast('已下发「' + label + '」单次心跳测试，2~3 秒后在卡片下方看返回码', 'ok');
      else toast(d.msg || '心跳测试下发失败', 'err');
    });
  }
  if (action === 'resume') {
    return runVmApi(aid, usid, 'resume', '', '正在恢复保活...', (d) => {
      toast(d.ok ? ('已恢复「' + label + '」的保活') : ('恢复失败：' + (d.msg || '')), d.ok ? 'ok' : 'err');
    });
  }
  const modeText = mode === 'hb' ? '仅 HTTP 心跳' : '智能开机';
  return runVmApi(aid, usid, 'start', mode, '正在下发开机保活...', (d) => {
    if (!d.ok) toast('开启未生效：' + (d.msg || '操作失败'), 'err');
    else {
      const r = Object.values(d.results || {});
      const already = r.length && r.every(x => x === '已在保活中');
      toast(already ? ('「' + label + '」原本已在' + modeText + '保活中') : ('已开启「' + label + '」的' + modeText + '保活'), already ? 'warn' : 'ok');
    }
  });
}

async function doBatchAction(aid, action, mode) {
  const acc = APP_DATA.accounts.find(x => x.id === aid);
  if (!acc || BATCH_BUSY[aid]) return;
  const usids = acc.vms.filter(v => SELECTED.has(v.usid)).map(v => v.usid);
  if (!usids.length) return;
  if (needsZteAutoConfirmForUsids(aid, usids, action, mode) && !confirm(ZTE_AUTO_CONFIRM_MSG)) return;
  if (action === 'stop' && !confirm('确定停止选中的 ' + usids.length + ' 台云电脑保活吗？（不关机云电脑）')) return;
  BATCH_BUSY[aid] = true; renderConsole();
  try {
    const d = await api('/api/accounts/' + aid + '/action', 'POST', { action, usids, mode });
    if (!d.ok) toast(d.msg || '批量操作失败', 'err');
    else if (action === 'stop') {
      const n = (d.stopped || []).length;
      toast(n ? ('已停止选中 ' + n + ' 台保活') : (d.msg || '选中机器原本未在保活'), n ? 'ok' : 'warn');
    } else toast(d.msg || '批量指令已执行', 'ok');
  } catch (e) { toast('批量请求失败：' + (e && e.message ? e.message : e), 'err'); }
  finally { delete BATCH_BUSY[aid]; await pollState(); }
}

async function batchAccount(aid, action, mode) {
  const acc = (APP_DATA.accounts || []).find(x => x.id === aid);
  if (!acc || BATCH_BUSY[aid]) return;
  if (needsZteAutoConfirmForUsids(aid, 'all', action, mode) && !confirm(ZTE_AUTO_CONFIRM_MSG)) return;
  if (action === 'stop') {
    const hasKa = (typeof acc.active_target_count === 'number') ? (acc.active_target_count > 0) : (acc.vms || []).some(v => v.target);
    if (!hasKa) { toast('该账号当前没有在保活的目标', 'warn'); return; }
    if (!confirm('确定停止该账号下全部保活吗？（不关机云电脑）')) return;
  }
  BATCH_BUSY[aid] = action || 'busy'; renderConsole();
  try {
    const payload = { action, usids: 'all', mode: mode || 'auto' };
    const d = await api('/api/accounts/' + aid + '/action', 'POST', payload);
    if (!d.ok) toast(d.msg || '操作失败', 'err');
    else if (action === 'start') {
      const extra = (typeof d.total_vms === 'number') ? '（账号共 ' + d.total_vms + ' 台）' : '';
      toast((d.msg || '已全部开启保活') + extra, 'ok');
    } else {
      toast(d.msg || '已执行停止保活', d.stopped && !d.stopped.length ? 'warn' : 'ok');
    }
  } catch (e) { toast('批量请求失败：' + (e && e.message ? e.message : e), 'err'); }
  finally { delete BATCH_BUSY[aid]; await pollState(); }
}

async function refreshAccount(aid) {
  toast('正在向平台拉取最新云电脑列表...');
  const d = await api('/api/accounts/' + aid + '/refresh', 'POST', {});
  if (d.ok) { toast('已刷新，共 ' + d.count + ' 台'); pollState(); }
  else toast('刷新失败：' + (d.msg || ''), true);
}

async function manualRefreshAll() {
  if (!APP_DATA) return;
  toast('正在刷新全部账号列表...');
  for (const a of APP_DATA.accounts) {
    if (a.state === 'online') await api('/api/accounts/' + a.id + '/refresh', 'POST', {});
  }
  pollState();
}

async function submitAccountLogin(aid, isCaptcha) {
  const pwEl = document.getElementById('pw_' + aid);
  const vcEl = document.getElementById('vc_' + aid);
  const password = pwEl ? pwEl.value : '';
  const captcha_code = isCaptcha && vcEl ? vcEl.value.trim() : '';
  if (isCaptcha && !captcha_code) { toast('请输入图形验证码', true); return; }
  const d = await api('/api/accounts/' + aid + '/login', 'POST', { password, captcha_code });
  toast(d.msg || '', !d.ok);
  if (d.ok) {
    delete PW_DRAFT[aid]; delete CAPTCHA_DRAFT[aid];
    setTimeout(pollState, 700);
  }
}

async function refreshCaptcha(aid) {
  const d = await api('/api/accounts/' + aid + '/refresh_captcha', 'POST', {});
  if (!d.ok) toast(d.msg || '获取验证码失败', true);
  pollState();
}

// ── 弹窗 ──
function openModal(title, bodyHtml, buttons) {
  document.getElementById('modalTitle').textContent = title;
  document.getElementById('modalBody').innerHTML = bodyHtml;
  const f = document.getElementById('modalFooter');
  f.innerHTML = '';
  (buttons || [{ label: '关闭', cls: 'btn', fn: closeModal }]).forEach(b => {
    const btn = document.createElement('button');
    btn.className = b.cls || 'btn';
    btn.textContent = b.label;
    btn.onclick = b.fn;
    f.appendChild(btn);
  });
  document.getElementById('modalOverlay').className = 'overlay show';
}
let ADD_LOGIN_MODE = 'password';
const SMS_COOLDOWN = {};
const SMS_PHONE_DRAFT = {};
const SMS_CODE_DRAFT = {};
function updateSmsCdButtons() {
  const now = Date.now();
  document.querySelectorAll('[data-cdkey]').forEach(btn => {
    const until = SMS_COOLDOWN[btn.getAttribute('data-cdkey')] || 0;
    const rem = Math.ceil((until - now) / 1000);
    if (rem > 0) {
      btn.disabled = true;
      btn.textContent = rem + 's 后可重发';
    } else {
      btn.disabled = false;
      btn.textContent = btn.getAttribute('data-orig') || '获取验证码';
    }
  });
}
setInterval(updateSmsCdButtons, 1000);

let QR_POLL_TIMER = null;
let QR_CUR_ID = '';
let QR_TARGET_AID = '';
let QR_POLL_BUSY = false;
let QR_COMPLETING = false;

function stopQrPoll() {
  if (QR_POLL_TIMER) { clearInterval(QR_POLL_TIMER); QR_POLL_TIMER = null; }
  QR_CUR_ID = '';
  QR_POLL_BUSY = false;
  QR_COMPLETING = false;
}

function closeModal() { stopQrPoll(); document.getElementById('modalOverlay').className = 'overlay'; }

function qrPanelHtml() {
  return '<div style="text-align:center;padding:4px 0 2px 0;">' +
    '<div style="position:relative;width:236px;height:236px;margin:2px auto 10px auto;background:#ffffff;border-radius:12px;display:flex;align-items:center;justify-content:center;overflow:hidden;border:1px solid var(--border,#334155);">' +
    '<img id="q_img" alt="登录二维码" title="点击刷新二维码" onclick="refreshQrPanel()" style="display:none;width:236px;height:236px;">' +
    '<div id="q_overlay" style="display:none;position:absolute;inset:0;background:rgba(15,23,42,0.90);color:#fff;flex-direction:column;align-items:center;justify-content:center;gap:8px;font-size:14px;cursor:pointer;" onclick="refreshQrPanel()"></div>' +
    '<div id="q_loading" style="color:#475569;font-size:13px;">正在获取二维码...</div>' +
    '</div>' +
    '<div id="q_status" class="muted" style="font-size:13px;line-height:1.6;margin-bottom:10px;">请使用「移动爱家（原和家亲）」App 扫码登录</div>' +
    '<button type="button" class="btn sm" onclick="refreshQrPanel()">刷新二维码</button>' +
    '<div class="muted" style="font-size:12px;margin-top:8px;">二维码过期可点击图案刷新 · 未注册的移动号码扫码确认后可能自动注册</div>' +
    '</div>';
}

function switchAddLoginMode(mode) {
  ADD_LOGIN_MODE = (mode === 'sms' || mode === 'qr') ? mode : 'password';
  const bp = document.getElementById('m_tab_pwd');
  const bs = document.getElementById('m_tab_sms');
  const bq = document.getElementById('m_tab_qr');
  if (bp) bp.className = 'btn sm' + (ADD_LOGIN_MODE === 'password' ? ' primary' : '');
  if (bs) bs.className = 'btn sm' + (ADD_LOGIN_MODE === 'sms' ? ' primary' : '');
  if (bq) bq.className = 'btn sm' + (ADD_LOGIN_MODE === 'qr' ? ' primary' : '');
  const pb = document.getElementById('addPwdBox');
  const sb = document.getElementById('addSmsBox');
  const qb = document.getElementById('addQrBox');
  if (pb) pb.style.display = ADD_LOGIN_MODE === 'password' ? 'block' : 'none';
  if (sb) sb.style.display = ADD_LOGIN_MODE === 'sms' ? 'block' : 'none';
  if (qb) qb.style.display = ADD_LOGIN_MODE === 'qr' ? 'block' : 'none';
  const mainBtn = document.querySelector('#modalOverlay button.btn.primary:not(#m_tab_pwd):not(#m_tab_sms):not(#m_tab_qr)');
  if (mainBtn) {
    const onQr = ADD_LOGIN_MODE === 'qr';
    mainBtn.textContent = onQr ? '扫码确认后自动登录' : '添加并登录';
    mainBtn.style.opacity = onQr ? '0.65' : '1';
  }
  if (ADD_LOGIN_MODE === 'qr') { startQrSession(''); } else { stopQrPoll(); }
}

async function startQrSession(targetAid) {
  stopQrPoll();
  QR_TARGET_AID = targetAid || '';
  await refreshQrPanel();
}

async function refreshQrPanel() {
  if (QR_POLL_TIMER) { clearInterval(QR_POLL_TIMER); QR_POLL_TIMER = null; }
  QR_CUR_ID = '';
  QR_COMPLETING = false;
  const st = document.getElementById('q_status');
  const ld = document.getElementById('q_loading');
  const ov = document.getElementById('q_overlay');
  const img = document.getElementById('q_img');
  if (!st || !img) return;
  ld.style.display = 'block'; ld.textContent = '正在生成二维码...';
  img.style.display = 'none';
  ov.style.display = 'none';
  st.style.color = '';
  st.textContent = '正在连接平台获取登录二维码...';
  const d = await api('/api/qr/create', 'POST', {});
  const st2 = document.getElementById('q_status');
  if (!st2) return; // 弹窗已被关闭或切走
  if (!d.ok) {
    ld.textContent = d.msg || '二维码获取失败';
    st2.textContent = '获取失败，请点下方「刷新二维码」重试';
    st2.style.color = '#f87171';
    return;
  }
  ld.style.display = 'none';
  img.src = d.qr_img;
  img.style.display = 'block';
  QR_CUR_ID = d.qr_id;
  st2.textContent = d.msg || '请使用「移动爱家（原和家亲）」App 扫码登录';
  QR_POLL_TIMER = setInterval(pollQrPanel, 2000);
  setTimeout(pollQrPanel, 600);
}

async function pollQrPanel() {
  if (!QR_CUR_ID || QR_POLL_BUSY || QR_COMPLETING) return;
  const st = document.getElementById('q_status');
  if (!st) { stopQrPoll(); return; }
  QR_POLL_BUSY = true;
  const myId = QR_CUR_ID;
  try {
    const d = await api('/api/qr/poll', 'POST', { qr_id: myId });
    if (myId !== QR_CUR_ID) return;
    if (d.status === 'scanned_ok') {
      QR_COMPLETING = true;
      if (QR_POLL_TIMER) { clearInterval(QR_POLL_TIMER); QR_POLL_TIMER = null; }
      st.style.color = '#4ade80';
      st.textContent = '扫码确认成功！正在登录并加载云电脑...';
      const mRemark = document.getElementById('m_remark');
      const mHb = document.getElementById('m_hb');
      const r = await api('/api/qr/complete', 'POST', {
        qr_id: myId,
        target_aid: QR_TARGET_AID || null,
        remark: mRemark ? mRemark.value : '',
        hb_interval: mHb ? Number(mHb.value || 30) : 30
      });
      if (r.ok) {
        closeModal();
        toast(r.msg || '扫码登录成功！', 'ok');
        setTimeout(pollState, 500);
      } else {
        QR_COMPLETING = false;
        st.style.color = '#f87171';
        st.textContent = r.msg || '登录失败，请刷新二维码重试';
        toast(r.msg || '扫码登录未完成', 'err');
      }
      return;
    }
    if (d.status === 'expired') {
      if (QR_POLL_TIMER) { clearInterval(QR_POLL_TIMER); QR_POLL_TIMER = null; }
      const ov = document.getElementById('q_overlay');
      if (ov) { ov.innerHTML = '<div style="font-size:16px;font-weight:700;">二维码已失效</div><div style="color:#93c5fd;">点击此处刷新</div>'; ov.style.display = 'flex'; }
      st.style.color = '#fbbf24';
      st.textContent = d.msg || '二维码已失效，请点击刷新';
      return;
    }
    st.textContent = d.msg || '等待扫码确认...';
  } finally {
    QR_POLL_BUSY = false;
  }
}

function openCardQrLogin(aid) {
  const a = APP_DATA.accounts.find(x => x.id === aid);
  if (!a) return;
  const label = (a.remark && a.remark !== a.username) ? a.remark + '（' + a.username + '）' : a.username;
  openModal('扫码登录 · ' + label,
    qrPanelHtml(), [{ label: '关闭', cls: 'btn', fn: closeModal }]);
  startQrSession(aid);
}

async function sendAddSmsCode() {
  const phone = (document.getElementById('m_sms_phone').value || '').trim();
  if (!phone) { toast('请先输入手机号', 'warn'); return; }
  const d = await api('/api/sms/send', 'POST', { phone });
  if (d.ok) {
    SMS_COOLDOWN.addModalSms = Date.now() + (Number(d.cooldown) || 60) * 1000;
    updateSmsCdButtons();
    toast(d.msg || '短信验证码已发送', 'ok');
  } else {
    toast(d.msg || '发送验证码失败', 'err');
  }
}

async function importClientAccount(btn) {
  const orig = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = '正在读取官方客户端凭证...'; }
  try {
    const d = await api('/api/import_client_token', 'POST', {});
    if (d.ok) {
      closeModal();
      toast(d.msg || '已从官方客户端导入并上线', 'ok');
      setTimeout(pollState, 500);
    } else {
      toast(d.msg || '导入失败', 'err');
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig; }
  }
}

function openAddAccountModal() {
  ADD_LOGIN_MODE = 'password';
  openModal('添加移动云电脑账号',
    '<div class="row" style="margin-bottom:12px;gap:8px;flex-wrap:wrap;">' +
    '<button type="button" id="m_tab_pwd" class="btn sm primary" onclick="switchAddLoginMode(\'password\')">密码登录</button>' +
    '<button type="button" id="m_tab_sms" class="btn sm" onclick="switchAddLoginMode(\'sms\')">短信验证码登录（无需密码）</button>' +
    '<button type="button" id="m_tab_qr" class="btn sm" onclick="switchAddLoginMode(\'qr\')">扫码登录（无需密码）</button></div>' +
    '<div id="addPwdBox">' +
    '<label class="fld">云电脑账号（手机号/用户名）<input type="text" id="m_user" placeholder="abc123"></label>' +
    '<label class="fld">云电脑密码<input type="password" id="m_pass" placeholder="abc123"></label>' +
    '<label class="row" style="font-size:13px;"><input type="checkbox" id="m_sub">这是子账号（使用子账号登录接口）</label>' +
    '</div>' +
    '<div id="addSmsBox" style="display:none;">' +
    '<label class="fld">手机号（用于接收平台短信验证码）<input type="text" id="m_sms_phone" placeholder="输入 11 位手机号"></label>' +
    '<label class="fld">短信验证码</label>' +
    '<div class="row" style="margin:-6px 0 10px 0;gap:8px;">' +
    '<input type="text" id="m_sms_code" placeholder="输入短信里的验证码" style="flex:1;min-width:150px;" inputmode="numeric" autocomplete="off">' +
    '<button type="button" class="btn" data-cdkey="addModalSms" data-orig="获取验证码" onclick="sendAddSmsCode()">获取验证码</button></div>' +
    '<div class="muted" style="font-size:12px;margin-bottom:10px;line-height:1.6;">适合新开通、还没设置登录密码的账号。登录成功后会缓存登录凭证，重启 Web 服务可凭缓存自动恢复上线；若日后凭证过期，可在该账号卡片上再次用短信验证码一键登录。</div>' +
    '</div>' +
    '<div id="addQrBox" style="display:none;">' + qrPanelHtml() + '</div>' +
    '<label class="fld">备注（可选）<input type="text" id="m_remark" placeholder="例如：2核4G新号 / 川云主力号"></label>' +
    '<label class="fld">心跳间隔秒数（10~300，默认30）<input type="number" id="m_hb" value="30" min="10" max="300"></label>' +
    '<div style="margin-top:14px;padding-top:12px;border-top:1px dashed var(--border,#334155);">' +
    '<button type="button" class="btn" style="width:100%;" onclick="importClientAccount(this)">一键导入本机官方客户端当前已登录账号（免密码、免短信）</button>' +
    '<div class="muted" style="font-size:12px;margin-top:6px;">前提：这台电脑上的官方客户端已登录目标账号（无需设密码，读它的登录凭证；在官方客户端点「退出登录」可能会让此凭证同步失效）。</div></div>',
    [
      { label: '取消', cls: 'btn', fn: closeModal },
      { label: '添加并登录', cls: 'btn primary', fn: async () => {
        if (ADD_LOGIN_MODE === 'qr') {
          toast('扫码模式无需点此按钮：用手机「移动爱家（原和家亲）」App 扫码确认后会自动登录添加', 'warn');
          return;
        }
        const isSms = ADD_LOGIN_MODE === 'sms';
        const phone = isSms ? (document.getElementById('m_sms_phone').value || '').trim() : '';
        const body = {
          username: isSms ? phone : document.getElementById('m_user').value,
          phone: phone,
          password: isSms ? '' : document.getElementById('m_pass').value,
          login_type: isSms ? 'sms' : 'password',
          sms_code: isSms ? (document.getElementById('m_sms_code').value || '').trim() : '',
          remark: document.getElementById('m_remark').value,
          hb_interval: Number(document.getElementById('m_hb').value || 30),
          sub_account: isSms ? false : document.getElementById('m_sub').checked
        };
        const d = await api('/api/accounts/add', 'POST', body);
        if (d.ok) { closeModal(); toast(d.msg || '账号已添加，正在后台登录...', 'ok'); setTimeout(pollState, 500); }
        else toast(d.msg || '添加失败', 'err');
      } }
    ]);
  updateSmsCdButtons();
}

function openRenameAcctModal(aid) {
  const a = APP_DATA.accounts.find(x => String(x.id) === String(aid));
  if (!a) return;
  openModal('修改账号显示名称',
    '<div class="muted" style="margin-bottom:10px;font-size:12px;">原账号：' + esc(a.username) + '。备注会作为大号主名称显示在控制台横栏和日志筛选里，原账号（手机号）用小字显示在旁边；留空保存即恢复默认显示。备注保存在服务端，其他浏览器/手机打开也会同步。</div>' +
    '<label class="fld">自定义名称 / 备注<input type="text" id="m_rename_val" maxlength="50" placeholder="例如：办公主力号 / 2C4G月包号 / 客户A"></label>',
    [
      { label: '取消', cls: 'btn', fn: closeModal },
      { label: '保存名称', cls: 'btn primary', fn: () => saveAcctRemark(a.id) }
    ]);
  const inp = document.getElementById('m_rename_val');
  if (inp) {
    inp.value = a.remark || '';
    inp.addEventListener('keydown', function(ev){
      if (ev.key === 'Enter') { ev.preventDefault(); saveAcctRemark(a.id); }
    });
  }
  setTimeout(() => { if (inp) { inp.focus(); inp.select(); } }, 60);
}
async function saveAcctRemark(aid) {
  const el = document.getElementById('m_rename_val');
  const val = el ? Array.from(el.value.trim()).slice(0, 50).join('') : '';
  try {
    const d = await api('/api/accounts/' + aid + '/edit', 'POST', { remark: val });
    if (!d.ok) { toast(d.msg || '保存失败', true); return; }
    const a = APP_DATA.accounts.find(x => String(x.id) === String(aid));
    if (a) a.remark = (d && typeof d.remark === 'string') ? d.remark : val;
    closeModal();
    renderConsole();
    pollState();
    toast(val ? ('已设置名称：' + val) : '已恢复显示原账号名称');
  } catch (e) { toast('保存异常：' + e, true); }
}

function openEditAccountModal(aid) {
  const a = APP_DATA.accounts.find(x => x.id === aid);
  if (!a) return;
  openModal('账号设置 · ' + a.username,
    '<label class="fld">自定义显示名称 / 备注（留空则显示原账号名）<input type="text" id="m_remark" maxlength="50" placeholder="例如：办公主力号 / 2C4G新号" value="' + esc(a.remark) + '"></label>' +
    '<label class="fld">心跳间隔秒数（10~300，均值基准）<input type="number" id="m_hb" value="' + esc(a.hb_interval) + '" min="10" max="300"></label>' +
    '<label class="fld">心跳随机浮动幅度 %（0~80，默认 20；如 30s±20% 即每拍在 24~36s 随机；填 0 固定间隔）<input type="number" id="m_jit" value="' + esc(a.hb_jitter_pct !== undefined ? a.hb_jitter_pct : 20) + '" min="0" max="80"></label>' +
    '<label class="fld">状态列表巡检间隔秒数（15~600）<input type="number" id="m_st" value="' + esc(a.status_interval) + '" min="15" max="600"></label>' +
    '<label class="fld row" style="gap:8px;align-items:center;"><input type="checkbox" id="m_auto_ol" ' + (a.auto_resume_other_login !== false ? 'checked' : '') + ' style="width:auto;">客户端占用（4043）暂歇后自动恢复（推荐开启）</label>' +
    '<label class="fld row" style="gap:8px;align-items:center;"><input type="checkbox" id="m_auto_ka_login" ' + (a.auto_keepalive_on_login !== false ? 'checked' : '') + ' style="width:auto;">登录后自动开启保活（保护正在运行的云电脑并恢复历史目标，默认开启）</label>' +
    '<label class="fld">自动恢复检测间隔分钟（1~120，默认 2）<input type="number" id="m_ol_min" value="' + esc(a.other_login_retry_min || 2) + '" min="1" max="120"></label>' +
    '<label class="fld">重置云电脑密码（留空不改）<input type="password" id="m_newpass" placeholder="修改后下次自动重登使用新密码"></label>' +
    '<hr style="border:none;border-top:1px solid var(--border);margin:14px 0;">' +
    '<div class="row spread"><span class="muted">退出该账号会停止其全部保活子会话</span>' +
    '<button class="btn sm" onclick="logoutAccountById(\'' + a.id + '\')">退出登录</button></div>',
    [
      { label: '删除此账号', cls: 'btn danger', fn: async () => {
        if (!confirm('确定从管理器中删除账号 ' + a.username + ' 的配置吗？会同时停止该账号下全部保活任务。')) return;
        await api('/api/accounts/' + a.id + '/delete', 'POST', {});
        closeModal(); toast('账号已删除'); pollState();
      } },
      { label: '取消', cls: 'btn', fn: closeModal },
      { label: '保存设置', cls: 'btn primary', fn: async () => {
        const body = {
          remark: document.getElementById('m_remark').value,
          hb_interval: Number(document.getElementById('m_hb').value || 30),
          hb_jitter_pct: Number(document.getElementById('m_jit').value),
          status_interval: Number(document.getElementById('m_st').value || 30),
          auto_resume_other_login: document.getElementById('m_auto_ol').checked,
          auto_keepalive_on_login: document.getElementById('m_auto_ka_login').checked,
          other_login_retry_min: Number(document.getElementById('m_ol_min').value || 10),
          password: document.getElementById('m_newpass').value
        };
        const d = await api('/api/accounts/' + aid + '/edit', 'POST', body);
        if (d.ok) { closeModal(); toast('已保存'); pollState(); } else toast(d.msg || '保存失败', true);
      } }
    ]);
}

async function logoutAccountById(aid) {
  if (!confirm('退出该账号并停止它下面所有保活任务？（不会关闭云电脑）')) return;
  await api('/api/accounts/' + aid + '/logout', 'POST', {});
  closeModal(); toast('已退出登录并停止保活'); pollState();
}

function openChangePwModal() {
  openModal('修改 Web 管理员密码',
    '<label class="fld">当前密码<input type="password" id="m_oldpw"></label>' +
    '<label class="fld">新密码（至少 6 位）<input type="password" id="m_newpw"></label>',
    [
      { label: '取消', cls: 'btn', fn: closeModal },
      { label: '确认修改', cls: 'btn primary', fn: async () => {
        const d = await api('/api/change_password', 'POST', {
          old_password: document.getElementById('m_oldpw').value,
          new_password: document.getElementById('m_newpw').value
        });
        if (d.ok) { closeModal(); MUST_CHANGE_PW = false; toast('密码已修改，其它设备上的旧登录态已失效'); }
        else toast(d.msg || '修改失败', true);
      } }
    ]);
}

async function submitChangePwInline() {
  const p1 = document.getElementById('newPw').value;
  const p2 = document.getElementById('newPw2').value;
  if (p1 !== p2) { toast('两次输入的新密码不一致', true); return; }
  const d = await api('/api/change_password', 'POST', { old_password: document.getElementById('oldPw').value, new_password: p1 });
  toast(d.msg || (d.ok ? '密码已修改' : '修改失败'), !d.ok);
  if (d.ok) {
    MUST_CHANGE_PW = false;
    document.getElementById('oldPw').value = ''; document.getElementById('newPw').value = ''; document.getElementById('newPw2').value = '';
    document.getElementById('pwBanner').style.display = 'none';
  }
}

let API_TOKEN_VAL = '';
let API_TOKEN_SHOWN = false;
const API_TOKEN_MASK = '••••••••••••••••（已隐藏）';
function hideApiToken(clearCache) {
  API_TOKEN_SHOWN = false;
  if (clearCache) API_TOKEN_VAL = '';
  const box = document.getElementById('apiTokenBox');
  const btn = document.getElementById('apiTokenToggleBtn');
  if (box) { box.textContent = API_TOKEN_MASK; box.style.color = 'var(--muted)'; box.style.letterSpacing = '1px'; }
  if (btn) btn.textContent = '显示';
}
async function fetchApiToken() {
  if (!API_TOKEN_VAL) {
    const d = await api('/api/settings/api_token');
    if (d && d.ok && d.api_token) API_TOKEN_VAL = String(d.api_token);
    else { toast((d && d.msg) || '获取 Token 失败'); return false; }
  }
  return true;
}
async function toggleApiToken() {
  const box = document.getElementById('apiTokenBox');
  const btn = document.getElementById('apiTokenToggleBtn');
  if (!box || !btn) return;
  if (API_TOKEN_SHOWN) { hideApiToken(false); return; }
  btn.disabled = true;
  try {
    const ok = await fetchApiToken();
    if (!ok) return;
    box.textContent = API_TOKEN_VAL;
    box.style.color = '';
    box.style.letterSpacing = 'normal';
    API_TOKEN_SHOWN = true;
    btn.textContent = '隐藏';
  } catch (e) {
    toast('获取 Token 网络错误');
  } finally {
    btn.disabled = false;
  }
}
async function loadApiToken() { await toggleApiToken(); }
async function copyApiToken() {
  try {
    const ok = await fetchApiToken();
    if (ok && API_TOKEN_VAL) copyText(API_TOKEN_VAL);
  } catch (e) { toast('获取 Token 网络错误'); }
}

// ── 登录失效顶部常驻横幅与声音提醒（web15） ──
const AUTH_SOUND_LS_KEY = 'cmcc_auth_sound_enabled';
let AUTH_AUDIO_CTX = null;
let AUTH_ALERT_SIG_LAST = '';
let AUTH_NEXT_REMIND_TS = 0;
let AUTH_BANNER_HTML_SIG = '';
let HIGHLIGHT_ACCT = { id: '', until: 0 };

function isAuthSoundEnabled() {
  try { return localStorage.getItem(AUTH_SOUND_LS_KEY) !== '0'; } catch (e) { return true; }
}

function unlockAuthAudio() {
  try {
    if (!AUTH_AUDIO_CTX) {
      const AC = window.AudioContext || window.webkitAudioContext;
      if (AC) AUTH_AUDIO_CTX = new AC();
    }
    if (AUTH_AUDIO_CTX && AUTH_AUDIO_CTX.state === 'suspended') AUTH_AUDIO_CTX.resume().catch(() => {});
  } catch (e) {}
}

document.addEventListener('pointerdown', unlockAuthAudio, true);
document.addEventListener('keydown', unlockAuthAudio, true);

function playAuthBeep(force) {
  if (!force && !isAuthSoundEnabled()) return;
  try {
    unlockAuthAudio();
    const ctx = AUTH_AUDIO_CTX;
    if (!ctx) return;
    const playSeq = () => {
      const notes = [880, 659.25, 880, 1046.5];
      notes.forEach((freq, i) => {
        const t0 = ctx.currentTime + i * 0.24;
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = 'sine';
        osc.frequency.setValueAtTime(freq, t0);
        gain.gain.setValueAtTime(0.0001, t0);
        gain.gain.exponentialRampToValueAtTime(0.18, t0 + 0.025);
        gain.gain.exponentialRampToValueAtTime(0.0001, t0 + 0.22);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(t0);
        osc.stop(t0 + 0.24);
      });
    };
    if (ctx.state === 'suspended') ctx.resume().then(playSeq).catch(() => {});
    else playSeq();
  } catch (e) {}
}

function testAuthBeep() { playAuthBeep(true); toast('已播放提示音', 'ok'); }

function toggleAuthSound(on) {
  try { localStorage.setItem(AUTH_SOUND_LS_KEY, on ? '1' : '0'); } catch (e) {}
  if (on) playAuthBeep(true);
  AUTH_BANNER_HTML_SIG = '';
  updateAuthBanner();
}

function updateAuthBanner() {
  const el = document.getElementById('authBanner');
  if (!el) return;
  if (!APP_DATA || !Array.isArray(APP_DATA.accounts) || document.getElementById('loginPage').style.display !== 'none') {
    el.style.display = 'none';
    AUTH_ALERT_SIG_LAST = '';
    AUTH_BANNER_HTML_SIG = '';
    return;
  }
  const bad = APP_DATA.accounts.filter(a => !!a.auth_expired);
  const sndOn = isAuthSoundEnabled();
  const chk = document.getElementById('authSoundChk');
  if (chk) chk.checked = sndOn;

  if (!bad.length) {
    el.style.display = 'none';
    el.innerHTML = '';
    AUTH_ALERT_SIG_LAST = '';
    AUTH_BANNER_HTML_SIG = '';
    AUTH_NEXT_REMIND_TS = 0;
    return;
  }

  const idsSig = bad.map(a => String(a.id)).sort().join(',');
  const now = Date.now();
  if (idsSig !== AUTH_ALERT_SIG_LAST) {
    AUTH_ALERT_SIG_LAST = idsSig;
    AUTH_NEXT_REMIND_TS = now + 15 * 60 * 1000;
    if (sndOn) playAuthBeep(false);
  } else if (sndOn && AUTH_NEXT_REMIND_TS && now >= AUTH_NEXT_REMIND_TS) {
    AUTH_NEXT_REMIND_TS = now + 15 * 60 * 1000;
    playAuthBeep(false);
  }

  const hSig = idsSig + '|' + (sndOn ? '1' : '0') + '|' + bad.map(a => (a.state_msg || '')).join('~');
  if (hSig === AUTH_BANNER_HTML_SIG && el.style.display === 'block') return;
  AUTH_BANNER_HTML_SIG = hSig;
  el.style.display = 'block';
  let html = `<div style="background:linear-gradient(135deg,#dc2626,#991b1b);color:#fff;border-radius:12px;padding:14px 18px;margin-bottom:14px;box-shadow:0 6px 22px rgba(220,38,38,.38);border:1px solid #fca5a5;">` +
    `<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">` +
      `<div style="font-size:16px;font-weight:800;">🚨 有 ${bad.length} 个账号登录已失效，相关保活已自动挂起！</div>` +
      `<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">` +
        `<label style="display:flex;align-items:center;gap:5px;font-size:13px;cursor:pointer;background:rgba(255,255,255,.14);padding:4px 10px;border-radius:6px;">` +
          `<input type="checkbox" ${sndOn ? 'checked' : ''} onchange="toggleAuthSound(this.checked)"> 提示音` +
        `</label>` +
        `<button class="btn sm" style="background:#fff;color:#b91c1c;font-weight:700;border:none;" onclick="fixAuthAccount('${esc(bad[0].id)}')">立即去处理（展开重登）</button>` +
      `</div>` +
    `</div>` +
    `<div style="margin-top:10px;display:grid;gap:8px;">`;
  bad.forEach(a => {
    const label = a.remark ? `${a.remark}（${a.username}）` : a.username;
    const msg = String(a.state_msg || '登录状态已失效，请重新登录').split('。')[0] + '。';
    html += `<div style="background:rgba(0,0,0,.18);border-radius:8px;padding:9px 12px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">` +
      `<div style="font-size:13px;line-height:1.5;"><b>${esc(label)}</b> — ${esc(msg)}<div style="opacity:.88;font-size:12px;">点击下方「去重登」展开该账号，用密码、短信验证码或扫码登录后自动恢复原保活目标；恢复后此横幅自动消失。</div></div>` +
      `<button class="btn sm" style="background:#fee2e2;color:#991b1b;border:none;font-weight:700;" onclick="fixAuthAccount('${esc(a.id)}')">去重登</button>` +
    `</div>`;
  });
  html += `</div></div>`;
  el.innerHTML = html;
}


// ── 右下角保活异常闪烁提醒与一键定位（web31） ──
let ALERT_POP_SIG = '';
let ALERT_DISMISS_SIG = '';
let PREVIEW_ALERT_GROUPS = null;
let PREVIEW_ALERT_UNTIL = 0;
let ACTIVE_POP_GROUPS = [];

function collectKeepaliveAlerts() {
  const groups = [];
  const sigItems = [];
  let totalVms = 0, authCount = 0;
  const accs = (APP_DATA && Array.isArray(APP_DATA.accounts)) ? APP_DATA.accounts : [];
  for (const a of accs) {
    const vms = a.vms || [];
    const items = [];
    const usids = [];
    for (const v of vms) {
      const t = v.target;
      let kind = '', reason = '', codeKey = '';
      if (t && t.paused && t.pause_kind !== 'other_login') {
        kind = 'paused';
        reason = String(t.note || t.pause_reason || '保活异常暂停').slice(0, 30);
        codeKey = 'p:' + (t.pause_kind || '');
      } else if (isVmHbBad(t)) {
        kind = 'hb';
        reason = '心跳 code=' + t.last_hb_code + (t.last_hb_msg ? ' ' + String(t.last_hb_msg).slice(0, 16) : '');
        codeKey = 'c:' + String(t.last_hb_code);
      } else if (t && !t.paused && t.mode === 'auto' && v.is_off) {
        kind = 'auto_off';
        reason = '开机保活中但未运行（' + (v.status_text || '未开机') + '）';
        codeKey = 'off:' + String(v.status_text || '');
      }
      if (kind) {
        const usidStr = String(v.usid);
        const shortName = String(v.alias || (v.spec_short ? v.spec_short + '·' + usidStr.slice(-4) : usidStr)).slice(0, 18);
        items.push({ usid: usidStr, shortName, reason });
        usids.push(usidStr);
        totalVms += 1;
        sigItems.push(String(a.id) + ':' + usidStr + ':' + codeKey);
      }
    }
    const hasTarget = vms.some(v => v.target);
    const acctIssue = !!a.auth_expired || a.state === 'need_captcha' || a.state === 'error' || (a.state !== 'online' && hasTarget);
    if (acctIssue) {
      authCount += 1;
      sigItems.push(String(a.id) + ':AUTH:' + (a.auth_expired ? 'exp' : String(a.state)));
    }
    if (items.length || acctIssue) {
      groups.push({
        aid: String(a.id),
        label: String(a.remark || a.username || a.id),
        usids,
        items,
        acctIssue,
        acctMsg: a.auth_expired ? '登录已失效，需重新登录' : (acctIssue ? '账号未在线：' + String(a.state_msg || a.state || '') : '')
      });
    }
  }
  sigItems.sort();
  return { groups, totalVms, authCount, sig: sigItems.join('|') };
}

function previewKaAlertPopup() {
  const accs = (APP_DATA && Array.isArray(APP_DATA.accounts)) ? APP_DATA.accounts : [];
  const withVms = accs.filter(a => (a.vms || []).length > 0);
  if (!withVms.length) { toast('当前还没有云电脑数据可用于预览定位'); return; }
  const groups = [];
  withVms.slice(0, 2).forEach((a, gi) => {
    const vms = a.vms.slice(0, gi === 0 ? 2 : 1);
    const items = vms.map(v => ({
      usid: String(v.usid),
      shortName: String(v.alias || (v.spec_short ? v.spec_short + '·' + String(v.usid).slice(-4) : v.usid)).slice(0, 18),
      reason: gi === 0 ? '演示：保活异常暂停（预览非真实故障）' : '演示：心跳异常 code=4043（预览非真实故障）'
    }));
    groups.push({
      aid: String(a.id),
      label: String(a.remark || a.username || a.id),
      usids: items.map(x => x.usid),
      items,
      acctIssue: false,
      acctMsg: ''
    });
  });
  PREVIEW_ALERT_GROUPS = groups;
  PREVIEW_ALERT_UNTIL = Date.now() + 25000;
  ALERT_DISMISS_SIG = '';
  ALERT_POP_SIG = '';
  if (CURRENT_VIEW !== 'console') switchView('console');
  updateAlertPopup();
  toast('已弹出预览提醒，可点击弹窗里的账号条目测试定位');
}

function updateAlertPopup() {
  const pop = document.getElementById('kaAlertPop');
  if (!pop) return;
  const lp = document.getElementById('loginPage');
  const loginVisible = lp && lp.style.display !== 'none';
  if (!APP_DATA || CURRENT_VIEW !== 'console' || loginVisible) {
    pop.style.display = 'none';
    ALERT_POP_SIG = '';
    return;
  }
  let isPreview = false;
  if (PREVIEW_ALERT_GROUPS && Date.now() >= PREVIEW_ALERT_UNTIL) {
    PREVIEW_ALERT_GROUPS = null;
    ALERT_POP_SIG = '';
  }
  let info;
  if (PREVIEW_ALERT_GROUPS) {
    isPreview = true;
    const pv = PREVIEW_ALERT_GROUPS.reduce((s, g) => s + g.items.length, 0);
    info = { groups: PREVIEW_ALERT_GROUPS, totalVms: pv, authCount: 0, sig: 'PREVIEW:' + PREVIEW_ALERT_UNTIL };
  } else {
    info = collectKeepaliveAlerts();
  }
  ACTIVE_POP_GROUPS = info.groups;
  if (!info.groups.length || !info.sig) {
    pop.style.display = 'none';
    ALERT_POP_SIG = '';
    ALERT_DISMISS_SIG = '';
    return;
  }
  if (!isPreview && ALERT_DISMISS_SIG && ALERT_DISMISS_SIG === info.sig) {
    pop.style.display = 'none';
    return;
  }
  if (!isPreview && ALERT_DISMISS_SIG && ALERT_DISMISS_SIG !== info.sig) ALERT_DISMISS_SIG = '';
  if (info.sig !== ALERT_POP_SIG) {
    let html = '<div class="ka-alert-hd" onclick="locateAllKaAlerts()" title="点击定位全部演示/异常设备">';
    if (isPreview) {
      html += '<span>⚠ 异常提醒预览（演示数据 · 非真实故障）</span>';
    } else {
      html += '<span>⚠ 保活异常提醒（' + (info.totalVms ? info.totalVms + ' 台设备' : '') + (info.totalVms && info.authCount ? ' / ' : '') + (info.authCount ? info.authCount + ' 个账号' : '') + '）</span>';
    }
    html += '<button class="ka-alert-close" title="' + (isPreview ? '关闭预览' : '忽略本次提醒（有新异常会重新弹出）') + '" onclick="dismissKaAlert(event)">×</button></div>';
    html += '<div class="ka-alert-body">';
    const showGroups = info.groups.slice(0, 5);
    for (const g of showGroups) {
      html += '<div class="ka-alert-row" onclick="locateKaGroup(\'' + esc(g.aid) + '\')" title="点击展开并定位到该账号下对应的云电脑卡片">';
      html += '<div class="ka-alert-row-top"><b>' + esc(g.label) + '</b>';
      if (g.items.length) html += '<span class="ka-alert-tag">' + (isPreview ? '演示 ' : '异常 ') + g.items.length + ' 台</span>';
      html += '<span class="ka-alert-go">定位 ›</span></div>';
      const lines = [];
      if (g.acctIssue && g.acctMsg) lines.push('账号：' + g.acctMsg);
      for (const it of g.items.slice(0, 2)) lines.push(it.shortName + ' · ' + it.reason);
      if (g.items.length > 2) lines.push('…另有 ' + (g.items.length - 2) + ' 台');
      html += '<div class="ka-alert-sub">' + lines.map(esc).join('<br>') + '</div>';
      html += '</div>';
    }
    if (info.groups.length > showGroups.length) {
      html += '<div class="ka-alert-sub" style="padding:4px 12px;">另有 ' + (info.groups.length - showGroups.length) + ' 个账号…</div>';
    }
    html += '</div>';
    html += '<div class="ka-alert-ft"><button class="ka-alert-btn" onclick="locateAllKaAlerts()">' + (isPreview ? '点击定位全部演示卡片（跳转真实卡片）' : '点击一键定位全部异常云电脑') + '</button><div class="ka-alert-tip">' + (isPreview ? '约 25 秒后自动关闭预览；点任意条目立即定位真实卡片' : '点各账号条目只定位该账号异常；× 暂时忽略本次') + '</div></div>';
    pop.innerHTML = html;
    ALERT_POP_SIG = info.sig;
  }
  pop.style.display = 'block';
  pop.classList.add('alert-flash');
}

function dismissKaAlert(ev) {
  if (ev) ev.stopPropagation();
  if (PREVIEW_ALERT_GROUPS) {
    PREVIEW_ALERT_GROUPS = null;
    PREVIEW_ALERT_UNTIL = 0;
    ALERT_POP_SIG = '';
    const p0 = document.getElementById('kaAlertPop');
    if (p0) p0.style.display = 'none';
    return;
  }
  const info = collectKeepaliveAlerts();
  ALERT_DISMISS_SIG = info.sig;
  ALERT_POP_SIG = '';
  const pop = document.getElementById('kaAlertPop');
  if (pop) pop.style.display = 'none';
}

function locateKaGroup(aid) {
  const groups = (ACTIVE_POP_GROUPS && ACTIVE_POP_GROUPS.length) ? ACTIVE_POP_GROUPS : collectKeepaliveAlerts().groups;
  const g = groups.find(x => String(x.aid) === String(aid));
  if (g) performKaAlertLocate([g]);
}

function locateAllKaAlerts() {
  const groups = (ACTIVE_POP_GROUPS && ACTIVE_POP_GROUPS.length) ? ACTIVE_POP_GROUPS : collectKeepaliveAlerts().groups;
  if (groups.length) performKaAlertLocate(groups);
}

function performKaAlertLocate(groups) {
  const fromPreview = !!PREVIEW_ALERT_GROUPS;
  if (fromPreview) {
    PREVIEW_ALERT_GROUPS = null;
    PREVIEW_ALERT_UNTIL = 0;
    ALERT_POP_SIG = '';
    const pz = document.getElementById('kaAlertPop');
    if (pz) pz.style.display = 'none';
  }
  if (CURRENT_VIEW !== 'console') switchView('console');
  const now = Date.now();
  HIGHLIGHT_VMS = {};
  for (const g of groups) {
    ACCT_COLLAPSED[String(g.aid)] = false;
    delete SPEC_FILTER[g.aid];
    for (const uid of (g.usids || [])) HIGHLIGHT_VMS[String(g.aid) + ':' + String(uid)] = now + 9000;
  }
  HIGHLIGHT_ACCT = { id: String(groups[0].aid), until: now + 9000 };
  saveAcctCollapsed();
  if (APP_DATA) renderConsole();
  setTimeout(() => {
    let firstEl = null;
    for (const g of groups) {
      const acctEl = document.getElementById('acct_card_' + g.aid);
      if (!acctEl) continue;
      const found = [];
      if (g.usids && g.usids.length) {
        const setIds = new Set(g.usids.map(String));
        acctEl.querySelectorAll('.vm-card').forEach(el => {
          if (setIds.has(String(el.getAttribute('data-usid')))) found.push(el);
        });
      }
      if (!firstEl) firstEl = found.length ? found[0] : acctEl;
    }
    if (firstEl) firstEl.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }, 100);
  setTimeout(() => {
    const t = Date.now();
    for (const k of Object.keys(HIGHLIGHT_VMS)) if (HIGHLIGHT_VMS[k] <= t) delete HIGHLIGHT_VMS[k];
    if (APP_DATA && CURRENT_VIEW === 'console') renderConsole();
  }, 9300);
}

function fixAuthAccount(aid) {
  ACCT_COLLAPSED[String(aid)] = false;
  saveAcctCollapsed();
  HIGHLIGHT_ACCT = { id: String(aid), until: Date.now() + 9000 };
  switchView('console');
  if (APP_DATA) renderConsole();
  setTimeout(() => {
    const card = document.getElementById('acct_card_' + aid);
    if (card) card.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }, 80);
}

// ── 推送设置前端逻辑（web15） ──
let PUSH_DRAFT = null;
let PUSH_META = null;
let PUSH_TEST_BUSY = {};
const PUSH_TYPE_OPTS = [
  ['pushplus', 'PushPlus（填 Token 推微信）'],
  ['serverchan', 'Server酱 Turbo（微信）'],
  ['wxwork', '企业微信群机器人'],
  ['dingtalk', '钉钉群机器人'],
  ['feishu', '飞书群机器人'],
  ['bark', 'Bark（iOS 推送）'],
  ['custom', '自定义 Webhook']
];
const PUSH_TYPE_NAMES = Object.fromEntries(PUSH_TYPE_OPTS);

function pushChannelMeta(ch) {
  const t = ch.type;
  const urlHint = {
    pushplus: '接口地址（选填，留空默认官方 https://www.pushplus.plus/send）',
    serverchan: '接口根地址（选填，留空默认 https://sctapi.ftqq.com）',
    wxwork: '企业微信群机器人 Webhook 完整地址（必填）',
    dingtalk: '钉钉群机器人 Webhook 完整地址（必填）',
    feishu: '飞书群机器人 Webhook 完整地址（必填）',
    bark: 'Bark 服务器地址（选填，留空默认 https://api.day.app；也可在 Key 处直接填完整推送链接）',
    custom: '自定义 Webhook 地址（必填，POST JSON 含 title/content/text）'
  }[t] || '接口/Webhook 地址';
  const tokLabel = {
    pushplus: 'PushPlus Token',
    serverchan: 'Server酱 SendKey',
    bark: 'Bark Device Key（或完整推送 URL）'
  }[t] || 'Token';
  const showTok = ['pushplus', 'serverchan', 'bark'].includes(t);
  return { urlHint, tokLabel, showTok, showSecret: t === 'dingtalk' };
}

function onPushFreqUIChange() {
  const fm = document.getElementById('pushFreqMode').value;
  const ivp = document.getElementById('pushIvPreset').value;
  document.getElementById('pushIvPresetWrap').style.display = fm === 'interval' ? '' : 'none';
  document.getElementById('pushIvCustomWrap').style.display = (fm === 'interval' && ivp === 'custom') ? '' : 'none';
  document.getElementById('pushMinEachWrap').style.display = fm === 'each' ? '' : 'none';
  document.getElementById('pushEachWarn').style.display = fm === 'each' ? 'block' : 'none';
  const tl = document.getElementById('pushTimeLimitChk').checked;
  document.getElementById('pushTimeRangeWrap').style.opacity = tl ? '1' : '0.45';
}

function renderPushChannels() {
  const box = document.getElementById('pushChannelsList');
  if (!box) return;
  if (!PUSH_DRAFT) { box.innerHTML = '<div class="muted">配置未加载</div>'; return; }
  const list = PUSH_DRAFT.channels || [];
  if (!list.length) {
    box.innerHTML = '<div class="card muted" style="background:var(--bg);">还没有推送渠道，点击上方「+ 新增推送渠道」，例如选 PushPlus 填入 Token 即可推送到微信。</div>';
    return;
  }
  box.innerHTML = list.map((ch, i) => {
    const m = pushChannelMeta(ch);
    const lr = (PUSH_META && PUSH_META.last_results && PUSH_META.last_results[ch.id]) || null;
    const tokPh = ch.token_set
      ? `已保存 Token（尾号 ${ch.token_tail || '****'}），留空保持不变，填入新值则替换`
      : ('请输入 ' + m.tokLabel);
    const opts = PUSH_TYPE_OPTS.map(([v, n]) => `<option value="${v}" ${ch.type === v ? 'selected' : ''}>${n}</option>`).join('');
    return `<div class="card" style="margin-bottom:10px;background:var(--bg);border:1px solid var(--border);padding:12px 14px;">
      <div class="row spread" style="align-items:center;margin-bottom:8px;">
        <label style="display:flex;align-items:center;gap:6px;font-weight:700;cursor:pointer;">
          <input type="checkbox" ${ch.enabled ? 'checked' : ''} onchange="PUSH_DRAFT.channels[${i}].enabled=this.checked"> 启用渠道 #${i + 1}
        </label>
        <div style="display:flex;gap:8px;">
          <button type="button" class="btn sm" onclick="testPushChannel(${i})" id="pushTestBtn_${i}">测试此渠道</button>
          <button type="button" class="btn sm danger" onclick="removePushChannel(${i})">删除</button>
        </div>
      </div>
      <div class="row" style="flex-wrap:wrap;">
        <label class="fld" style="min-width:220px;flex:1;">渠道类型
          <select onchange="PUSH_DRAFT.channels[${i}].type=this.value;renderPushChannels();">${opts}</select>
        </label>
        <label class="fld" style="min-width:180px;flex:1;">备注名称（方便在推送结果里区分）
          <input type="text" maxlength="40" value="${esc(ch.name || '')}" placeholder="${esc(PUSH_TYPE_NAMES[ch.type] || ch.type)}" oninput="PUSH_DRAFT.channels[${i}].name=this.value">
        </label>
      </div>
      ${m.showTok ? `<label class="fld">Token / Key
        <input type="password" autocomplete="off" value="${esc(ch.token || '')}" placeholder="${esc(tokPh)}" oninput="PUSH_DRAFT.channels[${i}].token=this.value">
      </label>` : ''}
      <label class="fld">${m.urlHint}
        <input type="text" value="${esc(ch.url || '')}" placeholder="${ch.type === 'wxwork' || ch.type === 'dingtalk' || ch.type === 'feishu' || ch.type === 'custom' ? 'https://...' : '选填，留空使用默认官方地址'}" oninput="PUSH_DRAFT.channels[${i}].url=this.value">
      </label>
      ${m.showSecret ? `<label class="fld">钉钉机器人加签 Secret（SEC 开头，机器人未开启加签可留空）
        <input type="password" autocomplete="off" value="${esc(ch.secret || '')}" placeholder="SEC..." oninput="PUSH_DRAFT.channels[${i}].secret=this.value">
      </label>` : ''}
      <div id="pushLastRes_${i}" class="muted" style="font-size:12px;${lr ? 'color:' + (lr.ok ? 'var(--green-t)' : '#dc2626') + ';' : 'display:none;'}">${lr ? ('上次推送结果（' + esc(lr.name || '') + '）：' + (lr.ok ? '✅ 成功' : '❌ 失败') + ' · ' + esc(lr.msg || '')) : ''}</div>
    </div>`;
  }).join('');
}

function updatePushChannelResultDivs() {
  if (!PUSH_DRAFT || !Array.isArray(PUSH_DRAFT.channels)) return;
  PUSH_DRAFT.channels.forEach((ch, i) => {
    const d = document.getElementById('pushLastRes_' + i);
    if (!d) return;
    const lr = (PUSH_META && PUSH_META.last_results && PUSH_META.last_results[ch.id]) || null;
    if (!lr) { d.style.display = 'none'; d.textContent = ''; return; }
    d.style.display = '';
    d.style.color = lr.ok ? 'var(--green-t)' : '#dc2626';
    d.textContent = '上次推送结果（' + (lr.name || '') + '）：' + (lr.ok ? '✅ 成功' : '❌ 失败') + ' · ' + (lr.msg || '');
  });
}

function updatePushMetaLine() {
  const el = document.getElementById('pushMetaLine');
  if (!el || !PUSH_META) return;
  const winTxt = PUSH_META.in_window ? '<b style="color:var(--green-t);">当前处于允许推送时段</b>' : '<b style="color:#d97706;">当前处于免打扰时段（暂停发送，进入允许时段后自动补发汇总）</b>';
  const lastTxt = PUSH_META.last_summary_ts ? new Date(PUSH_META.last_summary_ts * 1000).toLocaleString() : '尚未推送过';
  let nextTxt = '未启用定时汇总';
  if (PUSH_DRAFT && PUSH_DRAFT.enabled && document.getElementById('pushFreqMode').value === 'interval') {
    if (PUSH_META.next_summary_in === 0) nextTxt = '进入允许时段后立即发送';
    else if (typeof PUSH_META.next_summary_in === 'number') nextTxt = `约 ${Math.max(1, Math.ceil(PUSH_META.next_summary_in / 60))} 分钟后`;
  } else if (PUSH_DRAFT && document.getElementById('pushFreqMode').value === 'each') {
    nextTxt = '每次保活后按设定的最小间隔触发';
  }
  el.innerHTML = `${winTxt} ｜ 上次推送：${esc(lastTxt)} ｜ 下次定时推送：${esc(nextTxt)}`;
}

async function refreshPushMetaOnly() {
  if (CURRENT_VIEW !== 'settings') return;
  try {
    const d = await api('/api/settings/push');
    if (d && d.ok) { PUSH_META = d.meta || null; updatePushMetaLine(); updatePushChannelResultDivs(); }
  } catch (e) {}
}

async function loadPushSettings(manual) {
  const box = document.getElementById('pushChannelsList');
  try {
    const d = await api('/api/settings/push');
    if (!d || !d.ok) { toast((d && d.msg) || '读取推送配置失败', 'err'); return; }
    const p = d.push || {};
    PUSH_META = d.meta || null;
    PUSH_DRAFT = {
      enabled: !!p.enabled,
      freq_mode: p.freq_mode || 'interval',
      interval_min: Number(p.interval_min || 30),
      min_each_sec: Number(p.min_each_sec || 300),
      time_limit_enabled: p.time_limit_enabled !== false,
      push_start: p.push_start || '07:00',
      push_end: p.push_end || '23:00',
      push_on_event: p.push_on_event !== false,
      event_bypass_quiet: !!p.event_bypass_quiet,
      channels: Array.isArray(p.channels) ? p.channels : []
    };
    document.getElementById('pushEnabledChk').checked = PUSH_DRAFT.enabled;
    document.getElementById('pushFreqMode').value = PUSH_DRAFT.freq_mode;
    const iv = String(PUSH_DRAFT.interval_min);
    if (['10', '30', '60'].includes(iv)) {
      document.getElementById('pushIvPreset').value = iv;
      document.getElementById('pushIvCustom').value = iv;
    } else {
      document.getElementById('pushIvPreset').value = 'custom';
      document.getElementById('pushIvCustom').value = iv;
    }
    document.getElementById('pushMinEachSec').value = PUSH_DRAFT.min_each_sec;
    document.getElementById('pushTimeLimitChk').checked = PUSH_DRAFT.time_limit_enabled;
    document.getElementById('pushStartTime').value = PUSH_DRAFT.push_start;
    document.getElementById('pushEndTime').value = PUSH_DRAFT.push_end;
    document.getElementById('pushOnEventChk').checked = PUSH_DRAFT.push_on_event;
    document.getElementById('pushEventBypassQuietChk').checked = PUSH_DRAFT.event_bypass_quiet;
    onPushFreqUIChange();
    renderPushChannels();
    updatePushMetaLine();
    if (manual) toast('已重新读取服务端已保存的推送配置', 'ok');
  } catch (e) {
    if (box) box.innerHTML = '<div class="muted" style="color:#dc2626;">加载失败：网络错误</div>';
  }
}

function buildPushBodyFromUI() {
  const fm = document.getElementById('pushFreqMode').value;
  const ivp = document.getElementById('pushIvPreset').value;
  const ivMin = ivp === 'custom' ? Number(document.getElementById('pushIvCustom').value) : Number(ivp);
  return {
    enabled: document.getElementById('pushEnabledChk').checked,
    freq_mode: fm,
    interval_min: ivMin,
    min_each_sec: Number(document.getElementById('pushMinEachSec').value),
    time_limit_enabled: document.getElementById('pushTimeLimitChk').checked,
    push_start: document.getElementById('pushStartTime').value || '07:00',
    push_end: document.getElementById('pushEndTime').value || '23:00',
    push_on_event: document.getElementById('pushOnEventChk').checked,
    event_bypass_quiet: document.getElementById('pushEventBypassQuietChk').checked,
    channels: (PUSH_DRAFT && PUSH_DRAFT.channels) || []
  };
}

function addPushChannel() {
  if (!PUSH_DRAFT) { toast('推送配置尚未加载完成，请稍候', 'warn'); return; }
  PUSH_DRAFT.channels.push({
    id: 'ch' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
    type: 'pushplus',
    name: 'PushPlus 微信',
    enabled: true,
    token: '',
    url: '',
    secret: '',
    token_set: false
  });
  renderPushChannels();
}

function removePushChannel(i) {
  if (!PUSH_DRAFT || !PUSH_DRAFT.channels[i]) return;
  if (!confirm('确定从列表中移除该推送渠道吗？（保存后生效）')) return;
  PUSH_DRAFT.channels.splice(i, 1);
  renderPushChannels();
}

async function savePushSettings() {
  const btn = document.getElementById('pushSaveBtn');
  if (btn) btn.disabled = true;
  try {
    const body = buildPushBodyFromUI();
    const d = await api('/api/settings/push', 'POST', { push: body });
    if (d && d.ok) {
      toast('推送设置已保存', 'ok');
      await loadPushSettings(false);
      return true;
    } else {
      toast('保存失败：' + ((d && d.msg) || '未知错误'), 'err');
      return false;
    }
  } catch (e) {
    toast('保存请求失败：网络错误', 'err');
    return false;
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function testPushChannel(i) {
  if (PUSH_TEST_BUSY[i]) return;
  if (!PUSH_DRAFT || !PUSH_DRAFT.channels[i]) return;
  const ch = Object.assign({}, PUSH_DRAFT.channels[i]);
  if (!ch.url && ['wxwork', 'dingtalk', 'feishu', 'custom'].includes(ch.type)) {
    toast('请先填写该渠道的 Webhook 地址再测试', 'warn'); return;
  }
  if (!ch.token && !ch.token_set && ['pushplus', 'serverchan', 'bark'].includes(ch.type)) {
    toast('请先填写 Token/Key 再测试', 'warn'); return;
  }
  PUSH_TEST_BUSY[i] = true;
  const btn = document.getElementById('pushTestBtn_' + i);
  if (btn) { btn.disabled = true; btn.textContent = '发送中...'; }
  try {
    toast('正在向该渠道发送测试消息，请稍候...', 'ok');
    const d = await api('/api/push/test', 'POST', { channel: ch });
    toast(d.ok ? (d.msg || '测试推送成功，请查看手机/群消息！') : ('测试失败：' + (d.msg || '')), d.ok ? 'ok' : 'err');
    await refreshPushMetaOnly();
  } catch (e) {
    toast('测试请求网络错误', 'err');
  } finally {
    PUSH_TEST_BUSY[i] = false;
    if (btn) { btn.disabled = false; btn.textContent = '测试此渠道'; }
  }
}

async function sendPushNowManual() {
  const okSave = await savePushSettings();
  if (!okSave) return;
  const btn = document.getElementById('pushNowBtn');
  if (btn) { btn.disabled = true; btn.textContent = '推送中...'; }
  try {
    toast('正在生成保活报告并推送...', 'ok');
    const d = await api('/api/push/send_now', 'POST', {});
    toast(d.ok ? '报告已推送，请查收！' : ('推送未完全成功：\n' + (d.msg || '')), d.ok ? 'ok' : 'warn');
    await loadPushSettings(false);
  } catch (e) {
    toast('推送请求失败：网络错误', 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '保存并立即推送一次报告'; }
  }
}
setInterval(refreshPushMetaOnly, 10000);

async function shutdownWebServer() {
  if (!confirm('确定彻底关闭 Web 管理后台吗？\n关闭后会停止本程序所有保活子会话并断开其桌面桥接（不关闭云电脑本身）。\n下次使用需到云电脑双击「启动Web管理.bat」重新启动。')) return;
  const d = await api('/api/server/shutdown', 'POST', {});
  toast(d.msg || 'Web 服务正在关闭');
  setTimeout(() => {
    document.body.innerHTML = '<div style="max-width:480px;margin:80px auto;text-align:center;font-family:sans-serif;"><h2>Web 管理端已关闭</h2><p>保活子会话已一并断开，云电脑本身未关机。</p><p>下次使用请到运行电脑上双击「启动Web管理.bat」。</p></div>';
  }, 1500);
}

// 初始化检查登录态
(async function init() {
  const d = await api('/api/me');
  if (d && d.ok) {
    MUST_CHANGE_PW = !!d.must_change_pw;
    showApp();
    await pollState();
    pollLogs();
    startTimersOnce();
  } else {
    showLoginPage();
  }
})();
</script>
</body>
</html>
"""


# ─────────────────────────────────────────────────────────────────────────────
# 8. 启动入口
# ─────────────────────────────────────────────────────────────────────────────

def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="移动云电脑 Web 远程管理端（复用 2.34.1 协议核心）")
    ap.add_argument("--host", default="0.0.0.0", help="监听地址（默认 0.0.0.0 允许局域网/内网其它设备访问）")
    ap.add_argument("--port", type=int, default=18080, help="Web 服务端口（默认 18080）")
    ap.add_argument("--web-user", default="", help="首次初始化时的管理员账号（默认 admin）")
    ap.add_argument("--web-pass", default="", help="首次初始化时的管理员密码（默认 admin123，之后请在网页修改）")
    ap.add_argument("--no-browser", action="store_true", help="启动时不自动打开本机浏览器")
    ap.add_argument("--no-auto-resume", action="store_true", help="启动时不自动恢复上次保存的账号登录与保活目标")
    ap.add_argument("--tunnel", action="store_true", help="启动后自动开启 Cloudflare 公网 HTTPS 隧道")
    return ap.parse_args()


def main() -> None:
    global CTX
    args = parse_args()
    # pythonw.exe 下 sys.stdout / sys.stderr 为 None，先兜底成 devnull 防止 print/StreamHandler 抛 AttributeError
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass

    install_excepthook()
    fmt = SpecTagFormatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    # 清理重复 handler（进程内多次调用 main 时不重复加）
    for h in list(root.handlers):
        root.removeHandler(h)
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    fh = RotatingFileHandler(LOG_FILE, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8")
    fh.setFormatter(fmt)
    mh = MEM_LOG
    mh.setFormatter(logging.Formatter("%(message)s"))
    root.addHandler(sh)
    root.addHandler(fh)
    root.addHandler(mh)

    log.info("启动移动云电脑 Web 远程管理端 %s（底层协议核心 %s / %s）", WEB_BUILD, core.SCRIPT_BUILD, core.VERSION)

    auth = WebAuth(CONFIG_FILE, args.web_user, args.web_pass)
    store = AccountStore(ACCOUNTS_FILE)
    tunnel = TunnelManager(args.port)

    try:
        httpd = WebServer((args.host, args.port), Handler)
    except OSError as e:
        win_err = getattr(e, "winerror", 0)
        if e.errno in (48, 98) or win_err == 10048:
            # 端口已被占用：若是本程序的旧实例在跑，直接复用并打开浏览器
            try:
                r = requests.get(f"http://127.0.0.1:{args.port}/api/ping", timeout=2)
                if r.status_code == 200 and r.json().get("app") == APP_NAME:
                    url = f"http://127.0.0.1:{args.port}/"
                    log.info("检测到 Web 管理端已经在运行中，无需重复启动，正在为你打开浏览器：%s", url)
                    if not args.no_browser:
                        webbrowser.open(url)
                    sys.exit(0)
            except SystemExit:
                raise
            except Exception:
                pass
            log.error("端口 %d 已被其它程序占用，请换端口启动（例如加参数 --port 18081）", args.port)
            sys.exit(2)
        raise

    CTX = AppContext(auth, store, tunnel, args.port)
    get_push_mgr().start()
    get_log_cleaner().start()
    get_zte_minimizer().start()
    HTTPD_REF["httpd"] = httpd
    cleaned = {"done": False}

    def shutdown_cleanup() -> None:
        if cleaned["done"]:
            return
        cleaned["done"] = True
        tunnel.stop()
        with store.lock:
            rts = list(store.runtimes.values())
        for rt in rts:
            try:
                rt.force_stop()
            except Exception:
                pass

    import atexit
    atexit.register(shutdown_cleanup)

    local_url = f"http://127.0.0.1:{args.port}/"
    if not args.no_auto_resume:
        threading.Timer(0.8, store.auto_resume_all).start()
    if args.tunnel:
        tunnel.start_quick()

    print("=" * 62)
    print(f"  移动云电脑 Web 远程保活管理端  {WEB_BUILD}")
    print("=" * 62)
    print(f"  本机访问地址：{local_url}")
    print(f"  局域网访问地址：http://{lan_ip()}:{args.port}/")
    print(f"  管理员账号：{auth.cfg.get('admin_user')}" + ("   初始密码：admin123（登录后请尽快修改）" if auth.cfg.get("must_change_pw") else ""))
    print("  页面内可一键开启公网 HTTPS 隧道（手机流量远程管理）。")
    print("  按 Ctrl+C 停止 Web 服务（会同时停止本进程拉起的保活子会话，不关闭云电脑）。")
    print("=" * 62, flush=True)

    if not args.no_browser:
        threading.Timer(1.2, lambda: webbrowser.open(local_url)).start()

    # HTTP 服务直接跑在主线程（不再用 daemon 线程 + 空转 join 的脆弱模型）：
    # 远程 /api/server/shutdown 调 httpd.shutdown() 会让 serve_forever 正常返回并进入 finally 清理。
    try:
        httpd.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        log.info("收到 Ctrl+C，正在停止 Web 服务与保活子会话...")
    finally:
        shutdown_cleanup()
        try:
            httpd.server_close()
        except Exception:
            pass


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except SystemExit:
        raise
    except Exception as exc:
        print(f"\nWeb 服务未能启动：{type(exc).__name__}: {exc}", flush=True)
        try:
            logging.getLogger("cmcc_webapp").exception("Web 服务未能启动")
        except Exception:
            pass
        sys.exit(1)
