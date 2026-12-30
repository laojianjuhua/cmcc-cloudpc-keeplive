#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
移动云电脑（SOHO / CMCC-JTYDN）保活脚本 —— 对齐官方客户端 2.34.1（Windows）协议
版本标识: cmcc-keepalive 2.34.1-r4

逆向对齐来源（本地静态解包 CMCC-JTYDN-windows-all-2.34.1.exe）：
  - out/main/index.js     : request / createSign / createEncryptData / rsaEncrypt / 登录与心跳逻辑
  - out/renderer/.../index-BxAymcZn.js : /login/namePwdLogin/v1、/cc/cloudPc/heartbeat/v2 请求字段、状态码表
  - chuanyunAddOn/ccsdk/.../remoteDesktopLib.dll : SC OAuth（client_id / client_secret / source=biz / bizCode）
                                                  与 getConnectInfo v2、getVmReadyStatus v1 接口路径
  - chuanyunAddOn/ccsdk/.../Strategy.ini、jwae.dll : SC 底层为 JWAE/RSXE UDP/TCP 双通道隧道

本脚本实现的真实能力边界（不伪造画面、不伪造在线）：
  1. 100% 对齐 2.34.1 的 HTTP 控制面：
     - 10 个 X-SOHO-* 头部固定顺序 + HMAC-SHA256(APP_SECRET) 签名
     - RSA-1024 NoPadding 117 字节分块左零填充请求体加密
     - /login/encryptKey/v1 + /login/publicKey/v1(type=1) 双公钥分离加密登录
     - 支持图形验证码（code=4121 自动拉取保存图片并提示输入）、Token 失效自动重登
  2. 保活动作（按 spuCode 分支）：
     - 全部分支默认执行：SOHO 平台心跳 /cc/cloudPc/heartbeat/v2（body 仅 userServiceId）
       + 定时 /cc/cloudPc/list/v6 查询真实云电脑状态与剩余时长，方便验证保活是否有效。
     - SC 自研线（sc-）：可选 --sc-prepare 开启官方 SC 开放门户连接准备流程
       OAuth(ext, source=biz, bizCode, Windows client_id)
       -> /sc/open-portal/openapi/terminal/v2/getConnectInfo（失败自动回退 v1）
       -> /sc/open-portal/openapi/terminal/v1/getVmReadyStatus。
       默认关闭，因为 getConnectInfo 在官方代码里会触发开机/连接准备，避免误开机扣时长。
     - ZTE 中兴线（zte-）：可选 --zte-cag 开启 CAG TCP 隧道保持
       getFirmAuth/v1 -> 到 CAG 的 TLS + HTTP CONNECT 隧道（Basic 鉴权，仓库抓包验证过 200 隧道建立）
       -> 非阻塞保活连接并周期性发 SOHO heartbeat/v2。
       默认关闭，因为频繁 getFirmAuth 可能抢占正在其他设备使用的画面会话。

  重要限制说明：
     本脚本不是桌面画面客户端，不会伪造 SPICE 画面帧或键鼠输入。官方判断“无操作自动关机”
     是否重置计时取决于服务端策略：纯控制面心跳对 SC 线（官方 H5/SDK 行为本身就是
     getConnectInfo + getVmReadyStatus + heartbeat）和平台登录态有效；对 ZTE 线，
     官方真实桌面数据面是 UDP/KCP + TLS1.3 + SPICE，若服务端要求画面活跃，建议配合官方客户端在线使用。
     脚本会在日志里持续打印 list/v6 返回的真实 vmStatusShow 和 remainDurationTime，供你实测验证。

依赖：pip install requests cryptography
用法示例见 --help，或直接双击配套的「启动云电脑保活.bat」进入交互模式。
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import platform
import secrets
import select
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def _ensure_dependencies() -> None:
    try:
        import requests  # noqa: F401
        import cryptography  # noqa: F401
    except ImportError:
        if "--install-deps" in sys.argv:
            subprocess.check_call(
                [sys.executable, "-m", "pip", "install", "requests", "cryptography"]
            )
            print("依赖安装完成，请重新运行脚本。")
            sys.exit(0)
        sys.stderr.write(
            "缺少依赖包：requests / cryptography\n"
            "请先执行：python -m pip install requests cryptography\n"
            "或加 --install-deps 参数让脚本自动安装后重试。\n"
        )
        sys.exit(2)


_ensure_dependencies()

import requests
import urllib3
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

# ─────────────────────────────────────────────────────────────────────────────
# 1. 常量：对齐 CMCC-JTYDN 2.34.1 Windows out/main/index.js
# ─────────────────────────────────────────────────────────────────────────────

VERSION = "2.34.1"
VERSION_NUM = "2340100"
RELEASE_NUM = "1"
GIT_NUM = "1cd2b70"
SCRIPT_BUILD = "2.34.1-r6"

# 2.34.1 Windows 客户端内置 AppKey / AppSecret（Mac 版不同，切勿混用 Mac 密钥）
APP_KEY = "b866539514246c187171f759ff409de25149407fcdada3c678a0c39c233cefb1"
APP_SECRET_HEX = "b5630ba3e5e95defd08306b2c1069c8b4b791098d726f107ad747a216f57eaf5"
APP_SECRET = bytes.fromhex(APP_SECRET_HEX)

BASE_URL = "https://soho.komect.com"
OPEN_PORTAL_URL = "https://api.soho.komect.com:1443"

# SC SDK（2.34.1 Windows remoteDesktopLib.dll 提取）
SC_CLIENT_ID = "sc-winvdisdk-efa9v12xwtz5eppr"
SC_CLIENT_SECRET = "lh5r8sw6m9m416nm"
SC_DEFAULT_UA = f"cdpsdk-win-{VERSION}"

# SC SDK 加密 vmId 的 PKCS1v15 公钥（沿用仓库实测 getConnectInfo 返回 00000 的 sdk2，
# 同时支持回退到 api 接口下发的公钥 sdk1 以兼容服务端换钥）
SC_PUBLIC_KEYS = {
    "sdk2": (
        "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDRwADvpa+s20CapaSeDeWAfRKbK5zD91jIUx"
        "NDe/2twuvKdQA+Ln3VWFtL8opVod0ebqQanpVb/uITI56GcoVdSzis2IgqIkVvN+iOPH+on/F"
        "K+6EXYeIZn3MYmVxsmS0IVifVl2EGLeOCRMwjPmy9fHB+gByQtGnxAsknwBKUqQIDAQAB"
    ),
    "sdk1": (
        "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC3Ilc52A5Hkqh3uHtYlgWhWFOu4dWjBTAw"
        "ufggqrJ72UiBW8QSh3N/8BXm6ewtk96aD9FgV3HwRMaWnUhvxd2Q7FkhL8RvyPoqo/EBdsnzP"
        "WKBWGFKlHGj2M6pwR0BSp8b0Qn3TJyWnbtyhxCjevm6jihyVu5h+Imh06MjOF7v/QIDAQAB"
    ),
}

# 2.34.1 createSign 中 HEADER 字典顺序（不可改动，否则 HMAC 签名不匹配）
HEADER_ORDER = (
    "X-SOHO-AppKey",
    "X-SOHO-AppType",
    "X-SOHO-ClientVersion",
    "X-SOHO-DeviceId",
    "X-SOHO-RomVersion",
    "X-SOHO-SohoToken",
    "X-SOHO-Timestamp",
    "X-SOHO-UserId",
    "X-SOHO-Uuid",
    "X-SOHO-VersionNum",
)

URLS = {
    "ENCRYPT_KEY": "/login/encryptKey/v1",
    "LOGIN_PUBKEY": "/login/publicKey/v1",
    "VERIFY_CODE": "/login/verificationCode/v1",
    "NAME_PWD_LOGIN": "/login/namePwdLogin/v1",
    "SUB_PWD_LOGIN": "/login/home/namePwdLogin/v1",
    "LOGOUT": "/login/logout/v1",
    "TOKEN_CHECK": "/token/checkToken/v1",
    "SETTINGS": "/system/settings/v1",
    "LIST_V6": "/cc/cloudPc/list/v6",
    "GET_FIRM_AUTH": "/cc/getFirmAuth/v1",
    "HEART_BEAT": "/cc/cloudPc/heartbeat/v2",
    "INFO_REPORT": "/cc/cloudPc/infoReport/v2",
    "CONNECTABLE_CHECK": "/cc/cloudPc/connectableCheck/v1",
    "PC_LOGOUT": "/cc/cloudPc/logout/v2",
}

CODE_SUCCESS = 2000
CODE_NEED_VERIFY = 4121
CODE_OTHER_LOGIN = 4043                 # 云电脑在其他设备上登录 | 已分配 | 已回收
UNTOKEN_CODES = {4015, 4016, 4017, 4200}
LOCK_SCREEN_CODES = {4039, 4040, 4041, 4042}
VM_CLOSED_CODES = {15, 16, 23}   # 2.34.1 ENUM.VM_STATUS.CLOSED
VM_SLEEP_CODE = 24               # 2.34.1 ENUM.VM_STATUS.SLEEP
VM_RUNNING_CODE = 1              # 2.34.1 ENUM.VM_STATUS.ONE（运行中）
VM_EMPTY_CODES = {0, 2, 5, 8, 9, 12, 13, 14, 17, 18, 27, 28, 29, 30}  # 官方 VM_STATUS.EMPTY（非运行中/待连接/中间态）
CODE_NEED_ACTIVATE = 5121        # CLOUD_COMPUTER_NEED_ACTIVATE：未激活，需要第一次激活
CODE_IN_ACTIVATE = 5120          # CLOUD_COMPUTER_IN_ACTIVATE：云桌面初始化中


def is_vm_running_status(st: Any, show: Any = "") -> bool:
    """只有 vmStatus==1（或明确给出“运行中”）才算运行中；0/EMPTY/关机/休眠都不算。"""
    try:
        if st is not None and int(st) == VM_RUNNING_CODE:
            return True
    except Exception:
        pass
    return str(show or "").strip() == "运行中"
H5_LOGINED_CODE = 4201

SCRIPT_DIR = Path(__file__).resolve().parent
LOG_FILE = SCRIPT_DIR / "cmcc_keepalive.log"

log = logging.getLogger("cmcc_keepalive")


# ─────────────────────────────────────────────────────────────────────────────
# 2. RSA / 编码工具（严格对齐 Node crypto.publicEncrypt RSA_NO_PADDING 实现）
# ─────────────────────────────────────────────────────────────────────────────

def load_public_key_b64(b64_spki: str) -> RSAPublicKey:
    clean = "".join(b64_spki.split()).replace("-----BEGIN PUBLIC KEY-----", "").replace("-----END PUBLIC KEY-----", "")
    pem = (
        "-----BEGIN PUBLIC KEY-----\n"
        + clean
        + "\n-----END PUBLIC KEY-----\n"
    ).encode("ascii")
    key = serialization.load_pem_public_key(pem, backend=default_backend())
    if not isinstance(key, RSAPublicKey):
        raise ValueError("公钥不是 RSA 公钥")
    return key


def rsa_no_padding_block(pub: RSAPublicKey, data: bytes) -> bytes:
    """与 2.34.1 rsaEncrypt / createRsaData 完全一致：
    128 字节块左侧补 0x00 到 128 字节，再执行 RSA_NO_PADDING 公钥运算。
    注意 Node RSA_NO_PADDING 本质为裸模幂运算，左补 0 等价于非负大整数 m < n 求 m^e mod n。
    """
    if len(data) > 117:
        raise ValueError(f"单块明文长度 {len(data)} 超过 RSA-1024 NoPadding 上限 117")
    padded = b"\x00" * (128 - len(data)) + data
    k = pub.key_size // 8
    m_int = int.from_bytes(padded, "big")
    c_int = pow(m_int, pub.public_numbers().e, pub.public_numbers().n)
    return c_int.to_bytes(k, "big")


def rsa_encrypt_password_b64(login_pub: RSAPublicKey, password: str) -> str:
    """登录 password 字段单独加密（/login/publicKey/v1 拿到的公钥）。"""
    return base64.b64encode(rsa_no_padding_block(login_pub, password.encode("utf-8"))).decode("ascii")


def rsa_encrypt_body_b64(body_pub: RSAPublicKey, data_obj: dict) -> str:
    """请求体整体加密（/login/encryptKey/v1 拿到的公钥），117 字节分块。"""
    plain = json.dumps(data_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    chunks = [plain[i : i + 117] for i in range(0, len(plain), 117)]
    out = b"".join(rsa_no_padding_block(body_pub, c) for c in chunks)
    return base64.b64encode(out).decode("ascii")


def sc_encrypt_vm_id_b64url(pub: RSAPublicKey, vm_id: str) -> str:
    """SC getConnectInfo 的 vmId：{rsa} + base64url(RSA_PKCS1v15(vmId)) 去掉末尾 '='。"""
    cipher = pub.encrypt(vm_id.encode("utf-8"), asym_padding.PKCS1v15())
    return "{rsa}" + base64.urlsafe_b64encode(cipher).decode("ascii").rstrip("=")


def redact(text: str) -> str:
    s = str(text)
    for key in ("sohoToken", "vmPassword", "access_token", "refresh_token"):
        for quote in ('"', "'"):
            import re
            s = re.sub(
                rf'({quote}{key}{quote}\s*:\s*{quote})([^"{quote}]+)({quote})',
                lambda m: m.group(1) + m.group(2)[:6] + "***" + m.group(3),
                s,
            )
    return s


# ─────────────────────────────────────────────────────────────────────────────
# 3. SOHO HTTP 客户端（登录 / 签名 / 加密 / 心跳 / 状态）
# ─────────────────────────────────────────────────────────────────────────────

class SohoClient:
    def __init__(
        self,
        username: str = "",
        password: str = "",
        sub_account: bool = False,
        device_id: Optional[str] = None,
        proxy: Optional[str] = None,
        verify_tls: bool = True,
        app_type_override: str = "",
    ) -> None:
        self.username = username
        self.password = password
        self.sub_account = sub_account
        self.app_type_override = app_type_override
        self.session = requests.Session()
        self.session.trust_env = False  # 默认不走系统环境代理，避免被无关代理干扰签名请求
        if proxy:
            self.session.proxies.update({"http": proxy, "https": proxy})
        self.verify_tls = verify_tls
        if not verify_tls:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        # 与 2.34.1 getDeviceInfo 一致的平台字段（Windows|<osRelease>|<model>|0|-1|<serial>|）
        try:
            os_rel = platform.version()  # 形如 10.0.22631
        except Exception:
            os_rel = "10.0"
        self.device_id = device_id or ("WIN-" + secrets.token_hex(8).upper())
        self.rom_version = f"Windows-{os_rel}"
        self.app_type = app_type_override or f"Windows|{os_rel}|PC|0|-1|{self.device_id}|"

        self.soho_token = ""
        self.user_id = ""
        self.user_name = ""
        self.body_pub: Optional[RSAPublicKey] = None
        self.public_key_b64 = ""
        self.cloud_pc_heartbeat_time: Optional[float] = None
        self.last_auth_error: Optional[Tuple[Any, str]] = None
        self.last_list_error: Optional[Tuple[Any, str]] = None
        self._last_no_pw_auth_warn = 0.0

    # ── 基础签名与请求 ──

    def build_sign(self, method: str, sign_path: str, headers: Dict[str, str], body_b64: Optional[str]) -> str:
        arr = [f"{k}={headers[k]}" for k in HEADER_ORDER if headers.get(k)]
        s = f"{method}&{sign_path}&" + "&".join(arr)
        if body_b64:
            s += f"&body={body_b64}"
        return hmac.new(APP_SECRET, s.encode("utf-8"), hashlib.sha256).hexdigest()

    def bootstrap_body_key(self, force: bool = False) -> None:
        if self.body_pub is not None and not force:
            return
        d = self.api_request(URLS["ENCRYPT_KEY"], data=None, _skip_bootstrap=True)
        if d.get("code") != CODE_SUCCESS or not d.get("data"):
            raise RuntimeError(f"获取 body 加密公钥失败: code={d.get('code')} msg={d.get('msg')}")
        self.public_key_b64 = str(d["data"]).strip()
        self.body_pub = load_public_key_b64(self.public_key_b64)

    def get_login_pubkey(self, type_: int = 1) -> RSAPublicKey:
        d = self.api_request(URLS["LOGIN_PUBKEY"], {"type": type_})
        if d.get("code") != CODE_SUCCESS or not d.get("data"):
            raise RuntimeError(f"获取登录公钥失败: code={d.get('code')} msg={d.get('msg')}")
        return load_public_key_b64(str(d["data"]))

    def api_request(
        self,
        path: str,
        data: Optional[dict] = None,
        *,
        mid_path: str = "terminal",
        encrypt: bool = True,
        timeout: float = 25.0,
        _skip_bootstrap: bool = False,
        _relogin_depth: int = 0,
    ) -> dict:
        # mid_path="terminal" -> 实际请求 https://soho.komect.com/terminal{path}
        # 2.34.1 签名用的是 oppUrl（未拼 base_url 与 /terminal 前的原始 path）
        if mid_path == "open-portal":
            full_url = f"{OPEN_PORTAL_URL}{path}"
            sign_path = path
        elif mid_path and mid_path != "terminal":
            full_url = f"https://{mid_path}.soho.komect.com/{mid_path}{path}"
            sign_path = path
        else:
            full_url = f"{BASE_URL}/terminal{path}"
            sign_path = path

        send_payload = None
        body_b64_for_sign: Optional[str] = None
        if data is not None:
            if encrypt and not mid_path.startswith("probe"):
                # 2.34.1 request() 对所有带 data 且非 probe 的接口统一 createEncryptData
                #（包含 /login/publicKey/v1 的 {type: 1}）
                if self.body_pub is None and not _skip_bootstrap:
                    self.bootstrap_body_key()
                if self.body_pub is not None:
                    body_b64_for_sign = rsa_encrypt_body_b64(self.body_pub, data)
                    send_payload = json.dumps({"data": body_b64_for_sign}, separators=(",", ":")).encode("utf-8")
                else:
                    send_payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            else:
                send_payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

        headers = {
            "X-SOHO-AppKey": APP_KEY,
            "X-SOHO-AppType": self.app_type,
            "X-SOHO-ClientVersion": VERSION,
            "X-SOHO-DeviceId": self.device_id,
            "X-SOHO-RomVersion": self.rom_version,
            "X-SOHO-SohoToken": self.soho_token,
            "X-SOHO-Timestamp": str(int(time.time() * 1000)),
            "X-SOHO-UserId": str(self.user_id) if self.user_id else "",
            "X-SOHO-Uuid": f"uuid_{uuid.uuid4().hex.upper()}",
            "X-SOHO-VersionNum": VERSION_NUM,
        }
        sig = self.build_sign("POST", sign_path, headers, body_b64_for_sign)
        http_headers = {k: v for k, v in headers.items() if v != ""}
        http_headers["X-SOHO-Signature"] = sig
        http_headers["Content-Type"] = "application/json"
        http_headers["User-Agent"] = self.user_agent()

        try:
            r = self.session.post(
                full_url, headers=http_headers, data=send_payload, timeout=timeout, verify=self.verify_tls
            )
        except requests.RequestException as e:
            log.warning("网络请求异常 %s: %s", sign_path, e)
            return {"code": -9999, "msg": f"network error: {e}"}

        try:
            resp = r.json()
        except ValueError:
            log.warning("非 JSON 响应 %s HTTP=%s body=%s", sign_path, r.status_code, r.text[:200])
            return {"code": -9998, "msg": f"HTTP {r.status_code}: {r.text[:120]}"}

        if not isinstance(resp, dict):
            return {"code": -9997, "msg": str(resp)[:200]}
        if "msg" not in resp and "message" in resp:
            resp["msg"] = resp["message"]

        # Token 失效自动重登（登录类接口自身除外）
        code = resp.get("code")
        if code == CODE_SUCCESS:
            self.last_auth_error = None
        if code in UNTOKEN_CODES or code == H5_LOGINED_CODE:
            self.last_auth_error = (code, str(resp.get("msg") or ""))
            if self.password and _relogin_depth < 2 and not path.startswith("/login/"):
                log.warning("Token 失效或会话被顶 (code=%s)，尝试重新登录... (第 %d 次)", code, _relogin_depth + 1)
                old_token, old_uid = self.soho_token, self.user_id
                self.soho_token = ""
                self.user_id = ""
                try:
                    self.login()
                except Exception as e:
                    # 重登失败恢复原 token，避免空 token 在后续请求中触发平台 5000 连锁异常
                    self.soho_token, self.user_id = old_token, old_uid
                    log.error("自动重登失败: %s", e)
                    return resp
                return self.api_request(
                    path, data, mid_path=mid_path, encrypt=encrypt, timeout=timeout,
                    _skip_bootstrap=_skip_bootstrap, _relogin_depth=_relogin_depth + 1
                )
            elif not self.password and not path.startswith("/login/"):
                now_t = time.time()
                if now_t - self._last_no_pw_auth_warn >= 300:
                    self._last_no_pw_auth_warn = now_t
                    log.warning("Token 失效或会话被顶 (code=%s msg=%s)，当前账号未保存登录密码（扫码/短信登录），保留原凭证并等待重新登录",
                                code, str(resp.get("msg") or "")[:80])
        return resp

    def user_agent(self) -> str:
        mmdd = time.strftime("%m%d")
        return f"jtydn-Windows-{VERSION}({RELEASE_NUM}.{GIT_NUM}.{mmdd})"

    # ── 登录与验证码 ──

    def get_captcha(self) -> Tuple[str, str, Optional[Path]]:
        d = self.api_request(URLS["VERIFY_CODE"], data=None)
        if d.get("code") != CODE_SUCCESS:
            raise RuntimeError(f"获取验证码失败: code={d.get('code')} msg={d.get('msg')}")
        info = d.get("data") or {}
        vcode = str(info.get("verificationCode") or "")
        random_code = str(info.get("randomCode") or "")
        saved: Optional[Path] = None
        try:
            b64 = vcode
            if vcode.startswith("data:"):
                b64 = vcode.split(",", 1)[1]
            if vcode.startswith("http"):
                img_resp = self.session.get(vcode, timeout=15)
                raw = img_resp.content
            else:
                raw = base64.b64decode(b64)
            saved = SCRIPT_DIR / "login_captcha.png"
            saved.write_bytes(raw)
            log.info("图形验证码已保存到: %s", saved)
            try:
                if os.name == "nt":
                    os.startfile(str(saved))  # type: ignore[attr-defined]
            except Exception:
                pass
        except Exception as e:
            log.warning("解析验证码图片失败（可手工查看接口内容）: %s, 原始值=%s", e, vcode[:120])
        return vcode, random_code, saved

    def login(
        self,
        username: Optional[str] = None,
        password: Optional[str] = None,
        verification_code: str = "",
        random_code: str = "",
        allow_prompt: bool = True,
    ) -> dict:
        un = username if username is not None else self.username
        pw = password if password is not None else self.password
        if not un and allow_prompt:
            un = input("请输入移动云电脑账号（手机号/用户名）: ").strip()
        if not pw and allow_prompt:
            import getpass
            pw = getpass.getpass("请输入密码（输入不回显）: ").strip()
        if not un or not pw:
            raise RuntimeError("缺少账号或密码")
        self.username, self.password = un, pw

        self.bootstrap_body_key()
        attempt = 0
        vc, rc = verification_code, random_code
        while attempt < 5:
            attempt += 1
            login_pub = self.get_login_pubkey(1)
            enc_pwd = rsa_encrypt_password_b64(login_pub, pw)
            path = URLS["SUB_PWD_LOGIN"] if self.sub_account else URLS["NAME_PWD_LOGIN"]
            if self.sub_account:
                body = {
                    "subAccount": un,
                    "password": enc_pwd,
                    "verificationCode": vc,
                    "randomCode": rc,
                }
            else:
                body = {
                    "username": un,
                    "password": enc_pwd,
                    "verificationCode": vc,
                    "randomCode": rc,
                }
            d = self.api_request(path, body)
            code = d.get("code")
            if code == CODE_SUCCESS:
                info = d.get("data") or {}
                self.soho_token = str(info.get("sohoToken") or "")
                self.last_auth_error = None
                self.user_id = str(info.get("userId") or "")
                self.user_name = str(info.get("username") or info.get("phone") or un)
                log.info("登录成功：userId=%s，账号=%s", self.user_id, self.user_name)
                return info

            msg = d.get("msg") or d.get("message") or ""
            log.warning("登录失败 (第 %d 次): code=%s, msg=%s", attempt, code, msg)
            if code == CODE_NEED_VERIFY and allow_prompt and sys.stdin and sys.stdin.isatty():
                _, rc, img_path = self.get_captcha()
                vc = input(f"服务器要求图形验证码，请输入 {img_path} 中的字符: ").strip()
                continue
            break
        raise RuntimeError(f"登录未成功: code={d.get('code')} msg={d.get('msg')}")

    # ── 业务接口 ──

    def system_settings(self) -> dict:
        d = self.api_request(URLS["SETTINGS"], data=None)
        info = d.get("data") or {}
        hb = info.get("cloudPcheartbeatTime")
        if isinstance(hb, (int, float)) and hb > 0:
            self.cloud_pc_heartbeat_time = float(hb)
        return info

    def list_cloud_pcs(self) -> List[dict]:
        self.last_list_error = None
        vms: List[dict] = []
        page = 1
        while page <= 20:
            d = self.api_request(URLS["LIST_V6"], {"pageNum": page})
            if d.get("code") != CODE_SUCCESS:
                self.last_list_error = (d.get("code"), str(d.get("msg") or ""))
                log.warning("获取云电脑列表失败: code=%s msg=%s", d.get("code"), d.get("msg"))
                break
            data = d.get("data") or {}
            items = data.get("list") or []
            if isinstance(items, list):
                vms.extend(items)
            pages = data.get("pages") or data.get("totalPages") or 1
            try:
                if page >= int(pages) or not items:
                    break
            except Exception:
                break
            page += 1
        return vms

    def get_firm_auth(self, user_service_id: Any) -> dict:
        d = self.api_request(URLS["GET_FIRM_AUTH"], {"userServiceId": user_service_id})
        if d.get("code") != CODE_SUCCESS:
            raise RuntimeError(f"getFirmAuth 失败: code={d.get('code')} msg={d.get('msg')}")
        return d.get("data") or {}

    def heartbeat(self, user_service_id: Any) -> dict:
        return self.api_request(URLS["HEART_BEAT"], {"userServiceId": user_service_id})

    def token_check(self) -> dict:
        return self.api_request(URLS["TOKEN_CHECK"], data=None)

    def pc_logout(self, user_service_id: Any) -> dict:
        return self.api_request(URLS["PC_LOGOUT"], {"userServiceId": user_service_id})


# ─────────────────────────────────────────────────────────────────────────────
# 4. SC 自研线开放门户客户端（2.34.1 remoteDesktopLib.dll 对齐）
# ─────────────────────────────────────────────────────────────────────────────

class ScPortalClient:
    def __init__(self, session: requests.Session, verify_tls: bool = True) -> None:
        self.session = session
        self.verify_tls = verify_tls
        self.terminal_sn = "WIN-" + secrets.token_hex(8).upper()
        self.access_token = ""
        self.refresh_token = ""
        self.api_pubkey_b64 = ""
        self.lock = threading.Lock()

    def _headers(self, content_type: str, with_auth: bool = False) -> Dict[str, str]:
        h = {
            "gzs-client-id": SC_CLIENT_ID,
            "gzs-timestamp": str(int(time.time() * 1000)),
            "sc-terminal-sn": self.terminal_sn,
            "sc-network-type": "2",
            "User-Agent": SC_DEFAULT_UA,
            "Content-type": content_type,
        }
        if with_auth and self.access_token:
            h["Authorization"] = f"Bearer {self.access_token}"
        return h

    def _extract_token_payload(self, data: dict) -> dict:
        if not isinstance(data, dict):
            return {}
        inner = data.get("data")
        if isinstance(inner, dict) and inner.get("access_token"):
            return inner
        if data.get("access_token"):
            return data
        return inner if isinstance(inner, dict) else data

    def oauth_ext(self, biz_code: Any, sc_auth_code: str) -> dict:
        with self.lock:
            url = f"{OPEN_PORTAL_URL}/gzs/auth/oauth/token"
            form = {
                "grant_type": "ext",
                "source": "biz",
                "client_id": SC_CLIENT_ID,
                "bizCode": str(biz_code or ""),
                "token": sc_auth_code,
            }
            r = self.session.post(
                url, headers=self._headers("application/x-www-form-urlencoded"), data=form,
                timeout=30, verify=self.verify_tls
            )
            data = r.json()
            payload = self._extract_token_payload(data)
            if not payload.get("access_token"):
                raise RuntimeError(f"SC OAuth 失败: HTTP {r.status_code} {redact(json.dumps(data, ensure_ascii=False))}")
            self.access_token = payload["access_token"]
            self.refresh_token = payload.get("refresh_token") or self.refresh_token
            log.info("SC OAuth token 获取成功（client_id=%s）", SC_CLIENT_ID)
            return payload

    def oauth_refresh_or_reauth(self, biz_code: Any, sc_auth_code: str) -> None:
        with self.lock:
            if not self.refresh_token:
                pass
            else:
                try:
                    form = {
                        "grant_type": "refresh_token",
                        "refresh_token": self.refresh_token,
                        "client_secret": SC_CLIENT_SECRET,
                        "client_id": SC_CLIENT_ID,
                    }
                    r = self.session.post(
                        f"{OPEN_PORTAL_URL}/gzs/auth/oauth/token",
                        headers=self._headers("application/x-www-form-urlencoded"),
                        data=form, timeout=20, verify=self.verify_tls
                    )
                    data = r.json()
                    payload = self._extract_token_payload(data)
                    if payload.get("access_token"):
                        self.access_token = payload["access_token"]
                        self.refresh_token = payload.get("refresh_token") or self.refresh_token
                        log.info("SC OAuth refresh_token 续期成功")
                        return
                    log.warning("SC refresh_token 续期失败，改用 ext 重新获取")
                except Exception as e:
                    log.warning("SC refresh_token 异常，改用 ext 重新获取: %s", e)
        self.oauth_ext(biz_code, sc_auth_code)

    def get_api_pubkey_b64(self) -> str:
        if self.api_pubkey_b64:
            return self.api_pubkey_b64
        for method in ("GET", "POST"):
            try:
                r = self.session.request(
                    method, f"{OPEN_PORTAL_URL}/gzs/auth/oauth/rsa-public-key",
                    headers=self._headers("application/json"), timeout=20, verify=self.verify_tls
                )
                data = r.json()
                cand = data.get("data")
                if isinstance(cand, dict):
                    cand = cand.get("publicKey") or cand.get("public_key") or cand.get("key")
                if cand and "MIG" in str(cand):
                    self.api_pubkey_b64 = str(cand)
                    return self.api_pubkey_b64
            except Exception:
                continue
        return ""

    def get_connect_info(self, encrypted_vm_id: str, key_profile: str) -> Tuple[dict, str]:
        """优先 v2，若接口不存在(404)或返回公钥/参数错误码 90010002 时回退 v1。返回 (响应, 实际版本标识)。"""
        for ver in ("v2", "v1"):
            url = f"{OPEN_PORTAL_URL}/sc/open-portal/openapi/terminal/{ver}/getConnectInfo"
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
            log.warning("getConnectInfo(%s, key=%s) 返回 code=%s msg=%s", ver, key_profile, code, data.get("msg"))
            # 90010002 是仓库实测的 vmId 解密/参数错误码，换 v1 再试一次
            continue
        return data, "failed"

    def get_vm_ready_status(self, encrypted_vm_id: str, trace_id: str) -> dict:
        url = f"{OPEN_PORTAL_URL}/sc/open-portal/openapi/terminal/v1/getVmReadyStatus"
        r = self.session.post(
            url,
            headers=self._headers("application/json", with_auth=True),
            data=json.dumps({"vmId": encrypted_vm_id, "traceId": trace_id}, separators=(",", ":")),
            timeout=30, verify=self.verify_tls
        )
        return r.json()

    def prepare_once(self, soho: SohoClient, vm: dict) -> dict:
        """对齐官方 SC SDK：getFirmAuth -> OAuth(ext) -> RSA(vmId) -> getConnectInfo -> getVmReadyStatus"""
        usid = vm.get("userServiceId")
        auth = soho.get_firm_auth(usid)
        sc_auth_code = str(auth.get("scAuthCode") or "")
        vm_id = str(auth.get("vmId") or vm.get("vmId") or "")
        biz_code = auth.get("bizCode") or vm.get("bizCode") or ""
        if not sc_auth_code or not vm_id:
            raise RuntimeError(f"getFirmAuth 缺少 scAuthCode 或 vmId（字段名: {list(auth.keys())}）")

        self.oauth_ext(biz_code, sc_auth_code)
        # 优先尝试 sdk2 公钥；遇到解密错误码自动换 api 接口公钥再试
        profiles: List[Tuple[str, RSAPublicKey]] = []
        default_key = load_public_key_b64(SC_PUBLIC_KEYS["sdk2"])
        api_b64 = self.get_api_pubkey_b64()
        api_key = load_public_key_b64(api_b64) if api_b64 else None
        # Windows 版若服务端公钥就是 API 下发的 sdk1，则两个都试
        profiles.append(("sdk2", default_key))
        if api_key:
            # 如果 api_key 与 sdk2 相同就不重复
            if api_key.public_numbers().n != default_key.public_numbers().n:
                profiles.append(("api", api_key))
        profiles.append(("sdk1", load_public_key_b64(SC_PUBLIC_KEYS["sdk1"])))

        last_res: dict = {}
        used_tag = ""
        for name, pub in profiles:
            enc_vm_id = sc_encrypt_vm_id_b64url(pub, vm_id)
            res, tag = self.get_connect_info(enc_vm_id, name)
            last_res, used_tag = res, tag
            if tag != "failed":
                # 找到 traceId
                inner = res.get("data") if isinstance(res.get("data"), dict) else res
                trace_id = str((inner or {}).get("traceId") or res.get("traceId") or "")
                ready_res = None
                if trace_id:
                    enc2 = sc_encrypt_vm_id_b64url(pub, vm_id)
                    try:
                        ready_res = self.get_vm_ready_status(enc2, trace_id)
                    except Exception as e:
                        log.warning("SC getVmReadyStatus 异常: %s", e)
                scg_tcp = (inner or {}).get("scgTcpPort") or (inner or {}).get("scgPort")
                scg_udp = (inner or {}).get("scgUdpPort")
                return {"ok": True, "profile": used_tag, "traceId": trace_id,
                        "scgTcpPort": scg_tcp, "scgUdpPort": scg_udp, "ready": ready_res}
        return {"ok": False, "profile": used_tag, "last": redact(json.dumps(last_res, ensure_ascii=False))}


# ─────────────────────────────────────────────────────────────────────────────
# 5. ZTE CAG 隧道（TLS + HTTP CONNECT + Basic Auth，来自抓包验证的实现）
# ─────────────────────────────────────────────────────────────────────────────

def cag_tunnel_open(
    *, cag_ip: str, cag_port: int, vmc_ip: str, vmc_port: int,
    vm_user: str, vm_pwd: str, timeout: float = 15.0
) -> socket.socket:
    """按 2.34.1 libcag.dll 中 create_http_tunnel_proxy 的格式建立 HTTP CONNECT 隧道。
    2.34.1 libcag.dll 使用裸 TCP 明文 HTTP（非 TLS 包装），期望收到 200 Connection established；
    部分现网 CAG2.0 网关同时兼容 TLS，故明文握手失败时才回退尝试 TLS。
    """
    b64 = base64.b64encode(f"{vm_user}:{vm_pwd}".encode("utf-8")).decode("ascii")
    req = (
        f"CONNECT {vmc_ip}:{vmc_port} HTTP/1.1\r\n"
        f"Host: {vmc_ip}:{vmc_port}\r\n"
        f"Proxy-Connection: keep-alive\r\n"
        f"Proxy-Authorization: Basic {b64}\r\n\r\n"
    ).encode("ascii")

    last_err: Exception = RuntimeError("未尝试连接")
    for use_tls in (False, True):
        raw: Optional[socket.socket] = None
        sock: Optional[socket.socket] = None
        try:
            raw = socket.create_connection((cag_ip, int(cag_port)), timeout=timeout)
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            raw.settimeout(timeout)
            if use_tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                try:
                    ctx.set_alpn_protocols(["http/1.1"])
                    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
                except ssl.SSLError:
                    pass
                sock = ctx.wrap_socket(raw, server_hostname=cag_ip)
            else:
                sock = raw
            sock.sendall(req)
            resp = b""
            deadline = time.time() + timeout
            while b"\r\n\r\n" not in resp:
                if time.time() > deadline:
                    raise TimeoutError(f"CAG CONNECT 响应超时: {resp[:120]!r}")
                chunk = sock.recv(4096)
                if not chunk:
                    raise ConnectionError(f"CAG 在响应前关闭连接: {resp[:120]!r}")
                resp += chunk
            head = resp.split(b"\r\n", 1)[0]
            log.debug("CAG CONNECT (tls=%s) 响应首行: %s", use_tls, head.decode(errors="replace"))
            if b" 200" in head:
                sock.setblocking(False)
                return sock
            # 非 200：保留服务端首行（如 HTTP/1.1 404 Unknown, Proxy-agent: CAG2.0）
            srv_agent = ""
            for line in resp.split(b"\r\n")[1:]:
                if line.lower().startswith(b"proxy-agent:"):
                    srv_agent = line.decode(errors="replace").strip()
            sock.close()
            raise RuntimeError(f"{head.decode(errors='replace')}" + (f" [{srv_agent}]" if srv_agent else ""))
        except RuntimeError as e:
            last_err = e
            break  # 收到明确 HTTP 非 200 拒绝时不再重试 TLS（已验证两种模式响应一致）
        except Exception as e:
            last_err = e
            if sock is not None:
                try: sock.close()
                except Exception: pass
            continue
    raise RuntimeError(str(last_err))


# ─────────────────────────────────────────────────────────────────────────────
# 6. 保活调度器
# ─────────────────────────────────────────────────────────────────────────────

def vm_label(vm: dict) -> str:
    parts = [str(vm.get("vmName") or vm.get("userServiceName") or "未命名"),
             f"userServiceId={vm.get('userServiceId')}"]
    if vm.get("vmId"):
        parts.append(f"vmId={vm['vmId']}")
    if vm.get("spuCode"):
        parts.append(f"spuCode={vm['spuCode']}")
    return f"{parts[0]}（" + ", ".join(parts[1:]) + "）"


def vm_status_desc(vm: dict) -> str:
    parts = []
    if vm.get("vmStatusShow") is not None:
        parts.append(f"状态={vm['vmStatusShow']}")
    elif vm.get("vmStatus") is not None:
        parts.append(f"vmStatus={vm['vmStatus']}")
    if vm.get("remainDurationTime") is not None:
        parts.append(f"剩余时长={vm['remainDurationTime']}")
    if vm.get("shutDownInterval") is not None:
        parts.append(f"shutDownInterval={vm['shutDownInterval']}")
    return "，".join(parts) or "无状态字段"


# ── ZTE 官方原生 SDK 桥接（开机 + 真实桌面会话保活） ─────────────────────────
# 为什么需要它：实测 2.34.1 对已关机中兴月包单独调 getFirmAuth/v1 虽返回 2000，
# 但机器保持 vmStatus=23 不开机；官方客户端真正触发开机的是紧接着执行的
# zteWorker.connect(...) -> chuanyunsdk.node -> vdconn.dll 的 connectDesktop。
# 这里用官方 CMCC-JTYDN.exe 自带的 ELECTRON_RUN_AS_NODE 环境加载 chuanyunsdk.node，
# 与官方客户端 ABI、位数、SDK 内置心跳完全同源。密码只经环境变量与 stdin 传递，不落盘。

ZTE_BRIDGE_JS = r'''
const readline = require('readline');
const cfg = JSON.parse(process.env.CMCC_ZTE_JSON || '{}');
function emit(obj) {
  process.stdout.write('[ZTE-JSON] ' + JSON.stringify(obj) + '\n');
}
let addon = null;
let curVmId = '';
try {
  process.chdir(cfg.clientDir);
  addon = require(cfg.addonPath);
  addon.notifyEvent((command, vmID, iCode, msg) => {
    const m = (msg === undefined || msg === null) ? '' : String(msg);
    emit({
      ev: 'notify',
      command: command ? String(command) : '',
      vmID: vmID ? String(vmID) : '',
      iCode: (iCode === undefined || iCode === null) ? '' : String(iCode),
      msg: m.slice(0, 300)
    });
  });
  emit({ ev: 'ready' });
} catch (e) {
  emit({ ev: 'fatal', msg: String((e && e.stack) || e) });
  process.exit(2);
}
const rl = readline.createInterface({ input: process.stdin });
rl.on('line', (line) => {
  if (!line || !line.trim()) return;
  let msg;
  try { msg = JSON.parse(line); } catch (e) { return; }
  const act = msg.action || '';
  if (act === 'connect') {
    const a = msg.auth || {};
    curVmId = String(a.vmId || '');
    try {
      emit({ ev: 'dispatch', action: 'connect' });
      addon.runSimpleAsyncWorker('connect',
        a.vmUserName, a.vmPassword, a.vmId,
        a.vmcIp, Number(a.vmcPort), a.cagIp, Number(a.cagPort),
        a.cagIpv6 || '', Number(a.cagPort),
        () => { emit({ ev: 'cb', action: 'connect' }); });
    } catch (e) {
      emit({ ev: 'fatal', msg: 'dispatch connect err: ' + String(e) });
    }
  } else if (act === 'disconnect') {
    const vid = msg.vmId || curVmId;
    try {
      emit({ ev: 'dispatch', action: 'disconnect' });
      addon.runSimpleAsyncWorker('disconnect', vid, () => { emit({ ev: 'cb', action: 'disconnect' }); });
    } catch (e) {}
  } else if (act === 'exit') {
    emit({ ev: 'bye' });
    process.exit(0);
  }
});
'''


def find_zte_sdk_paths(client_exe_arg: str = "") -> Tuple[Path, Path, Path]:
    """定位官方 CMCC-JTYDN.exe、chuanyunsdk.node 与 ZTE client 目录（含 vdconn.dll）。"""
    exe_candidates: List[Path] = []
    if client_exe_arg:
        exe_candidates.append(Path(client_exe_arg))

    # 1) 从正在运行的官方进程路径获取（即使官方窗口开在其他盘也能找到）
    try:
        ps = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "(Get-Process -Name 'CMCC-JTYDN' -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Path)"],
            capture_output=True, text=True, timeout=8,
        )
        p_txt = (ps.stdout or "").strip()
        if p_txt:
            exe_candidates.append(Path(p_txt.splitlines()[0].strip()))
    except Exception:
        pass

    # 2) 常见安装路径
    pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    local_prog = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs")
    for root in (
        os.path.join(pf86, "cmccchuanyun", "chuanyun-vdi-client"),
        os.path.join(pf, "cmccchuanyun", "chuanyun-vdi-client"),
        os.path.join(local_prog, "chuanyun-vdi-client"),
        os.path.join(local_prog, "cmccchuanyun", "chuanyun-vdi-client"),
    ):
        exe_candidates.append(Path(root) / "CMCC-JTYDN.exe")

    # 3) 注册表卸载项
    try:
        import winreg  # type: ignore
        for hive, sub in (
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        ):
            try:
                with winreg.OpenKey(hive, sub) as k:
                    for i in range(winreg.QueryInfoKey(k)[0]):
                        try:
                            with winreg.OpenKey(k, winreg.EnumKey(k, i)) as sk:
                                vals = {}
                                for j in range(winreg.QueryInfoKey(sk)[1]):
                                    vn, vv, _ = winreg.EnumValue(sk, j)
                                    vals[vn] = str(vv)
                                label = vals.get("DisplayName", "") + vals.get("InstallLocation", "")
                                if "CMCC-JTYDN" in label or "chuanyun-vdi-client" in label or "cmccchuanyun" in label:
                                    icon = vals.get("DisplayIcon", "").strip('"')
                                    iloc = vals.get("InstallLocation", "").strip('"')
                                    if icon and icon.lower().endswith(".exe"):
                                        exe_candidates.append(Path(icon))
                                    if iloc:
                                        exe_candidates.append(Path(iloc) / "CMCC-JTYDN.exe")
                        except OSError:
                            continue
            except OSError:
                continue
    except ImportError:
        pass

    for exe in exe_candidates:
        try:
            if not exe.is_file():
                continue
        except OSError:
            continue
        res = exe.resolve().parent / "resources"
        pkg = res / "app.asar.unpacked" / "node_modules" / "chuanyunAddOn-zte"
        addon = pkg / "build" / "Release" / "chuanyunsdk.node"
        client_dir = pkg / "ccsdk" / "windows" / "bin" / "client"
        if addon.is_file() and (client_dir / "vdconn.dll").is_file():
            return exe.resolve(), addon.resolve(), client_dir.resolve()
    raise RuntimeError(
        "未找到官方客户端的中兴原生 SDK（需要已安装 CMCC-JTYDN 2.34.1）。"
        "可用 --client-exe 指定官方 CMCC-JTYDN.exe 的完整路径。"
    )


class ZteSdkSession:
    """单台中兴云电脑的官方 SDK 会话守护（每目标一个独立桥接子进程）。"""

    def __init__(self, soho: SohoClient, vm: dict, sdk_paths: Tuple[Path, Path, Path],
                 bridge_js: Path, args: argparse.Namespace) -> None:
        self.soho = soho
        self.vm = vm
        self.usid = vm.get("userServiceId")
        self.exe_path, self.addon_path, self.client_dir = sdk_paths
        self.bridge_js = bridge_js
        self.args = args
        self.stop_event = threading.Event()
        self.connected = False
        self.blocked_reason = ""
        self.last_i_code = ""
        self.last_msg = ""
        self.cur_vm_id = ""
        self.ready_event = threading.Event()
        self.fail_event = threading.Event()
        self.proc: Optional[subprocess.Popen] = None
        self._stdin_lock = threading.Lock()
        self._secret_values: List[str] = []

    def _redact(self, text: str) -> str:
        for s in self._secret_values:
            if s:
                text = text.replace(s, "<redacted>")
        return text

    def _send_cmd(self, obj: dict) -> bool:
        with self._stdin_lock:
            p = self.proc
            if p is None or p.stdin is None or p.poll() is not None:
                return False
            try:
                p.stdin.write((json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))
                p.stdin.flush()
                return True
            except Exception:
                return False

    def _reader_loop(self) -> None:
        p = self.proc
        if p is None or p.stdout is None:
            return
        try:
            for raw in iter(lambda: p.stdout.readline(), b""):
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").strip()
                if not line.startswith("[ZTE-JSON] "):
                    # C++ 原生层会向 stdout 直接打印包含密码的调试行，绝不写入日志
                    continue
                try:
                    ev = json.loads(line[len("[ZTE-JSON] "):])
                except ValueError:
                    continue
                kind = ev.get("ev")
                if kind == "ready":
                    self.ready_event.set()
                elif kind == "fatal":
                    msg = self._redact(str(ev.get("msg") or ""))
                    log.warning("[SDK桥接异常 usid=%s] %s", self.usid, msg[:200])
                    self.fail_event.set()
                elif kind == "notify":
                    icode = str(ev.get("iCode") or "")
                    msg = self._redact(str(ev.get("msg") or ""))
                    cmd_name = str(ev.get("command") or "")
                    self.last_i_code, self.last_msg = icode, msg
                    is_progress = "connectting" in msg.lower()
                    if icode == "0" and not is_progress and cmd_name != "disconnect":
                        self.connected = True
                        self.fail_event.clear()
                        log.info("[SDK会话已建立 %s] 官方中兴连接成功（iCode=0）！桌面已由官方组件拉起保活，"
                                 "桌面窗口可最小化但请勿直接关掉。msg=%s", self.usid, msg[:120])
                    elif icode == "0" and is_progress:
                        log.info("[SDK连接进度 %s] %s", self.usid, msg[:120])
                    else:
                        was_connected = self.connected
                        self.connected = False
                        self.fail_event.set()
                        if was_connected:
                            log.warning("[SDK会话断开 %s] command=%s iCode=%s msg=%s",
                                        self.usid, cmd_name, icode, msg)
                        else:
                            log.warning("[SDK连接未成功 %s] iCode=%s msg=%s", self.usid, icode, msg)
        except Exception:
            pass

    def _kill_bridge(self, graceful: bool = True) -> None:
        p = self.proc
        if p is None:
            return
        if graceful and p.poll() is None:
            self._send_cmd({"action": "disconnect", "vmId": self.cur_vm_id})
            deadline = time.time() + 6.0
            while time.time() < deadline and p.poll() is None:
                if self.fail_event.is_set() and not self.connected:
                    break
                time.sleep(0.3)
            if p.poll() is None:
                self._send_cmd({"action": "exit"})
            time.sleep(0.8)
        if p.poll() is None:
            try:
                p.terminate()
                p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        self.proc = None

    def run(self) -> None:
        base_backoff = max(10.0, float(getattr(self.args, "sdk_reconnect_interval", 30.0)))
        backoff = base_backoff
        while not self.stop_event.is_set():
            if self.blocked_reason:
                return
            try:
                d = self.soho.api_request(URLS["GET_FIRM_AUTH"], {"userServiceId": self.usid})
                code = d.get("code")
                if code != CODE_SUCCESS:
                    msg = d.get("msg") or ""
                    log.warning("[SDK取凭证失败 %s] code=%s msg=%s", self.usid, code, msg)
                    if code == CODE_OTHER_LOGIN and not self.args.no_pause_on_other_login:
                        self.blocked_reason = f"云电脑被其他设备占用 (code=4043: {msg})"
                        log.error("[SDK停止 %s] %s", self.usid, self.blocked_reason)
                        return
                    self.stop_event.wait(backoff)
                    backoff = min(300.0, backoff * 1.5)
                    continue
                auth = d.get("data") or {}
            except Exception as e:
                log.warning("[SDK取凭证异常 %s] %s", self.usid, e)
                self.stop_event.wait(backoff)
                backoff = min(300.0, backoff * 1.5)
                continue

            for k in ("vmPassword", "vmUserName", "scAuthCode"):
                if auth.get(k):
                    self._secret_values.append(str(auth[k]))
            self.cur_vm_id = str(auth.get("vmId") or "")
            self.connected = False
            self.ready_event.clear()
            self.fail_event.clear()
            self.last_i_code = ""
            self.last_msg = ""

            env = dict(os.environ)
            env["ELECTRON_RUN_AS_NODE"] = "1"
            env["PYTHONIOENCODING"] = "utf-8"
            env["CMCC_ZTE_JSON"] = json.dumps({
                "clientDir": str(self.client_dir),
                "addonPath": str(self.addon_path),
            }, separators=(",", ":"))

            log.info("[SDK启动连接 %s] 调用官方中兴组件尝试开机/连接（vmId=%s）...",
                     self.usid, self.cur_vm_id or "?")
            try:
                self.proc = subprocess.Popen(
                    [str(self.exe_path), str(self.bridge_js)],
                    env=env,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except Exception as e:
                log.error("[SDK启动失败 %s] 无法拉起官方桥接进程: %s", self.usid, e)
                self.stop_event.wait(backoff)
                continue

            threading.Thread(target=self._reader_loop, daemon=True,
                             name=f"zte-bridge-rd-{self.usid}").start()

            if not self.ready_event.wait(timeout=25):
                log.warning("[SDK桥接超时 %s] 25 秒未收到 ready，重启桥接进程", self.usid)
                self._kill_bridge(graceful=False)
                self.stop_event.wait(backoff)
                continue

            self._send_cmd({
                "action": "connect",
                "auth": {
                    "vmUserName": str(auth.get("vmUserName") or ""),
                    "vmPassword": str(auth.get("vmPassword") or ""),
                    "vmId": self.cur_vm_id,
                    "vmcIp": str(auth.get("vmcIp") or ""),
                    "vmcPort": int(auth.get("vmcPort") or 0),
                    "cagIp": str(auth.get("cagIp") or ""),
                    "cagPort": int(auth.get("cagPort") or 0),
                    "cagIpv6": str(auth.get("cagIpv6") or ""),
                },
            })

            # 官方提示“开机中，大约需要1分钟”，这里给最多 120 秒等连接结果
            deadline = time.time() + 120.0
            while time.time() < deadline and not self.stop_event.is_set():
                if self.connected:
                    break
                if self.fail_event.is_set():
                    break
                if self.proc is not None and self.proc.poll() is not None:
                    self.fail_event.set()
                    break
                time.sleep(0.5)

            if self.connected and not self.stop_event.is_set():
                backoff = base_backoff
                log.info("[SDK保活中 %s] 官方桌面会话保持中（桥接进程 PID=%s）",
                         self.usid, self.proc.pid if self.proc else "?")
                while (not self.stop_event.is_set() and self.connected
                       and self.proc is not None and self.proc.poll() is None):
                    self.stop_event.wait(3.0)
                self._kill_bridge(graceful=self.stop_event.is_set())
                if self.stop_event.is_set():
                    break
                log.warning("[SDK保活中断 %s] 连接断开（last iCode=%s msg=%s），%d 秒后重新取凭证重连",
                            self.usid, self.last_i_code, self.last_msg, int(backoff))
                self.stop_event.wait(backoff)
            else:
                icode, msg = self.last_i_code, self.last_msg
                self._kill_bridge(graceful=False)
                # 永久/状态性拒绝，不做无意义死循环重试
                if ("已被禁用" in msg or "7000079" in icode or "7000079" in msg
                        or "未激活" in msg or "5121" in str(icode)):
                    self.blocked_reason = f"平台/管理员拒绝开机连接（iCode={icode}, msg={msg}）"
                    log.error("[SDK放弃重试 %s] %s", self.usid, self.blocked_reason)
                    return
                if self.stop_event.is_set():
                    break
                log.warning("[SDK本轮未连上 %s] iCode=%s msg=%s；%d 秒后重试",
                            self.usid, icode or "超时", msg[:120], int(backoff))
                self.stop_event.wait(backoff)
                backoff = min(300.0, backoff * 1.5)

        self._kill_bridge(graceful=True)


class ScHttpKeepaliveSession:
    """川云 SC 线（sc-cloud-pc 等）纯 HTTP 开机 + 保活（基于官方开放门户 getConnectInfo）。

    已实测：对 vmStatus=16 已关机、以及 vmStatus=0（新订购尚未首次连接/初始态，属官方 VM_STATUS.EMPTY）
    的 SC 月包执行 prepare_once() 后 10 秒内变为 vmStatus=1 运行中，
    全程不弹桌面窗口、不占本机 10800 转发端口，不与官方已连接的桌面冲突。
    若 getFirmAuth 返回 5121（从未激活的新机），按官方 /cc/getDesktop/v1 + /cc/activate/v1 默认桌面类型自动激活。
    """

    def __init__(self, soho: SohoClient, vm: dict, stop_event: threading.Event,
                 args: argparse.Namespace) -> None:
        self.soho = soho
        self.vm = vm
        self.usid = vm.get("userServiceId")
        self.stop_event = stop_event
        self.args = args
        self.sp = ScPortalClient(soho.session, verify_tls=soho.verify_tls)
        self.sp.terminal_sn = soho.device_id
        self.status_text = "待启动"
        self.opened_once = False

    def _find_status(self) -> Tuple[Any, str]:
        try:
            for v in self.soho.list_cloud_pcs():
                if v.get("userServiceId") == self.usid:
                    return v.get("vmStatus"), str(v.get("vmStatusShow") or "")
        except Exception as e:
            log.warning("[SC状态查询异常 %s] %s", self.usid, e)
        return None, ""

    def _prepare_vm(self) -> dict:
        """调用 getConnectInfo 拉起 SC 云电脑；兼容 5121 未激活首次初始化与 5120 初始化中重试。"""
        try:
            return self.sp.prepare_once(self.soho, self.vm)
        except Exception as e:
            s = str(e)
            if str(CODE_NEED_ACTIVATE) in s and ("getFirmAuth" in s or "code=" in s):
                log.info("[SC首次激活 %s] 检测到机器尚未首次激活(5121)，查询可选桌面类型并自动激活...", self.usid)
                self.status_text = "机器未首次激活，正在自动选择默认桌面类型激活..."
                gd = self.soho.api_request("/cc/getDesktop/v1", {"userServiceId": self.usid})
                if gd.get("code") != CODE_SUCCESS:
                    return {"ok": False, "last": f"查询桌面类型失败: code={gd.get('code')} {gd.get('msg')}"}
                items = gd.get("data") or []
                if not isinstance(items, list) or not items:
                    return {"ok": False, "last": "平台可选桌面类型列表为空，请在官方客户端手动选择激活一次"}
                dt = items[0].get("desktopType")
                act = self.soho.api_request("/cc/activate/v1", {"userServiceId": self.usid, "desktopType": dt})
                if act.get("code") != CODE_SUCCESS:
                    return {"ok": False, "last": f"桌面激活失败: code={act.get('code')} {act.get('msg')}"}
                log.info("[SC首次激活 %s] 桌面类型 %s 激活请求已提交，等待平台初始化（5120 阶段自动重试）...", self.usid, dt)
                self.stop_event.wait(5.0)
                for attempt in range(40):
                    if self.stop_event.is_set():
                        return {"ok": False, "last": "已停止"}
                    try:
                        return self.sp.prepare_once(self.soho, self.vm)
                    except Exception as e2:
                        if "code=5120" in str(e2):
                            self.status_text = f"首次激活初始化中（已等待约 {(attempt + 1) * 3} 秒）..."
                            self.stop_event.wait(3.0)
                            continue
                        raise
                return {"ok": False, "last": "首次激活初始化等待超时，稍后自动重试"}
            raise

    def run(self) -> None:
        refresh_interval = float(getattr(self.args, "sc_refresh_interval", 600.0))
        next_refresh = 0.0
        fail_backoff = 20.0

        while not self.stop_event.is_set():
            st, st_show = self._find_status()
            running = is_vm_running_status(st, st_show)

            if not running:
                shown_label = st_show or ("未启动" if st == 0 else (st if st is not None else "查询中"))
                self.status_text = f"检测到当前为「{shown_label}」，正在尝试开机拉起..."
                log.info("[SC开机尝试 %s] 当前状态=%s(%s)，调用官方 SC 开放门户 getConnectInfo 拉起...",
                         self.usid, shown_label, st)
                ok = False
                err_note = ""
                try:
                    res = self._prepare_vm()
                    ok = bool(res.get("ok"))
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
                    # 最多等 120 秒确认 vmStatus 严格变为 1（运行中），避免把 vmStatus=0 误判为成功
                    deadline = time.time() + 120.0
                    became_running = False
                    while time.time() < deadline and not self.stop_event.is_set():
                        self.stop_event.wait(6.0)
                        st_now, st_now_show = self._find_status()
                        if is_vm_running_status(st_now, st_now_show):
                            became_running = True
                            log.info("[SC开机成功 %s] vmStatus=%s（%s）——已进入运行中！纯 HTTP 保活继续运行。",
                                     self.usid, st_now, st_now_show or "运行中")
                            self.opened_once = True
                            next_refresh = time.time() + max(120.0, refresh_interval) if refresh_interval > 0 else 0.0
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
                    # 若为账号互踢/他端占用则停试，避免顶号
                    if "4043" in err_note or "其他设备" in err_note or "已被禁用" in err_note:
                        self.status_text = f"平台拒绝开机，已停止重试：{err_note}"
                        log.error("[SC停止 %s] %s", self.usid, self.status_text)
                        return
                    self.stop_event.wait(fail_backoff)
                    fail_backoff = min(300.0, fail_backoff * 1.5)
                    continue

            # 已确认处于运行中（vmStatus==1）
            self.status_text = f"运行中（vmStatus={st}，纯 HTTP 保活中）"
            if next_refresh and time.time() >= next_refresh:
                try:
                    res = self.sp.prepare_once(self.soho, self.vm)
                    if res.get("ok"):
                        log.info("[SC保活刷新 %s] getConnectInfo 刷新连接参数正常（traceId=%s）",
                                 self.usid, res.get("traceId"))
                    else:
                        log.warning("[SC保活刷新 %s] 刷新返回异常：%s", self.usid, str(res.get("last"))[:150])
                except Exception as e:
                    log.warning("[SC保活刷新异常 %s] %s", self.usid, e)
                next_refresh = time.time() + max(120.0, refresh_interval) if refresh_interval > 0 else 0.0
            self.stop_event.wait(20.0)


class KeepAliveRunner:
    def __init__(self, soho: SohoClient, args: argparse.Namespace) -> None:
        self.soho = soho
        self.args = args
        self.stop_event = threading.Event()
        self.sc_portal = ScPortalClient(soho.session, verify_tls=soho.verify_tls)
        self.targets: List[dict] = []
        self.target_ids: List[Any] = []
        self.hb_interval = 30.0
        self.stats = {"hb_ok": 0, "hb_lock": 0, "hb_err": 0, "start_ts": time.time()}
        self.last_status: Dict[str, str] = {}
        self.vm_states: Dict[Any, dict] = {}
        self.logged_lock_codes: set = set()
        self.sdk_sessions: Dict[Any, ZteSdkSession] = {}
        self.sdk_threads: List[threading.Thread] = []
        self.sc_sessions: Dict[Any, ScHttpKeepaliveSession] = {}

    def pick_targets(self) -> List[dict]:
        vms = self.soho.list_cloud_pcs()
        if not vms:
            raise RuntimeError("账号下未查到云电脑，或列表接口返回空。")
        log.info("当前账号共查询到 %d 台云电脑：", len(vms))
        for i, vm in enumerate(vms, 1):
            log.info("  %d. %s | %s", i, vm_label(vm), vm_status_desc(vm))

        if self.args.vm_id:
            want = {str(x) for x in self.args.vm_id}
            chosen = [v for v in vms if str(v.get("userServiceId")) in want]
        elif self.args.vm_name:
            chosen = [v for v in vms if self.args.vm_name.lower() in str(v.get("vmName") or "").lower()]
        elif self.args.all:
            chosen = vms
        elif sys.stdin and sys.stdin.isatty():
            raw = input("请输入要保活的序号（多个用逗号分隔，输入 all 表示全部）: ").strip()
            if raw.lower() == "all":
                chosen = vms
            else:
                idxs = []
                for part in raw.split(","):
                    part = part.strip()
                    if part.isdigit():
                        idxs.append(int(part))
                chosen = [vms[i - 1] for i in idxs if 1 <= i <= len(vms)]
        else:
            chosen = [vms[0]]

        if not chosen:
            raise RuntimeError("未匹配到要保活的云电脑，请检查 --vm-id / --vm-name。")
        return chosen

    def sc_prepare_worker(self, vm: dict) -> None:
        usid = vm.get("userServiceId")
        interval = max(0.0, float(self.args.sc_ready_interval))
        next_do = time.time()
        while not self.stop_event.is_set():
            now = time.time()
            if now >= next_do:
                try:
                    # 每次准备动作前从最新 getFirmAuth 刷新 scAuthCode（有效期短）
                    res = self.sc_portal.prepare_once(self.soho, vm)
                    if res.get("ok"):
                        log.info(
                            "[SC准备 %s] 成功：profile=%s, traceId=%s, scgTcp=%s, scgUdp=%s, ready=%s",
                            usid, res.get("profile"), res.get("traceId"),
                            res.get("scgTcpPort"), res.get("scgUdpPort"),
                            json.dumps(res.get("ready"), ensure_ascii=False)[:200]
                        )
                        # 成功拿到 access_token 后可在后续周期用 refresh_token 续期
                    else:
                        log.warning("[SC准备 %s] 未成功: %s", usid, res.get("last"))
                except Exception as e:
                    log.warning("[SC准备 %s] 异常: %s", usid, e)
                if interval <= 0:
                    return
                next_do = time.time() + interval
            self.stop_event.wait(min(2.0, max(0.1, next_do - time.time())))

    def zte_cag_worker(self, vm: dict) -> None:
        usid = vm.get("userServiceId")
        hold_seconds = max(10.0, float(self.args.zte_hold))
        backoff = 20.0
        while not self.stop_event.is_set():
            sock: Optional[ssl.SSLSocket] = None
            try:
                auth = self.soho.get_firm_auth(usid)
                cag_ip = auth.get("cagIp")
                cag_port = auth.get("cagPort")
                vmc_ip = auth.get("vmcIp")
                vmc_port = auth.get("vmcPort")
                if not (cag_ip and cag_port and vmc_ip and vmc_port):
                    raise RuntimeError(f"getFirmAuth 未返回完整 CAG/VMC 地址（字段: {list(auth.keys())}）")
                log.info("[ZTE-CAG %s] 正在建立到 CAG %s:%s -> VMC %s:%s 的 TLS 隧道...",
                         usid, cag_ip, cag_port, vmc_ip, vmc_port)
                sock = cag_tunnel_open(
                    cag_ip=cag_ip, cag_port=int(cag_port),
                    vmc_ip=vmc_ip, vmc_port=int(vmc_port),
                    vm_user=str(auth.get("vmUserName") or ""),
                    vm_pwd=str(auth.get("vmPassword") or ""),
                )
                log.info("[ZTE-CAG %s] CAG CONNECT 200 建立成功，开始保持 %ds（不主动 pc_logout）", usid, int(hold_seconds))
                backoff = 20.0
                deadline = time.time() + hold_seconds
                sock.setblocking(False)
                buf_skip = 0
                while time.time() < deadline and not self.stop_event.is_set():
                    wait_s = min(2.0, max(0.05, deadline - time.time()))
                    rlist, _, _ = select.select([sock], [], [], wait_s)
                    if rlist:
                        try:
                            data = sock.recv(4096)
                        except (BlockingIOError, ssl.SSLWantReadError):
                            continue
                        except (ssl.SSLError, OSError) as e:
                            log.warning("[ZTE-CAG %s] socket 异常关闭: %s", usid, e)
                            break
                        if not data:
                            log.info("[ZTE-CAG %s] 对端关闭 TCP 连接，提前结束本轮并准备重连", usid)
                            break
                        buf_skip += len(data)
                if buf_skip:
                    log.info("[ZTE-CAG %s] 本轮隧道内收到服务端下发字节 %d bytes", usid, buf_skip)
            except Exception as e:
                msg_e = str(e)
                if "404" in msg_e or "Unknown" in msg_e:
                    log.warning("[ZTE-CAG %s] CAG2.0 网关拒绝直连目标端口: %s。"
                                "说明现网 CAG 已要求 ZTEC 官方鉴权或真实桌面内网端口，纯 HTTP CONNECT 无法代替桌面链路。将降低重试频率。",
                                usid, msg_e)
                    backoff = max(backoff, 300.0)
                else:
                    log.warning("[ZTE-CAG %s] 连接失败: %s（%.0fs 后重试）", usid, e, backoff)
                self.stop_event.wait(backoff)
                backoff = min(180.0, backoff * 1.5)
                continue
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except Exception:
                        pass
            # 正常持有到期后短暂休整再续（不调用 pc_logout）
            self.stop_event.wait(3.0)

    def main_loop(self) -> None:
        self.targets = self.pick_targets()
        self.target_ids = [vm.get("userServiceId") for vm in self.targets]
        self.vm_states = {vm.get("userServiceId"): vm for vm in self.targets}

        # 读取服务端推荐心跳间隔
        try:
            self.soho.system_settings()
        except Exception as e:
            log.warning("读取系统配置失败: %s", e)
        server_hb = self.soho.cloud_pc_heartbeat_time or 30.0
        self.hb_interval = float(self.args.heartbeat_interval) if self.args.heartbeat_interval else server_hb
        self.hb_interval = max(10.0, min(300.0, self.hb_interval))
        status_interval = max(20.0, float(self.args.status_interval))

        log.info("保活参数确认：SOHO heartbeat/v2 间隔=%.0fs，状态巡检(list/v6)间隔=%.0fs", self.hb_interval, status_interval)
        log.info("目标云电脑：%s", "；".join(str(vm.get("vmName")) for vm in self.targets))

        # 判断是否启用官方中兴 SDK 开机/连接保活（默认关闭；交互模式选中已关机机器时询问）
        use_sdk = bool(getattr(self.args, "auto_poweron", False))
        if not use_sdk and sys.stdin and sys.stdin.isatty():
            has_off = any(
                (self.vm_states.get(v.get("userServiceId"), v).get("vmStatus") in VM_CLOSED_CODES
                 or self.vm_states.get(v.get("userServiceId"), v).get("vmStatus") == VM_SLEEP_CODE)
                for v in self.targets
            )
            if has_off:
                try:
                    ans = input("目标中包含已关机/休眠的机器。是否尝试开机并持续保活？\n"
                                "（输入 y 启用：川云 SC 线走纯 HTTP 不弹窗；中兴 ZTE 线会拉起官方桌面窗口；直接回车跳过已关机机器）: ").strip().lower()
                    if ans in ("y", "yes", "是"):
                        use_sdk = True
                except (EOFError, KeyboardInterrupt):
                    ans = ""

        if use_sdk:
            sc_targets = [v for v in self.targets if str(v.get("spuCode") or "").startswith("sc-")]
            zte_targets = [v for v in self.targets if str(v.get("spuCode") or "").startswith("zte-")]
            other_targets = [v for v in self.targets
                             if not (str(v.get("spuCode") or "").startswith("sc-")
                                     or str(v.get("spuCode") or "").startswith("zte-"))]
            for v in other_targets:
                log.warning("--auto-poweron 暂不支持该线路（spuCode=%s），%s 仅做常规 HTTP 保活。",
                            v.get("spuCode"), vm_label(v))

            if sc_targets:
                log.info("已为 %d 台川云 SC 线目标启用纯 HTTP 开机+保活（不弹桌面窗口、不占 10800 端口）。", len(sc_targets))
                for v in sc_targets:
                    ss = ScHttpKeepaliveSession(self.soho, v, self.stop_event, self.args)
                    self.sc_sessions[v.get("userServiceId")] = ss
                    th = threading.Thread(target=ss.run, daemon=True,
                                          name=f"sc-http-power-{v.get('userServiceId')}")
                    th.start()
                    self.sdk_threads.append(th)

            if zte_targets:
                sdk_paths = find_zte_sdk_paths(getattr(self.args, "client_exe", ""))
                log.info("已定位官方中兴 SDK：exe=%s，addon=%s", sdk_paths[0], sdk_paths[1])
                log.warning("说明：中兴 ZTE 官方 SDK 连接会在桌面弹出官方 uSmartView_VDI_Client 窗口，可将窗口最小化，但不要关闭窗口。"
                            "按 Ctrl+C 停止本脚本时会断开脚本拉起的桌面会话（不会关机你的机器，机器随后按平台规则进入断连计时）。")
                bridge_js = SCRIPT_DIR / "_cmcc_zte_bridge.js"
                bridge_js.write_text(ZTE_BRIDGE_JS.lstrip(), encoding="ascii")
                for v in zte_targets:
                    sess = ZteSdkSession(self.soho, v, sdk_paths, bridge_js, self.args)
                    self.sdk_sessions[v.get("userServiceId")] = sess
                    th = threading.Thread(target=sess.run, daemon=True,
                                          name=f"zte-sdk-{v.get('userServiceId')}")
                    th.start()
                    self.sdk_threads.append(th)

        # 启动可选的分支辅助线程
        for vm in self.targets:
            spu = str(vm.get("spuCode") or "")
            if self.args.sc_prepare and spu.startswith("sc-"):
                threading.Thread(target=self.sc_prepare_worker, args=(vm,), daemon=True,
                                 name=f"sc-prepare-{vm.get('userServiceId')}").start()
                log.info("已启用 SC 开放门户连接准备线程（%s）", vm_label(vm))
            elif self.args.sc_prepare and not spu.startswith("sc-"):
                log.warning("指定了 --sc-prepare，但目标 %s 不是 sc- 分支，忽略。", vm_label(vm))

            if self.args.zte_cag and spu.startswith("zte-"):
                threading.Thread(target=self.zte_cag_worker, args=(vm,), daemon=True,
                                 name=f"zte-cag-{vm.get('userServiceId')}").start()
                log.info("已启用 ZTE CAG TCP 隧道保持线程（%s）", vm_label(vm))
            elif self.args.zte_cag and not spu.startswith("zte-"):
                log.warning("指定了 --zte-cag，但目标 %s 不是 zte- 分支，忽略。", vm_label(vm))

        paused: set = set()
        last_hb = 0.0
        last_status_poll = 0.0
        while not self.stop_event.is_set():
            now = time.time()
            active_ids = [i for i in self.target_ids if i not in paused]
            if not active_ids:
                log.error("所有目标均被暂停（例如其他设备登录顶号）。脚本退出，避免互相抢占会话。")
                break

            if now - last_hb >= self.hb_interval:
                last_hb = now
                for vm in self.targets:
                    usid = vm.get("userServiceId")
                    if usid in paused:
                        continue
                    # 已关机(15/16/23)或已休眠(24)的机器不做心跳（不自动开机，避免改变用户机器状态）
                    cur_info = self.vm_states.get(usid, vm)
                    cur_st = cur_info.get("vmStatus")
                    if cur_st is not None and not is_vm_running_status(cur_st, cur_info.get("vmStatusShow")):
                        if f"off_{usid}" not in self.logged_lock_codes:
                            if usid in self.sc_sessions:
                                log.info("[HTTP心跳暂缓] %s 当前为「%s」，由 SC 纯 HTTP 开机线程负责拉起。",
                                         usid, cur_info.get("vmStatusShow") or cur_st)
                            elif usid in self.sdk_sessions:
                                log.info("[HTTP心跳暂缓] %s 当前为「%s」，由官方 SDK 线程负责开机/连接，"
                                         "待进入运行中后恢复 HTTP 心跳。", usid, cur_info.get("vmStatusShow") or cur_st)
                            else:
                                log.info("[跳过心跳] %s 当前为「%s」，不发送空心跳（未启用开机功能）。",
                                         usid, cur_info.get("vmStatusShow") or cur_st)
                            self.logged_lock_codes.add(f"off_{usid}")
                        continue
                    try:
                        d = self.soho.heartbeat(usid)
                        code = d.get("code")
                        msg = d.get("msg") or ""
                        if code == CODE_SUCCESS:
                            self.stats["hb_ok"] += 1
                            log.info("[心跳 OK] userServiceId=%s code=2000（累计 %d 次）", usid, self.stats["hb_ok"])
                        elif code == CODE_OTHER_LOGIN:
                            self.stats["hb_err"] += 1
                            log.error("[心跳 4043] %s 返回「%s」—— 其他设备登录/已分配/已回收。", usid, msg)
                            if not self.args.no_pause_on_other_login:
                                paused.add(usid)
                                log.warning("已暂停对 userServiceId=%s 的心跳保活（防止顶号）。", usid)
                        elif code in LOCK_SCREEN_CODES:
                            # 对齐官方 2.34.1 heartbeat() 源码：只把 4043 当断开，LOCK_SCREEN 码照常排下一拍
                            self.stats["hb_lock"] += 1
                            if code not in self.logged_lock_codes:
                                log.info("[心跳已送达] userServiceId=%s 返回 code=%s「%s」—— 属官方锁屏状态码(4039~4042)，"
                                         "官方客户端同样在非 4043 下继续心跳。", usid, code, msg)
                                self.logged_lock_codes.add(code)
                            else:
                                log.info("[心跳已送达] userServiceId=%s code=%s（锁屏状态反馈，继续心跳；累计送达 %d 次）",
                                         usid, code, self.stats["hb_lock"] + self.stats["hb_ok"])
                        else:
                            self.stats["hb_err"] += 1
                            log.warning("[心跳异常] userServiceId=%s code=%s msg=%s", usid, code, msg)
                    except Exception as e:
                        self.stats["hb_err"] += 1
                        log.warning("[心跳异常] userServiceId=%s 抛错: %s", usid, e)

            if now - last_status_poll >= status_interval:
                last_status_poll = now
                try:
                    # 与官方 tokenCheck 一致，定期确认平台登录态
                    tc = self.soho.token_check()
                    if tc.get("code") == CODE_SUCCESS:
                        log.info("[登录态巡检] token/checkToken 正常 (code=2000)")
                    vms_now = self.soho.list_cloud_pcs()
                    by_id = {v.get("userServiceId"): v for v in vms_now}
                    for vm in self.targets:
                        usid = vm.get("userServiceId")
                        cur = by_id.get(usid)
                        if cur:
                            self.vm_states[usid] = cur
                            desc = vm_status_desc(cur)
                            # 查询官方断连自动关机策略 getDisconnectTime/v1
                            try:
                                dt = self.soho.api_request("/cc/cloudPc/getDisconnectTime/v1", {"userServiceId": usid})
                                if dt.get("code") == CODE_SUCCESS and (dt.get("data") or {}).get("message"):
                                    desc += f" | 断连策略: {dt['data']['message']}"
                            except Exception:
                                pass
                        else:
                            desc = "列表中未找到（可能已回收或换账号）"
                        sess = self.sdk_sessions.get(usid)
                        if sess is not None:
                            if sess.connected:
                                desc += " | SDK会话=已建立并保活中"
                            elif sess.blocked_reason:
                                desc += f" | SDK会话=已停止({sess.blocked_reason})"
                            else:
                                desc += " | SDK会话=连接/重试中"
                        sc_ss = self.sc_sessions.get(usid)
                        if sc_ss is not None:
                            desc += f" | SC开机保活={sc_ss.status_text}"
                        log.info("[状态巡检 userServiceId=%s] %s", usid, desc)
                except Exception as e:
                    log.warning("状态巡检异常: %s", e)

            # 小步睡眠，保证 Ctrl+C 1 秒内响应
            sleep_until = min(last_hb + self.hb_interval, last_status_poll + status_interval)
            remain = max(0.2, min(1.0, sleep_until - time.time()))
            self.stop_event.wait(remain)

    def run(self) -> None:
        try:
            self.main_loop()
        except KeyboardInterrupt:
            log.info("收到 Ctrl+C，正在停止保活...")
        finally:
            self.stop_event.set()
            for sess in self.sdk_sessions.values():
                sess.stop_event.set()
            if self.sdk_sessions:
                log.info("正在断开脚本拉起的官方桌面会话（不会关机云电脑本身）...")
            for th in self.sdk_threads:
                th.join(timeout=10.0)
            for sess in self.sdk_sessions.values():
                sess._kill_bridge(graceful=False)
            elapsed = int(time.time() - self.stats["start_ts"])
            log.info(
                "运行结束：时长 %d 秒；心跳返回2000共 %d 次，送达但返回锁屏状态码(非4043，官方照常续跳) %d 次，其他异常/4043共 %d 次。",
                elapsed, self.stats["hb_ok"], self.stats["hb_lock"], self.stats["hb_err"]
            )
            if self.args.logout_on_exit:
                for usid in self.target_ids:
                    try:
                        self.soho.pc_logout(usid)
                        log.info("已按参数请求 pc_logout(userServiceId=%s)", usid)
                    except Exception as e:
                        log.warning("pc_logout 失败: %s", e)


# ─────────────────────────────────────────────────────────────────────────────
# 7. 自测（离线密码学向量 + 可选真实免登录接口签名测试）
# ─────────────────────────────────────────────────────────────────────────────

def run_selftest(live: bool = False) -> bool:
    from cryptography.hazmat.primitives.asymmetric import rsa

    print("=== [1/4] 合成向量签名公式与头部顺序校验（HMAC-SHA256 + 10 头顺序）===")
    # 纯合成测试向量（不含任何真实抓包账号、Token 或设备 MAC），用于离线回归验证签名公式
    hdrs = {'X-SOHO-AppKey': 'ef80482854c2a2a36311a46011f3303f144bdf69b4b4223cf916f4c7f0f55135',
     'X-SOHO-AppType': 'mac|24.6.0|MacBookPro|0|-1|TESTDEVICE01-02:00:00:00:00:01|',
     'X-SOHO-ClientVersion': '2.18.21',
     'X-SOHO-DeviceId': 'TESTDEVICE01-02:00:00:00:00:01',
     'X-SOHO-RomVersion': 'Apple Inc.-24.6.0',
     'X-SOHO-SohoToken': '0000000000000000000000000000abcd',
     'X-SOHO-Timestamp': '1770000000000',
     'X-SOHO-UserId': '12345678',
     'X-SOHO-Uuid': 'uuid_0123456789ABCDEF0123456789ABCDEF',
     'X-SOHO-VersionNum': '2182100'}
    body_payload = (
        "aGVsbG9fd29ybGRfY21jY19rZWVwYWxpdmVfc2VsZnRlc3Rfc2FtcGxlX2JvZHlfcGF5bG9hZF8x"
        "MjM0NTY3ODkwYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY3ODkwYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo="
    )
    sign_path = "/cc/cloudPc/list/v6"
    # 使用官方 Mac 版 Secret 常量验证 build_sign 本体
    global APP_SECRET
    saved_secret = APP_SECRET
    try:
        APP_SECRET = bytes.fromhex("cd58cf413dc43b07993f82f532b0f8e83d259d3ae2305de76811ccd1303853f7")
        actual = SohoClient().build_sign("POST", sign_path, hdrs, body_payload)
    finally:
        APP_SECRET = saved_secret
    expected = "5933bedd208cdbf0f85c72fd73ff2dc4c956cb812ecc5ce76257478bce0a3f22"
    assert actual == expected, f"签名自测失败: {actual} != {expected}"
    print("  PASS：签名公式与头部顺序与预期 HMAC 计算结果一致 ->", actual)

    print("=== [2/4] RSA NoPadding 分块加密与私钥解密还原测试 ===")
    priv = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    pub = priv.public_key()
    test_data = {"userServiceId": 12345678, "备注": "中文测试abc" * 18, "ts": 1760000000000}
    enc_b64 = rsa_encrypt_body_b64(pub, test_data)
    raw = base64.b64decode(enc_b64)
    assert len(raw) % 128 == 0 and len(raw) > 128
    dec = b""
    for i in range(0, len(raw), 128):
        blk = raw[i : i + 128]
        # 按 c^d mod n 还原 128 字节再检查前导 0 填充
        m = pow(int.from_bytes(blk, "big"), priv.private_numbers().d, priv.public_key().public_numbers().n)
        b128 = m.to_bytes(128, "big")
        dec += b128.lstrip(b"\x00")
    recovered = json.loads(dec.decode("utf-8"))
    assert recovered == test_data, f"解密还原不一致: {recovered} != {test_data}"
    print(f"  PASS：{len(test_data)} 个字段 JSON（含中文）分块加密后完整解密还原一致")

    print("=== [3/4] SC vmId {rsa} PKCS1v15 base64url 编码测试 ===")
    vm_id_test = "960490"
    enc_vm = sc_encrypt_vm_id_b64url(pub, vm_id_test)
    assert enc_vm.startswith("{rsa}") and "=" not in enc_vm and "+" not in enc_vm and "/" not in enc_vm
    cipher_bytes = base64.urlsafe_b64decode(enc_vm[5:] + "==")
    assert priv.decrypt(cipher_bytes, asym_padding.PKCS1v15()).decode() == vm_id_test
    print(f"  PASS：格式正确（长度 {len(enc_vm)}，含 '{{rsa}}' 前缀，无 padding '='）")

    if live:
        print("=== [4/4] 在线真实服务端验证（仅调免登录公钥接口 /login/encryptKey/v1，不碰账号）===")
        client = SohoClient(device_id="WIN-SELFTEST01")
        try:
            client.bootstrap_body_key(force=True)
            print("  PASS：服务端接受 2.34.1 AppKey/签名并返回了 RSA 公钥！公钥前缀:", client.public_key_b64[:24])
            lp = client.get_login_pubkey(1)
            print("  PASS：/login/publicKey/v1(type=1) 登录专用公钥获取成功，key_size =", lp.key_size)
        except Exception as e:
            print("  FAIL：在线签名验证失败 ->", e)
            return False
    return True


# ─────────────────────────────────────────────────────────────────────────────
# 8. 入口
# ─────────────────────────────────────────────────────────────────────────────

def load_state(path: Path) -> dict:
    try:
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        pass
    return {}


def save_state(path: Path, data: dict) -> None:
    try:
        # 只保存 device_id、user_id、sohoToken，不保存密码
        safe = {k: data.get(k) for k in ("device_id", "user_id", "soho_token", "user_name") if data.get(k)}
        path.write_text(json.dumps(safe, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception as e:
        log.warning("保存会话缓存失败: %s", e)


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="移动云电脑保活脚本（协议参数对齐 CMCC-JTYDN 2.34.1）",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    ap.add_argument("--username", default=os.environ.get("SOHO_USER", ""), help="账号（也可用环境变量 SOHO_USER）")
    ap.add_argument("--password", default=os.environ.get("SOHO_PASS", ""), help="密码（也可用环境变量 SOHO_PASS，不传则交互输入）")
    ap.add_argument("--sub-account", action="store_true", help="使用子账号密码登录接口")
    ap.add_argument("--vm-id", nargs="*", default=None, help="指定保活 userServiceId（可多个）")
    ap.add_argument("--vm-name", default=None, help="按云电脑名称模糊匹配保活")
    ap.add_argument("--all", action="store_true", help="对账号下全部云电脑执行保活")
    ap.add_argument("--heartbeat-interval", type=float, default=None, help="SOHO v2 心跳间隔秒数（默认取服务端配置或30秒，限制10~300）")
    ap.add_argument("--status-interval", type=float, default=60.0, help="list/v6 状态巡检间隔秒数（默认60）")
    ap.add_argument("--sc-prepare", action="store_true", help="对 sc- 线路额外开启 SC OAuth+v2/getConnectInfo 连接准备（可能触发开机，默认关闭）")
    ap.add_argument("--sc-ready-interval", type=float, default=0.0, help="--sc-prepare 开启后重复执行连接准备的周期秒数（默认0=仅启动时执行一次）")
    ap.add_argument("--auto-poweron", action="store_true", help="对已关机的选中目标自动开机并保活：川云 SC 线走纯 HTTP（不弹窗），中兴 ZTE 线走官方原生 SDK（弹官方桌面窗口）")
    ap.add_argument("--sc-refresh-interval", type=float, default=600.0, help="SC 线开机保活后定期刷新 getConnectInfo 的间隔秒数（默认600，设0为不刷新）")
    ap.add_argument("--client-exe", default="", help="官方 CMCC-JTYDN.exe 完整路径（默认自动从运行进程/常见目录/注册表查找）")
    ap.add_argument("--sdk-reconnect-interval", type=float, default=30.0, help="官方 SDK 会话断开后的基础重连间隔秒数（默认30）")
    ap.add_argument("--zte-cag", action="store_true", help="对 zte- 线路额外开启 getFirmAuth+CAG TCP 隧道保持（默认关闭，可能抢占画面）")
    ap.add_argument("--zte-hold", type=float, default=120.0, help="ZTE CAG 隧道单轮保持秒数（默认120）")
    ap.add_argument("--no-pause-on-other-login", action="store_true", help="遇到 4043 其他设备登录时不自动暂停（慎用，会顶号）")
    ap.add_argument("--logout-on-exit", action="store_true", help="退出时主动调用 pc_logout（默认不调用）")
    ap.add_argument("--no-session-cache", action="store_true", help="不读取/保存本地 token 缓存，每次都重新账号密码登录")
    ap.add_argument("--state-file", default=str(SCRIPT_DIR / ".cmcc_session_cache.json"), help="会话缓存文件路径（不存密码）")
    ap.add_argument("--proxy", default=None, help="HTTP 代理（例如 http://127.0.0.1:7890，抓包调试时用）")
    ap.add_argument("--no-verify", action="store_true", help="跳过 HTTPS 证书校验（抓包调试 mitm 证书时使用）")
    ap.add_argument("--selftest", action="store_true", help="只运行离线算法自测，不登录不联网")
    ap.add_argument("--selftest-live", action="store_true", help="运行离线自测 + 免登录公钥接口在线签名验证")
    ap.add_argument("--debug", action="store_true", help="输出 DEBUG 日志")
    return ap.parse_args()


def main() -> None:
    args = parse_args()
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]

    if args.selftest or args.selftest_live:
        ok = run_selftest(live=args.selftest_live)
        sys.exit(0 if ok else 1)

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=[
            logging.StreamHandler(sys.stdout),
            RotatingFileHandler(LOG_FILE, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"),
        ],
    )
    log.info("启动 %s（对齐官方 CMCC-JTYDN %s Windows 协议）", SCRIPT_BUILD, VERSION)

    state_path = Path(args.state_file)
    state = {} if args.no_session_cache else load_state(state_path)
    device_id = state.get("device_id") or ("WIN-" + secrets.token_hex(8).upper())
    soho = SohoClient(
        username=args.username,
        password=args.password,
        sub_account=args.sub_account,
        device_id=device_id,
        proxy=args.proxy,
        verify_tls=not args.no_verify,
    )

    # 优先复用未过期 token，避免频繁账密登录触发验证码/风控
    cached_ok = False
    if state.get("soho_token") and state.get("user_id") and state.get("user_name"):
        soho.soho_token = str(state["soho_token"])
        soho.user_id = str(state["user_id"])
        soho.user_name = str(state["user_name"])
        try:
            soho.bootstrap_body_key(force=True)
            probe = soho.list_cloud_pcs()
            if probe:
                cached_ok = True
                log.info("本地缓存的登录 token 仍然有效（账号=%s），免密直接进入。", soho.user_name)
            else:
                log.info("缓存 token 查询列表为空，尝试重新登录。")
        except Exception as e:
            log.info("缓存 token 验证未通过，将重新登录：%s", e)

    if not cached_ok:
        soho.login()
    save_state(state_path, {
        "device_id": soho.device_id,
        "user_id": soho.user_id,
        "soho_token": soho.soho_token,
        "user_name": soho.user_name,
    })

    runner = KeepAliveRunner(soho, args)
    try:
        runner.run()
    finally:
        save_state(state_path, {
            "device_id": soho.device_id,
            "user_id": soho.user_id,
            "soho_token": soho.soho_token,
            "user_name": soho.user_name,
        })


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\n操作已取消或输入流已结束。")
        sys.exit(130)
    except Exception as exc:
        print(f"\n运行未能继续：{type(exc).__name__}: {exc}")
        sys.exit(1)
