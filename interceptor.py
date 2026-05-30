# interceptor.py  — improved
# -*- coding: utf-8 -*-
"""
Free Fire MajorLogin MITM interceptor (mitmproxy addon).

Flow:
  Phone/BlueStacks → mitmproxy :8080 → loginbp.ggpolarbear.com
  1. request()  — intercepts POST /MajorLogin, re-builds payload with spoofed
                  device fingerprint, forwards AES-encrypted OB53 body.
  2. response() — decrypts server reply, checks UID against uid.txt whitelist,
                  blocks unauthorised players with HTTP 400.

Run:
  python run.py          (recommended)
  mitmdump -s interceptor.py -p 8080 --set block_global=false \
           --allow-hosts loginbp.ggpolarbear.com
"""

import os
import sys
import random
import uuid
import base64
from pathlib import Path
from datetime import datetime, timezone

import requests
import urllib3
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

from mitmproxy import http
from mitmproxy.tools.main import mitmdump

from src.core.login_pb2 import getUID, LoginReq
from src.core.majorlogin_ob53_pb2 import MajorLoginOb53, MajorLoginResOb53
from src.utils.proto_utils import ProtobufUtils
from src.utils.decrypt import AESUtils

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ── Paths ─────────────────────────────────────────────────────────────────────
BASE_DIR   = Path(__file__).parent
UID_FILE   = BASE_DIR / "uid.txt"
LOG_FILE   = BASE_DIR / "access_token_log.txt"
DEBUG_DUMP = BASE_DIR / "debug_body.bin"

# ── Constants ─────────────────────────────────────────────────────────────────
TARGET_HOST   = "loginbp.ggpolarbear.com"
PROXY_PORT    = 8080
RELEASE_VER   = "OB53"
GAME_NAME     = "free fire"
CLIENT_VER    = "1.123.4"
CLIENT_VER_CODE = "2019120273"
CLIENT_LANG   = "vn"
CLIENT_COUNTRY = "VN"
CLIENT_IP     = "14.232.109.179"   # spoof as VN IP
GRAPHICS_API  = "OpenGL ES 3.2"
EXTRA_INFO    = "KqsHT7MUjyjjnA/jcWo74TjG04IMJoCAYFBIAOaqjgev7SOLjHCkzmg2MVIU4w9Hoxb4LQ=="
UNK_102_OB53  = bytes.fromhex("655c1616704a0b0f24515e165a13")

KEY = base64.b64decode("WWcmdGMlREV1aDYlWmNeOA==")
IV  = base64.b64decode("Nm95WkRyMjJFM3ljaGpNJQ==")

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length",
}

# ── Shared helpers ────────────────────────────────────────────────────────────
protoUtils = ProtobufUtils()
aesUtils   = AESUtils()

# ── Device profiles (spoof pool) ─────────────────────────────────────────────
DEVICE_PROFILES = [
    {
        "device_model": "Redmi Note 9 Pro",
        "system_software": "Android OS 11 / API-30 (RP1A.200720.011/V12.5.1.0.RJQMIXM)",
        "system_hardware": "qcom",
        "screen_width": 2400, "screen_height": 1080, "screen_dpi": "393",
        "memory": 7621,
        "gpu_renderer": "Adreno (TM) 618", "gpu_version": "OpenGL ES 3.2 V@0",
        "user_agent": "Dalvik/2.1.0 (Linux; U; Android 11; Redmi Note 9 Pro Build/RKQ1.200826.002)",
    },
    {
        "device_model": "Pixel 6 Pro",
        "system_software": "Android OS 12 / API-31 (SD1A.210817.036)",
        "system_hardware": "exynos",
        "screen_width": 3120, "screen_height": 1440, "screen_dpi": "512",
        "memory": 12000,
        "gpu_renderer": "Mali-G78", "gpu_version": "OpenGL ES 3.2",
        "user_agent": "Dalvik/2.1.0 (Linux; U; Android 12; Pixel 6 Pro Build/SD1A.210817.036)",
    },
    {
        "device_model": "SM-S908U",
        "system_software": "Android OS 12 / API-31 (SP1A.210812.016)",
        "system_hardware": "qcom",
        "screen_width": 3088, "screen_height": 1440, "screen_dpi": "500",
        "memory": 12000,
        "gpu_renderer": "Adreno (TM) 730", "gpu_version": "OpenGL ES 3.2",
        "user_agent": "Dalvik/2.1.0 (Linux; U; Android 12; SM-S908U Build/SP1A.210812.016)",
    },
    {
        "device_model": "Infinix X6850",
        "system_software": "Android OS 14 / API-34 (15.1.2.165SP05(OP001PF001AZ))",
        "system_hardware": "mtk",
        "screen_width": 2436, "screen_height": 1080, "screen_dpi": "393",
        "memory": 7800,
        "gpu_renderer": "Mali-G57 MC2", "gpu_version": "OpenGL ES 3.2",
        "user_agent": "Dalvik/2.1.0 (Linux; U; Android 14; Infinix X6850 Build/UP1A.231005.007)",
    },
    {
        "device_model": "OnePlus GM1913",
        "system_software": "Android OS 10 / API-29 (QKQ1.190716.003)",
        "system_hardware": "qcom",
        "screen_width": 3120, "screen_height": 1440, "screen_dpi": "480",
        "memory": 8000,
        "gpu_renderer": "Adreno (TM) 640", "gpu_version": "OpenGL ES 3.2",
        "user_agent": "Dalvik/2.1.0 (Linux; U; Android 10; OnePlus GM1913 Build/QKQ1.190716.003)",
    },
    {
        "device_model": "ASUS ROG Phone 6",
        "system_software": "Android OS 12 / API-31 (SKQ1.220519.001)",
        "system_hardware": "qcom",
        "screen_width": 2448, "screen_height": 1080, "screen_dpi": "395",
        "memory": 12000,
        "gpu_renderer": "Adreno (TM) 730", "gpu_version": "OpenGL ES 3.2",
        "user_agent": "Dalvik/2.1.0 (Linux; U; Android 12; ASUS ROG Phone 6 Build/SKQ1.220519.001)",
    },
    {
        "device_model": "Xiaomi MI 9",
        "system_software": "Android OS 10 / API-29 (QKQ1.190825.002)",
        "system_hardware": "qcom",
        "screen_width": 2340, "screen_height": 1080, "screen_dpi": "432",
        "memory": 6000,
        "gpu_renderer": "Adreno (TM) 640", "gpu_version": "OpenGL ES 3.2",
        "user_agent": "Dalvik/2.1.0 (Linux; U; Android 10; Xiaomi MI 9 Build/QKQ1.190825.002)",
    },
]

# ── UID whitelist (cached, reloads when uid.txt changes on disk) ───────────────
_uid_cache: dict = {"mtime": -1.0, "whitelist": set()}


def _load_uid_whitelist() -> set:
    """Return the whitelist set; reload from disk only if the file changed."""
    try:
        mtime = UID_FILE.stat().st_mtime
    except FileNotFoundError:
        return set()

    if mtime != _uid_cache["mtime"]:
        whitelist: set[str] = set()
        with UID_FILE.open("r", encoding="utf-8") as f:
            for raw in f:
                uid = raw.strip()
                if uid and not uid.startswith("#") and uid.isdigit():
                    whitelist.add(uid)
        _uid_cache["mtime"]     = mtime
        _uid_cache["whitelist"] = whitelist
        print(f"[UID] Reloaded whitelist — {len(whitelist)} entries")
    return _uid_cache["whitelist"]


def checkUIDAccess(uid: str) -> dict:
    uid = str(uid).strip()
    whitelist = _load_uid_whitelist()
    if not whitelist:
        return {"allowed": False, "reason": "uid.txt missing or empty"}
    if uid in whitelist:
        return {"allowed": True,  "reason": "UID Authorized"}
    return {"allowed": False, "reason": "UID Not Authorized"}


# ── Logging ───────────────────────────────────────────────────────────────────
def log_access_token(
    open_id: str,
    access_token: str,
    platform: str = "",
    uid: str = "",
    status: str = "",
) -> None:
    """Append one log line to access_token_log.txt."""
    try:
        ts   = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        line = f"[{ts}] open_id={open_id} | token={access_token} | platform={platform}"
        if uid:
            line += f" | uid={uid}"
        if status:
            line += f" | status={status}"
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception as e:
        print(f"[LOG ERROR] {e}")


# ── Certificate helper ────────────────────────────────────────────────────────
def save_mitmproxy_cert() -> None:
    try:
        ca_cert = Path(os.path.expanduser("~/.mitmproxy/mitmproxy-ca-cert.pem"))
        if ca_cert.exists():
            (BASE_DIR / "certificat_mitmproxy.pem").write_bytes(ca_cert.read_bytes())
            print(f"[CERT] Certificate saved to certificat_mitmproxy.pem")
        else:
            print("[CERT] ~/.mitmproxy cert not found — run mitmproxy once first")
    except Exception as e:
        print(f"[CERT ERROR] {e}")


# ── AES helpers (inline — matches extract_credentials decryption flow) ────────
def _aes_cbc_decrypt(data: bytes, key: bytes = KEY, iv: bytes = IV) -> bytes:
    c = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    return c.decryptor().update(data) + c.decryptor().finalize()


def _aes_ecb_decrypt(data: bytes, key: bytes = KEY) -> bytes:
    c = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend())
    return c.decryptor().update(data) + c.decryptor().finalize()


def _strip_pkcs7(data: bytes) -> bytes:
    pad = data[-1]
    if 1 <= pad <= 16 and data[-pad:] == bytes([pad]) * pad:
        return data[:-pad]
    return data


def _try_proto(data: bytes, proto_cls):
    msg = proto_cls()
    msg.ParseFromString(data)
    oid   = getattr(msg, "open_id",              "") or ""
    tok   = getattr(msg, "access_token",          "") or getattr(msg, "login_token", "") or ""
    otyp  = getattr(msg, "open_id_type",           "") or ""
    ptype = getattr(msg, "origin_platform_type",   "") or otyp
    return oid, tok, otyp, ptype


# ── Credential extraction (5-strategy cascade) ────────────────────────────────
def extract_credentials(raw_body: bytes) -> tuple:
    """
    Cascade of decryption + proto attempts:
      1. Plain proto — MajorLoginOb53
      2. Plain proto — LoginReq
      3. AES-CBC (fixed key/IV) + PKCS7
      4. AES-CBC with prepended IV (first 16 bytes)
      5. AES-ECB + PKCS7
    Saves raw body to debug_body.bin ONLY on complete failure.
    Raises ValueError if nothing works.
    """
    attempts: list[str] = []

    # 1 & 2 — plain protobuf
    for cls in (MajorLoginOb53, LoginReq):
        try:
            oid, tok, otyp, ptype = _try_proto(raw_body, cls)
            if oid:
                print(f"[PARSE] Plain {cls.__name__} — open_id={oid}")
                return oid, tok, otyp, ptype
        except Exception as e:
            attempts.append(f"plain-{cls.__name__}: {e}")

    # 3 — AES-CBC fixed key/IV
    if len(raw_body) % 16 == 0:
        try:
            dec = _strip_pkcs7(_aes_cbc_decrypt(raw_body))
            for cls in (MajorLoginOb53, LoginReq):
                try:
                    oid, tok, otyp, ptype = _try_proto(dec, cls)
                    if oid:
                        print(f"[PARSE] AES-CBC {cls.__name__} — open_id={oid}")
                        return oid, tok, otyp, ptype
                except Exception:
                    pass
        except Exception as e:
            attempts.append(f"AES-CBC: {e}")

    # 4 — AES-CBC prepended IV
    if len(raw_body) > 16 and len(raw_body[16:]) % 16 == 0:
        try:
            dec = _strip_pkcs7(_aes_cbc_decrypt(raw_body[16:], KEY, raw_body[:16]))
            for cls in (MajorLoginOb53, LoginReq):
                try:
                    oid, tok, otyp, ptype = _try_proto(dec, cls)
                    if oid:
                        print(f"[PARSE] AES-CBC-prepIV {cls.__name__} — open_id={oid}")
                        return oid, tok, otyp, ptype
                except Exception:
                    pass
        except Exception as e:
            attempts.append(f"AES-CBC-prepIV: {e}")

    # 5 — AES-ECB
    if len(raw_body) % 16 == 0:
        try:
            dec = _strip_pkcs7(_aes_ecb_decrypt(raw_body))
            for cls in (MajorLoginOb53, LoginReq):
                try:
                    oid, tok, otyp, ptype = _try_proto(dec, cls)
                    if oid:
                        print(f"[PARSE] AES-ECB {cls.__name__} — open_id={oid}")
                        return oid, tok, otyp, ptype
                except Exception:
                    pass
        except Exception as e:
            attempts.append(f"AES-ECB: {e}")

    # All failed — dump for offline analysis
    try:
        DEBUG_DUMP.write_bytes(raw_body)
        print(f"[DEBUG] Raw body saved → {DEBUG_DUMP.name}")
    except Exception:
        pass
    print(f"[DEBUG] All attempts failed. body_len={len(raw_body)}, hex[:48]={raw_body[:48].hex()}")
    print(f"[DEBUG] Attempts: {'; '.join(attempts)}")
    raise ValueError(f"Cannot parse MajorLogin body (len={len(raw_body)})")


# ── Payload builder ───────────────────────────────────────────────────────────
def build_majorlogin_ob53(
    open_id: str, access_token: str, platform_type: str,
    profile: dict, device_id: str,
) -> bytes:
    pt  = str(platform_type) if platform_type else "3"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    msg = MajorLoginOb53()
    msg.event_time             = now
    msg.game_name              = GAME_NAME
    msg.client_version         = CLIENT_VER
    msg.system_software        = profile["system_software"]
    msg.system_hardware        = profile["system_hardware"]
    msg.telecom_operator       = "--"
    msg.network_type           = "WIFI"
    msg.screen_width           = profile["screen_width"]
    msg.screen_height          = profile["screen_height"]
    msg.screen_dpi             = profile["screen_dpi"]
    msg.processor_details      = "ARMv8 VFPv4 NEON"
    msg.memory                 = profile["memory"]
    msg.gpu_renderer           = profile["gpu_renderer"]
    msg.gpu_version            = profile["gpu_version"]
    msg.unique_device_id       = device_id
    msg.client_ip              = CLIENT_IP
    msg.language               = CLIENT_LANG
    msg.open_id                = open_id
    msg.open_id_type           = pt
    msg.device_type            = "Handheld"
    msg.device_model           = profile["device_model"]
    msg.country                = CLIENT_COUNTRY
    msg.access_token           = access_token
    msg.platform_sdk_id        = 1
    msg.internal_storage_total = 243582
    msg.internal_storage_available = 38205
    msg.unk_70                 = 2
    msg.login_by               = 4
    msg.reg_avatar             = 1
    msg.library_token          = "AndroidDevice"
    msg.channel_type           = 3
    msg.cpu_type               = 1
    msg.client_version_code    = CLIENT_VER_CODE
    msg.unk_85                 = 3
    msg.graphics_api           = GRAPHICS_API
    msg.supported_astc_bitset  = 255
    msg.login_open_id_type     = 3
    msg.loading_time           = 24903
    msg.release_channel        = "android"
    msg.extra_info             = EXTRA_INFO
    msg.if_push                = 1
    msg.is_vpn                 = 1
    msg.origin_platform_type   = pt
    msg.primary_platform_type  = pt
    msg.unk_102                = UNK_102_OB53
    return msg.SerializeToString()


def ob53_request_headers(access_token: str, profile: dict) -> dict:
    return {
        "Accept":           "*/*",
        "Accept-Encoding":  "gzip, deflate, br",
        "Accept-Language":  "vi-VN,vi;q=0.9",
        "Authorization":    f"Bearer {access_token}",
        "Connection":       "keep-alive",
        "Content-Type":     "application/x-www-form-urlencoded",
        "Host":             TARGET_HOST,
        "ReleaseVersion":   RELEASE_VER,
        "User-Agent":       profile["user_agent"],
        "X-GA":             "v1 1",
        "X-Unity-Version":  "2022.3.47f1",
    }


# ── Spoofed login POST (with 1 retry on timeout) ──────────────────────────────
def send_spoofed_login(
    target_url: str,
    encrypted_body: bytes,
    headers: dict,
    retries: int = 2,
) -> tuple:
    h = {**headers, "Content-Length": str(len(encrypted_body))}
    last_exc: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            resp = requests.post(
                target_url, data=encrypted_body,
                headers=h, verify=False, timeout=20,
            )
            out_h: dict[str, str] = {}
            for k, v in resp.headers.items():
                kl = k.lower()
                if kl in HOP_BY_HOP or kl in ("content-encoding",):
                    continue
                out_h[k] = v
            out_h["Content-Length"] = str(len(resp.content))
            return resp.status_code, resp.content, out_h
        except requests.Timeout as e:
            last_exc = e
            print(f"[BYPASS] Attempt {attempt}/{retries} timed out — retrying…")
        except Exception as e:
            last_exc = e
            break
    raise RuntimeError(f"send_spoofed_login failed after {retries} attempts: {last_exc}")


# ── mitmproxy addon ───────────────────────────────────────────────────────────
class MajorLoginInterceptor:
    """mitmproxy addon — intercepts /MajorLogin traffic only."""

    def request(self, flow: http.HTTPFlow) -> None:
        try:
            if flow.request.method.upper() != "POST":
                return
            if "/MajorLogin" not in flow.request.path:
                return

            target_url = flow.request.url
            raw        = flow.request.content
            print(f"[INTERCEPT] POST /MajorLogin → {target_url}")

            open_id: str
            access_token: str
            pt: str

            login_orig = _try_parse_loginreq(raw)
            if login_orig:
                access_token = login_orig.login_token
                open_id      = login_orig.open_id
                pt           = str(login_orig.open_id_type or "3")
                print(f"[PARSE] LoginReq — open_id={open_id} | type={pt} | ver={login_orig.client_version}")
            else:
                open_id, access_token, open_id_type, platform_type = extract_credentials(raw)
                pt = platform_type or open_id_type or "3"
                print(f"[PARSE] Fallback — open_id={open_id} | platform={pt}")

            flow.metadata["login_creds"] = {
                "open_id":      open_id,
                "access_token": access_token,
                "platform":     pt,
            }

            log_access_token(open_id, access_token, platform=pt)

            profile   = random.choice(DEVICE_PROFILES)
            device_id = str(uuid.uuid4())
            print(f"[BYPASS] Profile: {profile['device_model']} | device_id: {device_id[:8]}…")

            plain          = build_majorlogin_ob53(open_id, access_token, pt, profile, device_id)
            encrypted_body = aesUtils.encrypt_aes_cbc(plain)
            hdrs           = ob53_request_headers(access_token, profile)
            print(f"[BYPASS] Sending {len(encrypted_body)}B AES-encrypted OB53 payload")

            status_code, resp_bytes, out_headers = send_spoofed_login(
                target_url, encrypted_body, hdrs
            )

            flow.response = http.Response.make(status_code, resp_bytes, out_headers)
            if status_code != 200:
                print(f"[BYPASS] HTTP {status_code} — resp[:120]={resp_bytes[:120]!r}")
            else:
                print(f"[BYPASS] OK — 200, {len(resp_bytes)} bytes")

        except Exception as e:
            print(f"[ERROR] request handler: {e}")

    def response(self, flow: http.HTTPFlow) -> None:
        try:
            if flow.request.method.upper() != "POST":
                return
            if "majorlogin" not in flow.request.path.lower():
                return
            if flow.response.status_code != 200:
                return

            resp_bytes = flow.response.content
            uid_str: str | None = None

            try:
                dec = aesUtils.decrypt_aes_cbc(resp_bytes)
                res = MajorLoginResOb53()
                res.ParseFromString(dec)
                if res.account_uid:
                    uid_str = str(res.account_uid)
            except Exception:
                pass

            if not uid_str:
                try:
                    decoded = protoUtils.decode_protobuf(resp_bytes, getUID)
                    uid_str = str(decoded.uid) if decoded.uid else None
                except Exception:
                    pass

            if not uid_str or uid_str == "0":
                print("[WARN] Could not extract UID from response — skipping whitelist check")
                return

            print(f"[CHECK] UID: {uid_str}")
            result     = checkUIDAccess(uid_str)
            is_allowed = result["allowed"]
            reason     = result["reason"]

            creds = flow.metadata.get("login_creds", {})
            log_access_token(
                open_id      = creds.get("open_id",      ""),
                access_token = creds.get("access_token", ""),
                platform     = creds.get("platform",     ""),
                uid          = uid_str,
                status       = "GRANTED" if is_allowed else "DENIED",
            )

            if is_allowed:
                print(f"[ACCESS GRANTED] UID {uid_str} — {reason}")
            else:
                print(f"[ACCESS DENIED]  UID {uid_str} — {reason}")
                block_msg = (
                    "[d4a7aa]\nACCESS DENIED\n\n"
                    f"[FFFFFF]UID [FF0000]{uid_str}[FFFFFF] is not authorized.\n"
                    f"[FFFFFF]Reason: {reason}\n"
                    "[FFFFFF]Powered by Enzo UID Validation Module.\n[d4a7aa] "
                )
                flow.response.content     = block_msg.encode("utf-8")
                flow.response.status_code = 400

        except Exception as e:
            print(f"[ERROR] response handler: {e}")


# ── Helpers used in request() ─────────────────────────────────────────────────
def _try_parse_loginreq(raw: bytes) -> LoginReq | None:
    """Try plain then AES-CBC-decrypted LoginReq."""
    try:
        r = LoginReq()
        r.ParseFromString(raw)
        if r.open_id:
            return r
    except Exception:
        pass
    if len(raw) % 16 == 0:
        try:
            dec = _strip_pkcs7(_aes_cbc_decrypt(raw))
            r   = LoginReq()
            r.ParseFromString(dec)
            if r.open_id:
                return r
        except Exception:
            pass
    return None


# ── mitmproxy entry point ─────────────────────────────────────────────────────
addons = [MajorLoginInterceptor()]
save_mitmproxy_cert()

if __name__ == "__main__":
    mitmdump([
        "-s", __file__,
        "-p", str(PROXY_PORT),
        "--set", "block_global=false",
        "--allow-hosts", TARGET_HOST,
    ])
