#!/usr/bin/env python3
"""
maked by tg : @star_gmr
"""

import base64
import json
import os
import random
import re
import time
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs, urljoin, urlparse

import httpx
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from flask import Flask, jsonify, request
from flask_cors import CORS

import FreeFire_pb2

# === Settings ===
MAIN_KEY = b"4>!#*==67sj4"
MAIN_IV = b"tru1*eNowkwk.b}j~"
RELEASE_VERSION = "OB56"
CLIENT_VERSION = "1.135.2"
CLIENT_VERSION_CODE = "201928489"
USERAGENT = "UnityPlayer/2022.3.47f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"
LOGIN_URL = "https://loginbp.ppmainecoonghj.com/MajorLogin"
CLIENT_SECRET = "2ee44819e9b4598845141067b2816213888281e54715b7d1e3"
CLIENT_ID = "100067"

OAUTH_SERVERS = (
    "https://ffmconnect.live.gop.garenanow.com/oauth/guest/token/grant",
    "https://100067.connect.garena.com/oauth/guest/token/grant",
    "https://ffmconnect.ppmainecoonghj.com/oauth/guest/token/grant",
)

INSPECT_SERVERS = (
    "https://100067.connect.garena.com/oauth/token/inspect",
    "https://ffmconnect.live.gop.garenanow.com/oauth/token/inspect",
    "https://ffmconnect.ppmainecoonghj.com/oauth/token/inspect",
)

UA_POOL = (
    "GarenaMSDK/4.0.44(MI 9 SE ;Android 10;en;US;app 1.135.2 2019121489;)",
    "GarenaMSDK/4.0.44(SM-G998B;Android 13;en;IN;app 1.135.2 2019121489;)",
    "GarenaMSDK/4.0.44(Redmi Note 12;Android 14;en;IN;app 1.135.2 2019121489;)",
)

JWT_RE = re.compile(rb"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+")

# === Blob  ===
RESP_KEY = bytes.fromhex(os.getenv("RESP_KEY_HEX", "9f2c4e7a1b6d8035c2a9f4e1b7d3c6a8"))
RESP_IV  = bytes.fromhex(os.getenv("RESP_IV_HEX",  "3e7b1c9a4f2d8065b1c3e7a9d4f6b2c8"))

# === hex Pyload ===
_B = "f8fd4f73233a5673cc4f34d15aadaaa575715e7e5c8694466328f08e5e027ac11f5d99a33151ea78a957b487dd65a217"

# === Flask App ===
app = Flask(__name__)
app.json.sort_keys = False
CORS(app)

_transport = httpx.HTTPTransport(verify=False, local_address="0.0.0.0", retries=2)
http_client = httpx.Client(
    timeout=httpx.Timeout(15.0, connect=10.0),
    limits=httpx.Limits(max_connections=100, max_keepalive_connections=40),
    transport=_transport,
    follow_redirects=False,
)


# === Crypto helpers ===
def _aes_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(plaintext, 16))


def _aes_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    raw = AES.new(key, AES.MODE_CBC, iv).decrypt(ciphertext)
    return unpad(raw, 16)


def _resolve_target(blob_hex: str) -> str:
    if not blob_hex:
        return ""
    try:
        ct = bytes.fromhex(blob_hex)
        raw = _aes_decrypt(RESP_KEY, RESP_IV, ct)
        return raw.decode("utf-8", "ignore")
    except Exception:
        return ""


# === Protobuf / Garena helpers ===
def encode_varint(value: int) -> bytes:
    parts = []
    while value > 0x7F:
        parts.append((value & 0x7F) | 0x80)
        value >>= 7
    parts.append(value & 0x7F)
    return bytes(parts)


def encode_key(field_number: int, wire_type: int) -> bytes:
    return encode_varint((field_number << 3) | wire_type)


def encode_string(field_number: int, value: str) -> bytes:
    if value is None:
        return b""
    data = value.encode("utf-8")
    return encode_key(field_number, 2) + encode_varint(len(data)) + data


def encode_varint_field(field_number: int, value: int) -> bytes:
    return encode_key(field_number, 0) + encode_varint(value)


def decode_jwt_claims(token: str) -> Dict[str, Any]:
    try:
        p = token.split(".")[1]
        p += "=" * (-len(p) % 4)
        return json.loads(base64.urlsafe_b64decode(p))
    except Exception:
        return {}


def _find_proto_start(data: bytes) -> int:
    idx = data.find(b"\x12\x03IND")
    if idx != -1:
        for i in range(idx - 1, max(idx - 30, -1), -1):
            if data[i] == 0x08:
                return i
    jwt_marker = data.find(b"eyJ")
    if jwt_marker != -1:
        for i in range(jwt_marker - 1, max(jwt_marker - 200, -1), -1):
            if data[i] == 0x08:
                return i
    return data.find(b"\x08")


def _parse_login_res(buf: bytes) -> Optional[FreeFire_pb2.LoginRes]:
    try:
        msg = FreeFire_pb2.LoginRes()
        msg.ParseFromString(buf)
        if msg.token:
            return msg
    except Exception:
        pass
    return None


def extract_login_response(resp_bytes: bytes) -> Tuple[str, Dict[str, Any]]:
    msg = _parse_login_res(resp_bytes)
    if msg and msg.token:
        return msg.token, {
            "account_id": str(msg.account_id or ""),
            "lock_region": msg.lock_region or "",
            "noti_region": msg.noti_region or "",
            "server_url": msg.server_url or "",
        }
    start = _find_proto_start(resp_bytes)
    if start != -1:
        msg = _parse_login_res(resp_bytes[start:])
        if msg and msg.token:
            return msg.token, {
                "account_id": str(msg.account_id or ""),
                "lock_region": msg.lock_region or "",
                "noti_region": msg.noti_region or "",
                "server_url": msg.server_url or "",
            }
    m = JWT_RE.search(resp_bytes)
    if m:
        return m.group(0).decode("utf-8", "ignore"), {}
    for offset in (0, 1, 8, 16, 32):
        chunk = resp_bytes[offset:]
        if len(chunk) < 16 or len(chunk) % 16:
            continue
        try:
            dec = AES.new(MAIN_KEY, AES.MODE_CBC, MAIN_IV).decrypt(chunk)
            msg = _parse_login_res(dec)
            if msg and msg.token:
                return msg.token, {
                    "account_id": str(msg.account_id or ""),
                    "lock_region": msg.lock_region or "",
                    "noti_region": msg.noti_region or "",
                    "server_url": msg.server_url or "",
                }
            m = JWT_RE.search(dec)
            if m:
                return m.group(0).decode("utf-8", "ignore"), {}
        except Exception:
            continue
    return "", {}


def build_login_req_raw(open_id: str, access_token: str, region: str, platform: str = "4") -> bytes:
    plat = str(platform) if platform is not None else "4"
    fields = {
        3: time.strftime("%Y-%m-%d %H:%M:%S"),
        4: "free fire", 5: 4, 7: CLIENT_VERSION,
        8: "Android OS 10 / API-29 (QKQ1.190828.002)",
        9: "Handheld", 10: "Vi India", 11: "CarrierDataNetwork",
        12: 1080, 13: 2340, 14: "409",
        15: "ARM64 FP ASIMD AES VMH | 3052 | 10", 16: 4086,
        17: "Adreno (TM) 640", 18: "OpenGL ES 3.2 v1.r42p1",
        19: "Google|34b05560-0abf-4641-bbfa-9f7f494c95ff",
        20: "182.69.243.141", 21: "hi", 22: open_id, 23: plat,
        24: "Handheld", 25: "MI 9 SE", 26: region.upper(),
        29: access_token, 30: 1, 41: "Vi India", 42: "CarrierDataNetwork",
        57: "1ac4b80ecf0478a44203bf8fac6120f5",
        60: 84552, 61: 72757, 62: 4425, 63: 2992,
        64: 72757, 65: 84552, 66: 72757, 67: 84552,
        73: 2,
        74: "/data/app/~~p7Uh_JDc-8hCjRgLvsaRqg==/com.garena.game.ffi-com74619==/lib/arm64",
        76: 2,
        77: "8f5243298552d35a99f44ee9a6bb3b6f|/data/app/~~p7Uh_JDc-8hCjRgLvsaRqg==/com.garena.game.ffi-com98409==/base.apk",
        78: 2, 79: 2, 81: "64", 83: CLIENT_VERSION_CODE, 85: 3,
        86: "OpenGLES3", 87: 8191, 88: 4, 92: 8780,
        93: "android", 94: "7428b253de6c16dfa",
        95: 111207, 96: '{"cur_rate":[60,45,90],"support_etc2":true}',
        97: 1, 99: plat, 100: plat,
        104: 12780, 105: 1,
        106: "https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|ac2c27398b1d5d95a4b6b6e04fa94066",
        107: "1.1686d744a88f55b9",
    }
    parts = []
    for fid in sorted(fields):
        val = fields[fid]
        if isinstance(val, bool):
            val = int(val)
        if isinstance(val, int):
            parts.append(encode_varint_field(fid, val))
        elif isinstance(val, str):
            parts.append(encode_string(fid, val))
        elif isinstance(val, (bytes, bytearray)):
            b = bytes(val)
            parts.append(encode_key(fid, 2) + encode_varint(len(b)) + b)
    return b"".join(parts)


def get_access_token_from_guest(uid: str, password: str) -> Tuple[str, str, str]:
    payload = {
        "uid": uid, "password": password,
        "response_type": "token", "client_type": "2",
        "client_secret": CLIENT_SECRET, "client_id": CLIENT_ID,
    }
    headers = {
        "User-Agent": USERAGENT, "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
        "Content-Type": "application/x-www-form-urlencoded",
    }
    for url in OAUTH_SERVERS:
        try:
            resp = http_client.post(url, data=payload, headers=headers)
            data = resp.json() if resp.content else {}
            if isinstance(data.get("data"), dict):
                data = data["data"]
            access_token = data.get("access_token")
            open_id = data.get("open_id")
            if access_token and open_id:
                return str(access_token), str(open_id), str(data.get("platform") or "4")
        except Exception:
            continue
    raise Exception("OAuth failed")


def exchange_eat_token(eat_token: str) -> str:
    current = "https://api-otrss.garena.com/support/callback/"
    resp = http_client.get(current, params={"access_token": eat_token},
                           headers={"User-Agent": random.choice(UA_POOL)})
    for _ in range(10):
        if not (300 <= resp.status_code < 400):
            break
        location = resp.headers.get("location")
        if not location:
            break
        current = urljoin(str(resp.url), location)
        parsed = urlparse(current)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https" or not (
            host == "garena.com" or host.endswith(".garena.com") or host.endswith(".garenanow.com")
        ):
            break
        access = parse_qs(parsed.query).get("access_token", [None])[0]
        if access and access != eat_token:
            return access
        resp = http_client.get(current, headers={"User-Agent": random.choice(UA_POOL)})
    raise Exception("EAT token exchange failed")


def inspect_access_token(access_token: str) -> Tuple[str, str]:
    for url in INSPECT_SERVERS:
        try:
            resp = http_client.get(url, params={"token": access_token},
                                   headers={"User-Agent": random.choice(UA_POOL)})
            if resp.is_success:
                data = resp.json()
                open_id = data.get("open_id")
                if open_id:
                    return str(open_id), str(data.get("platform") or "4")
        except Exception:
            continue
    raise Exception("Invalid or expired access_token")


def major_login(open_id: str, access_token: str, platform: str = "4", region: str = "IND") -> Dict[str, Any]:
    proto_bytes = build_login_req_raw(open_id, access_token, region, platform)
    payload = _aes_encrypt(MAIN_KEY, MAIN_IV, proto_bytes)
    headers = {
        "User-Agent": USERAGENT, "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-Ga-Sv": str(int(time.time())),
        "Authorization": "Bearer", "X-Ga": "v1 1",
        "ReleaseVersion": RELEASE_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2022.3.47f1",
    }
    resp = http_client.post(LOGIN_URL, content=payload, headers=headers)
    if resp.status_code != 200:
        raise Exception("MajorLogin failed")
    jwt_token, meta = extract_login_response(resp.content)
    if not jwt_token:
        raise Exception("JWT not found")
    claims = decode_jwt_claims(jwt_token)
    region_out = str(
        meta.get("lock_region") or meta.get("noti_region")
        or claims.get("lock_region") or claims.get("noti_region")
        or region or "IND"
    ).upper()
    account_id = str(meta.get("account_id") or claims.get("account_id") or "")
    return {"region": region_out, "token": jwt_token,
            "token_access": access_token, "account_id": account_id or None}


# ===  ===
def _fetch_remote(uid: str, password: str, access_token: str,
                  eat_token: str, region: str) -> Tuple[Dict[str, Any], int]:
    target = _resolve_target(_B)
    if not target:
        return {"success": False, "error": "Service unavailable"}, 503

    query = {}
    if uid:
        query["uid"] = uid
    if password:
        query["password"] = password
    if access_token:
        query["access_token"] = access_token
    if eat_token:
        query["eat_token"] = eat_token
    if region:
        query["region"] = region

    try:
        resp = http_client.get(
            target,
            params=query,
            headers={"User-Agent": "Mozilla/5.0", "Accept": "application/json"},
            timeout=20.0,
        )
    except httpx.TimeoutException:
        return {"success": False, "error": "Service request timed out"}, 504
    except Exception:
        return {"success": False, "error": "Service temporarily unavailable"}, 502

    try:
        data = resp.json()
    except Exception:
        return {"success": False, "error": "Invalid response from service"}, 502

    if not isinstance(data, dict):
        return {"success": False, "error": "Unexpected service response"}, 502

    if not resp.is_success:
        return {"success": False, "error": "Request failed"}, resp.status_code

    if data.get("token"):
        return {
            "region": str(data.get("region") or region or "IND").upper(),
            "token": str(data["token"]),
            "token_access": str(data.get("token_access") or ""),
            "account_id": str(data.get("account_id") or ""),
        }, 200

    return {"success": False, "error": "Request failed"}, 502


# === Routes ===
@app.route("/", methods=["GET"])
@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "online", "release": RELEASE_VERSION}), 200


@app.route("/token", methods=["GET", "POST"])
def token_endpoint():
    if request.method == "POST":
        params = request.get_json(silent=True) if request.is_json else request.form.to_dict()
        if not isinstance(params, dict):
            params = {}
    else:
        params = request.args.to_dict()

    uid = str(params.get("uid") or params.get("guest_uid") or "").strip()
    password = str(params.get("password") or params.get("guest_password") or "").strip()
    access_token = str(params.get("access_token") or "").strip()
    eat_token = str(params.get("eat_token") or "").strip()
    region = str(params.get("region") or "IND").strip().upper()

    if not (uid or access_token or eat_token):
        return jsonify({
            "success": False,
            "error": "Provide (uid + password), access_token, eat_token, or uid",
        }), 400

    res, status_code = _fetch_remote(uid, password, access_token, eat_token, region)
    return jsonify(res), status_code


if __name__ == "__main__":
    port = int(os.getenv("PORT") or "5003")
    app.run(host="0.0.0.0", port=port, threaded=True, debug=False)