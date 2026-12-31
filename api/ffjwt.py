"""Free Fire OB56 JWT / access-token API - Vercel Python serverless function.

Endpoints:
  GET  /api/token?uid=<guest uid>&password=<guest password>
  GET  /api/ffjwt?uid=<guest uid>&password=<guest password>
  GET  /api/public/token?uid=<uid>&password=<password>
  GET  /token?uid=<uid>&password=<password>
  POST /api/token  JSON {"uid":"...","password":"..."} or form-encoded
  GET  /health or / or /api/token with no params -> health JSON

Response matches craftland.py's remote_token parser:
  {
    "status": "success",
    "uid": "...", "open_id": "...",
    "access_token": "...", "token_access": "...",
    "token": "<OB56 JWT>",
    "account_id": 123, "region": "PK",
    "server": "https://clientbp.ppmainecoonghj.com",
    "nickname": "...", "expires_in": 28790, "platform": 4,
    "release_version": "OB56", "client_version": "1.135.11"
  }

Flow: live ver.php config -> Garena guest token:grant -> OB56 PK MajorLogin
(AES-128-CBC with OB56 first-block mask + captured GGRE blobs) -> optional
GetLoginData for nickname.
"""

import json
import os
import random
import ssl
import string
import struct
import time
import uuid
from datetime import datetime
from urllib.parse import parse_qs

import requests
import urllib3
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ---------------------------------------------------------------------------
# Constants (live-verified OB56 PK, same values as craftland.py)
# ---------------------------------------------------------------------------
VERSION_URL = os.environ.get("FF_VERSION_URL", "https://version.ggwhitehawk.com").rstrip("/")
VERSION_QUERY = (
    "version=1.135.3&lang=en&device=android&channel=android&appstore=googleplay"
    "&region=PK&release_version=OB56&whitelist_version=1.9.0&whitelist_sp_version=1.0.0"
    "&device_name=OnePlus%20NE2210"
    "&device_CPU=x86-64%20SSE3%20SSE4.1%20SSE4.2%20AVX%20AVX2"
    "&device_GPU=Adreno%20%28TM%29%20750&device_mem=5944"
)

AES_KEY = bytes([52, 62, 33, 63, 68, 77, 70, 42, 52, 85, 43, 58, 84, 36, 46, 52])
AES_IV = bytes([116, 114, 117, 49, 42, 101, 78, 33, 116, 73, 67, 47, 98, 127, 107, 126])

CLIENT_ID = 100067
CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"

PK_FIELD_102 = bytes.fromhex("17511740550e0d0849035a4d5950125d423a0d565d50087e035e200c555f3b5a5263")
PK_DEFAULT_106 = (
    "https://dl.bs.freefiremobile.com/live/ABHotUpdates/|"
    "https://core-bs.freefiremobile.com/live/ABHotUpdates/|"
    "e5ea19d4def411e51c9cf6d13cfbda5c"
)
PK_DEFAULT_107 = "1.35c96d653ab5d652"
DEFAULT_LOGIN_URL = os.environ.get("FF_LOGIN_URL", "https://loginbp.ppmainecoonghj.com/")
DEFAULT_GOP_URL = os.environ.get("FF_GOP_URL", "https://100067.connect.garena.com")
DEFAULT_CLIENT_VERSION = os.environ.get("FF_GAME_VERSION", "1.135.11")
DEFAULT_RELEASE_VERSION = os.environ.get("FF_RELEASE_VERSION", "OB56")

GGRE_ML = bytes.fromhex(
    "4747524501010100860200000cbada631d1159e73e176bd8d4e772dd89c3e987d3330cb56a2a"
    "3269718c7ea364d4d189799586a182b38aaaddab3a5698953f7ca5970cf8d97396183ae0457d"
    "62c932e95825dc57aa053d2f1672fe621cc7c53138effbdc73b8504262838ee4dab09efebe9a"
    "be26b5f06a324c30d01f46b1d86935e48af129b0a00ce68bb4ff5837bffcb71b6813fcbb69f1"
    "ef19f25a1a66a3052650bde9e5e219846bca1d4ca3b7e1577c9876a2e84eae6c932f27230ea4"
    "4a80fe3cf8f9d0b7ea069d4382e9f60ea5375edb475519e3923ed98f671c5f288914f3c31467"
    "52163550dbf900beeca30767b7d53768d5fe6e1587ea7ac6fccafebf603bff2889d900404230"
    "b2112d2979b4525475f05eb1edaba497c40a8e6f693e646d99745b0ab9a3e3b8ed3b4c5cd014"
    "44b37b13186a868b7d7dae90d6c68cfc1357a37bf08c7616b40c43dd0718dc5b43b0bd567c94"
    "fa8d246792d5917791a3c1946d5143bcac4a16752b03778f91a438bedc92460e824fe57b83dd"
    "8aba8975114c32e87247b0db4418c4144dc82d4fa6905cf459ae70c5dbf763be91ffc87a5edc"
    "27b1b9b225f547cfe4a99a68ee1ea99955f772317d87bbd7978e00e031f4303443bb651fb228"
    "a6b3f1f88ab14f817af6a81eec0a039668c73322b301126c67c9b7e3267359214c11a28a163d"
    "46e67d3bd3bc681bfe83a40ddb3e13afae0ce849a22c44ee6b53ada8b7960b612dc4b8b04bed"
    "e2ebdb114cab00e847ff9156cf3478b5774c74816184ffa9de6f3b6d330b010f92baf01ee057"
    "5ec1b02237cbdf7a1ac8693db8d2e37eb2976a414dc791df8882bf34cd8b81b34c5fcc8afb4f"
    "c0097573cdbee333f197f1f56bffccb7f62366770ce864e5302b4f82541b7cc4a7830320a555"
    "0068e45646dbd605bc15c225d3c4c4a5cf65d6ca5025ef341e4b664d4ca881e25fd455a9e9b5"
    "1ba3023ecb47604bee28db7238a0"
)

GGRE_LD = bytes.fromhex(
    "474752450101010086020000f287439669ef908ec5add2af70863192d5e6642dc815e7625645"
    "07b2f9d8d2b663df58b7378f75929b49f6f58f8a4ebed97ce117ead65f0cf8d1696b103aa308"
    "2aed0aa2964c68da33c83d84242e06dc1f924aa53fd55bcdb03bd71d420566589b4323146f1b"
    "0c148269469ca2ae07a4b1848563100e0e040be38a831cf826786a7daa238d7ccbd694e46921"
    "cb33f5a147749ece50befbb8cc581293a6216ef0d89e1247e7582f3b9d16d13611844560f58a"
    "529145b1073edbe05d2a024b345d9aa64ef5e18c652bf2aa52e9266be301a9db701a335e7002"
    "dbec2a24a39940f15c2e601900c8803c2d5f58c7695e8eeb719a15be4f65444e5a8ed7f599d6"
    "016b3ab0a101a23c01dce87c05ad06b13b56633f47eb742a7ccd42d4abe7a0edbaf9cdde38c6"
    "a517a1ac7e37a2d61fb08cfaa2f00095170d41c117a6e4d239d61587b1a1823f7589c7a97ec4"
    "4dbc14475bbbce822e715793079a1baa4f629c8a0a4162a8ae6d37903dc035bae698f4872540"
    "0dc68f5be2f15f213383a02c22e1bf786311ab0ee8124d2ad46e6589d9953f1fe68e0de3a2d3"
    "ea33dd99b7e7c9031a554c3629f55f62729e37979ec2fcf121d49dae33837539ec3bf9ba35a3"
    "f77b5c4ba34fa9d1e8247df7ccadba0c06f33c0bc542ec56457056521c1a48b51bbfbe53e0d1"
    "18a2cf7d85f34b2959cb851a0c39fba1c1c9e98fc0d31395bc2889de299c78b5aa9dddf91131"
    "43185d99e4ddd29c3494bb1add1927cbd581652646d0f1fec1f79480c515fa808931697a73a9"
    "cbe3f6d8e2db40cffc4809c53027e4097e530b6b69cc050c763625fed8431878eb8c21734d6d"
    "7c76df97cca962a6c66a00b8a68946052bb53a7a96dca958df93dc1d7787fda3fd2715375782"
    "86bc5c24d618c696ac7353c9b4fb18795a6a7eea900b02706c13e5e7efae44d344bd5b66c595"
    "51031bf82691471767e4200b0f43"
)

_VER_CACHE = {"at": 0.0, "data": None}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _random_mac():
    return "02:%02x:%02x:%02x:%02x:%02x" % tuple(random.randint(0, 255) for _ in range(5))


def _random_datadome():
    chars = string.ascii_letters + string.digits + "~_-.!*'()"
    return "".join(random.choice(chars) for _ in range(random.randint(150, 200)))


def _varint(n):
    if n < 0:
        n &= 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            break
    return bytes(out)


def encode_protobuf(data):
    """Minimal protobuf encoder: int / bool / str / bytes / dict."""
    out = bytearray()
    if not isinstance(data, dict):
        return b""
    for k, v in data.items():
        f = int(k)
        items = v if isinstance(v, list) else [v]
        for item in items:
            if isinstance(item, bool):
                item = int(item)
            if isinstance(item, int):
                out += _varint((f << 3) | 0) + _varint(item)
            elif isinstance(item, str):
                bb = item.encode("utf-8")
                out += _varint((f << 3) | 2) + _varint(len(bb)) + bb
            elif isinstance(item, (bytes, bytearray)):
                bb = bytes(item)
                out += _varint((f << 3) | 2) + _varint(len(bb)) + bb
            elif isinstance(item, dict):
                sub = encode_protobuf(item)
                out += _varint((f << 3) | 2) + _varint(len(sub)) + sub
    return bytes(out)


def decode_protobuf(data):
    """Minimal protobuf decoder. LEN fields are returned as raw bytes."""
    result = {}
    pos = 0
    n = len(data)
    try:
        while pos < n:
            tag = 0
            shift = 0
            while True:
                b = data[pos]
                pos += 1
                tag |= (b & 0x7F) << shift
                shift += 7
                if not (b & 0x80) or shift >= 70:
                    break
            if b & 0x80:
                break
            field_num = tag >> 3
            wire = tag & 0x07
            if field_num == 0:
                break
            if wire == 0:
                val = 0
                shift = 0
                while True:
                    b = data[pos]
                    pos += 1
                    val |= (b & 0x7F) << shift
                    shift += 7
                    if not (b & 0x80) or shift >= 70:
                        break
                value = val
            elif wire == 1:
                value = data[pos:pos + 8]
                pos += 8
            elif wire == 2:
                ln = 0
                shift = 0
                while True:
                    b = data[pos]
                    pos += 1
                    ln |= (b & 0x7F) << shift
                    shift += 7
                    if not (b & 0x80) or shift >= 70:
                        break
                if pos + ln > n:
                    break
                value = bytes(data[pos:pos + ln])
                pos += ln
            elif wire == 5:
                value = data[pos:pos + 4]
                pos += 4
            else:
                break
            if field_num in result:
                if isinstance(result[field_num], list):
                    result[field_num].append(value)
                else:
                    result[field_num] = [result[field_num], value]
            else:
                result[field_num] = value
    except Exception:
        pass
    return result


def _text(val):
    if isinstance(val, (bytes, bytearray)):
        return bytes(val).decode("utf-8", "replace")
    if isinstance(val, str):
        return val
    return ""


def encrypt_aes(data):
    padded = bytearray(pad(data, 16))
    # OB56 wire quirk: bytes 10..15 of the first block are XOR-masked before CBC.
    for idx, mask in zip(range(10, 16), (0, 1, 0, 2, 1, 0)):
        padded[idx] ^= mask
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(bytes(padded))


# ---------------------------------------------------------------------------
# Garena HTTP calls
# ---------------------------------------------------------------------------
def fetch_version_config():
    now = time.time()
    if _VER_CACHE["data"] and now - _VER_CACHE["at"] < 300:
        return _VER_CACHE["data"]
    cfg = None
    try:
        headers = {
            "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "*/*",
            "X-GA-SV": str(int(time.time())),
            "X-Unity-Version": "2018.4.12f1",
        }
        r = requests.get(
            f"{VERSION_URL}/live/ver.php?{VERSION_QUERY}",
            headers=headers, timeout=5, verify=False,
        )
        if r.status_code == 200:
            j = r.json()
            gop_raw = str(j.get("gop_url") or "")
            gop_urls = [u.strip() for u in gop_raw.split(";") if u.strip()]
            cdn = j.get("cdn_url") or ""
            ab = j.get("abhotupdate_cdn_url") or ""
            gamevar_md5 = __import__("hashlib").md5((j.get("gamevar") or "").encode("utf-8")).hexdigest()
            cfg = {
                "game_version": j.get("remote_version") or DEFAULT_CLIENT_VERSION,
                "release_version": j.get("latest_release_version") or DEFAULT_RELEASE_VERSION,
                "login_url": (j.get("server_url") or DEFAULT_LOGIN_URL),
                "gop_url": (gop_urls[0] if gop_urls else DEFAULT_GOP_URL),
                "field_106": f"{cdn}|{ab}|{gamevar_md5}",
                "vercfg_sign": j.get("vercfg_sign") or PK_DEFAULT_107,
            }
            if cfg["login_url"] and not cfg["login_url"].endswith("/"):
                cfg["login_url"] += "/"
    except Exception:
        cfg = None
    if not cfg or not cfg.get("login_url"):
        cfg = {
            "game_version": DEFAULT_CLIENT_VERSION,
            "release_version": DEFAULT_RELEASE_VERSION,
            "login_url": DEFAULT_LOGIN_URL,
            "gop_url": DEFAULT_GOP_URL,
            "field_106": PK_DEFAULT_106,
            "vercfg_sign": PK_DEFAULT_107,
        }
    _VER_CACHE.update({"at": now, "data": cfg})
    return cfg


def grant_token(uid, password, gop_url, game_version):
    url = gop_url.rstrip("/") + "/api/v2/oauth/guest/token:grant"
    data = {
        "uid": int(uid),
        "password": str(password),
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "client_type": 2,
        "response_type": "token",
    }
    headers = {
        "User-Agent": f"GarenaMSDK/4.0.42(SM-E135F ;Android 14;en;GB;app {game_version} 2019118332;)",
        "Content-Type": "application/json; charset=utf-8",
        "Accept": "application/json",
        "Cookie": f"datadome={_random_datadome()}",
    }
    try:
        r = requests.post(url, headers=headers, json=data, timeout=15, verify=False)
    except requests.RequestException as e:
        return None, f"grant request error: {type(e).__name__}: {str(e)[:100]}"
    try:
        j = r.json()
    except Exception:
        return None, f"grant http_{r.status_code} bad_json"
    if r.status_code != 200:
        msg = (j.get("message") or j.get("msg") or "") if isinstance(j, dict) else ""
        return None, f"grant http_{r.status_code}" + (f" {str(msg)[:120]}" if msg else "")
    if j.get("code") != 0:
        msg = j.get("message") or j.get("msg") or ""
        return None, f"grant code_{j.get('code')}" + (f" ({str(msg)[:120]})" if msg else "")
    d = j.get("data") or {}
    at = d.get("access_token")
    oid = d.get("open_id")
    if not at or not oid:
        return None, "grant missing access_token/open_id"
    return (at, oid, d.get("platform") or 4), None


def build_pk_login_payload(open_id, access_token, platform=4, version="1.135.11",
                           lang_code="en", device_id=None, is_login_data=False,
                           field_106=None, vercfg_sign=None):
    plat = 4 if platform is None else platform
    payload = {
        "3": str(datetime.now())[:-7],
        "4": "free fire",
        "5": 1,
        "7": str(version or DEFAULT_CLIENT_VERSION),
        "8": "Android OS 14 / API-34 (UQ1A.240205.11101510/ucsm.20261110.151005)",
        "9": "Handheld",
        "10": "Verizon",
        "11": "WIFI",
        "12": 1600,
        "13": 900,
        "14": "240",
        "15": "x86-64 SSE3 SSE4.1 SSE4.2 AVX AVX2 | 2865 | 6",
        "16": 5944,
        "17": "Adreno (TM) 750",
        "18": "OpenGL ES 3.1 v1",
        "19": device_id or f"Google|{uuid.uuid4()}",
        "20": "39.32.136.249",
        "21": lang_code or "en",
        "22": str(open_id),
        "23": str(plat),
        "24": "Handheld",
        "25": "OnePlus NE2210",
        "26": "PK",
        "29": str(access_token),
        "30": 1,
        "41": "Verizon",
        "42": "WIFI",
        "57": "7428b253defc164018c604a1ebbfebdf",
        "60": 50503,
        "61": 48064,
        "62": 2519,
        "63": 67,
        "64": 23128,
        "65": 25131,
        "66": 50301,
        "67": 50503,
        "73": 3,
        "74": "/data/app/~~LunlOBNjz2z3PZSHxmfOFA==/com.dts.freefireth-1UVGaCv3v3o4h4DqHuxqAA==/lib/arm",
        "76": 1,
        "77": "2005116b63d621a3d42d55a46afff998|/data/app/~~LunlOBNjz2z3PZSHxmfOFA==/com.dts.freefireth-1UVGaCv3v3o4h4DqHuxqAA==/base.apk",
        "78": 3,
        "79": 1,
        "81": "32",
        "83": ("2019121489" if str(version or "").startswith(("1.135.8", "1.135.9")) else "2019121488"),
        "85": 3,
        "86": "OpenGLES2",
        "87": 8191,
        "88": int(plat),
    }
    if is_login_data:
        payload["90"] = "Saidu Sharif"
        payload["91"] = "KP"
    payload.update({
        "92": 4870,
        "93": "android",
        "94": "KqsHT288I2FJdFkMvadRL/hwUTm4a5AkGRdz+ddvAqaIwM2YkrwfkF2orsh8QHsOtJxiZEkl7iFRk9t2xq23Hqaw0ts=",
        "95": 21111207,
        "96": '{"cur_rate":null,"support_etc2":false}',
        "97": 1,
        "98": 1,
        "99": "0" if is_login_data else str(plat),
        "100": str(plat),
        "102": PK_FIELD_102,
        "108": GGRE_LD if is_login_data else GGRE_ML,
    })
    if is_login_data:
        payload["103"] = 1
    payload.update({
        "104": 51285,
        "105": 1,
        "106": field_106 or PK_DEFAULT_106,
        "107": vercfg_sign or PK_DEFAULT_107,
    })
    return payload


def major_login(payload, cfg):
    url = cfg["login_url"].rstrip("/") + "/MajorLogin"
    headers = {
        "Accept": "*/*",
        "Authorization": "Bearer ",
        "Content-Type": "application/x-www-form-urlencoded",
        "ReleaseVersion": str(cfg["release_version"]),
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "X-Unity-Version": "2018.4.12f1",
        "X-Device-Mac": _random_mac(),
    }
    try:
        r = requests.post(url, headers=headers, data=payload, timeout=12, verify=False)
    except requests.RequestException as e:
        return None, f"MajorLogin request error: {type(e).__name__}: {str(e)[:100]}"
    if r.status_code != 200:
        return None, f"MajorLogin http_{r.status_code}"
    content = r.content
    candidates = []
    if len(content) > 64:
        candidates.append(decode_protobuf(content[64:]))
    candidates.append(decode_protobuf(content))
    decoded = next((d for d in candidates if 8 in d), None)
    if decoded is not None:
        return {
            "account_id": decoded.get(1),
            "region": _text(decoded.get(2)),
            "jwt": _text(decoded.get(8)),
            "server_url": _text(decoded.get(10)),
            "key": decoded.get(22),
            "iv": decoded.get(23),
        }, None
    error_d = next((d for d in candidates if 13 in d), None)
    f13 = error_d.get(13) if error_d else None
    msg = ""
    if isinstance(f13, (bytes, bytearray)):
        nested = decode_protobuf(bytes(f13))
        raw_msg = nested.get(4) if 4 in nested else nested.get(3)
        msg = _text(raw_msg)
    if "protection bypass" in msg.lower():
        return None, "banned: Protection Bypass"
    return None, "MajorLogin rejected" + (f": {msg[:160]}" if msg else "")


def get_nickname(login_payload, jwt, server_url, release_version):
    if not server_url:
        return None
    try:
        url = server_url.rstrip("/") + "/GetLoginData"
        headers = {
            "Accept": "*/*",
            "Authorization": f"Bearer {jwt}",
            "Content-Type": "application/x-www-form-urlencoded",
            "ReleaseVersion": str(release_version),
            "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "X-GA": "v1 1",
            "X-GA-SV": str(int(time.time())),
            "X-Unity-Version": "2018.4.12f1",
        }
        r = requests.post(url, headers=headers, data=login_payload, timeout=8, verify=False)
        if r.status_code != 200:
            return None
        d = decode_protobuf(r.content)
        nick = _text(d.get(4))
        return nick or None
    except Exception:
        return None


def jwt_claims(token):
    try:
        part = str(token).split(".")[1]
        part += "=" * (-len(part) % 4)
        import base64
        return json.loads(base64.urlsafe_b64decode(part).decode("utf-8", "replace"))
    except Exception:
        return {}


def generate_token(uid, password):
    uid = str(uid or "").strip()
    password = str(password or "").strip()
    if not uid or not password:
        return {"status": "error", "message": "uid and password are required"}, 400
    if not uid.isdigit():
        return {"status": "error", "message": "uid must be a numeric guest UID"}, 400

    cfg = fetch_version_config()
    grant, err = grant_token(uid, password, cfg["gop_url"], cfg["game_version"])
    if not grant:
        status = 429 if "http_429" in str(err) else 401
        return {"status": "error", "message": str(err or "token grant failed")}, status
    access_token, open_id, platform = grant

    device_id = f"Google|{uuid.uuid4()}"
    version = cfg["game_version"]
    release_version = cfg["release_version"]
    major_payload = build_pk_login_payload(
        open_id, access_token, platform=platform, version=version,
        lang_code="en", device_id=device_id, is_login_data=False,
        field_106=cfg["field_106"], vercfg_sign=cfg["vercfg_sign"],
    )
    login_payload = build_pk_login_payload(
        open_id, access_token, platform=platform, version=version,
        lang_code="en", device_id=device_id, is_login_data=True,
        field_106=cfg["field_106"], vercfg_sign=cfg["vercfg_sign"],
    )
    res, err = major_login(encrypt_aes(encode_protobuf(major_payload)), cfg)
    if not res:
        status = 403 if "banned" in str(err).lower() else 502
        body = {"status": "error", "message": str(err or "MajorLogin failed")}
        if str(err).lower().startswith("banned"):
            body.update({"access_token": access_token, "open_id": open_id, "uid": uid})
        return body, status

    jwt = res["jwt"]
    if not jwt:
        return {"status": "error", "message": "MajorLogin returned empty JWT"}, 502
    claims = jwt_claims(jwt)
    server_url = res.get("server_url") or claims.get("server") or ""
    exp = claims.get("exp")
    nickname = get_nickname(
        encrypt_aes(encode_protobuf(login_payload)), jwt, server_url, release_version
    )
    region = res.get("region") or claims.get("lock_region") or claims.get("noti_region") or ""
    if isinstance(region, bytes):
        region = _text(region)
    result = {
        "status": "success",
        "uid": uid,
        "open_id": open_id,
        "access_token": access_token,
        "token_access": access_token,
        "token": jwt,
        "account_id": res.get("account_id") or claims.get("account_id"),
        "region": region,
        "server": server_url,
        "nickname": nickname or claims.get("nickname"),
        "account_name": nickname or claims.get("nickname"),
        "expires_in": int(exp - time.time()) if exp else None,
        "platform": int(platform or 4),
        "release_version": release_version,
        "client_version": version,
    }
    return result, 200


# ---------------------------------------------------------------------------
# Vercel Python runtime entrypoint: WSGI app (api.ffjwt:app)
# ---------------------------------------------------------------------------
_REASONS = {
    200: "200 OK",
    400: "400 Bad Request",
    401: "401 Unauthorized",
    403: "403 Forbidden",
    404: "404 Not Found",
    405: "405 Method Not Allowed",
    429: "429 Too Many Requests",
    500: "500 Internal Server Error",
    502: "502 Bad Gateway",
}


def _wsgi_response(start_response, status, obj):
    body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    headers = [
        ("Content-Type", "application/json; charset=utf-8"),
        ("Content-Length", str(len(body))),
        ("Access-Control-Allow-Origin", "*"),
        ("Access-Control-Allow-Headers", "*"),
        ("Access-Control-Allow-Methods", "GET, POST, OPTIONS"),
        ("Cache-Control", "no-store"),
    ]
    start_response(_REASONS.get(status, f"{status} Error"), headers)
    return [body]


def _read_creds(environ):
    method = (environ.get("REQUEST_METHOD") or "GET").upper()
    params = parse_qs(environ.get("QUERY_STRING") or "")
    uid = (params.get("uid") or params.get("UID") or [""])[0].strip()
    password = (params.get("password") or params.get("pass") or params.get("pw") or [""])[0]
    if method == "POST":
        try:
            length = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            length = 0
        raw = environ["wsgi.input"].read(length) if length > 0 else b""
        ctype = (environ.get("CONTENT_TYPE") or "").lower()
        if "application/json" in ctype:
            try:
                j = json.loads(raw.decode("utf-8", "replace") or "{}")
                if isinstance(j, dict):
                    uid = uid or str(j.get("uid") or j.get("UID") or "").strip()
                    password = password or str(j.get("password") or j.get("pass") or j.get("pw") or "")
            except Exception:
                pass
        else:
            try:
                form = parse_qs(raw.decode("utf-8", "replace"))
                uid = uid or (form.get("uid") or [""])[0].strip()
                password = password or (form.get("password") or form.get("pass") or form.get("pw") or [""])[0]
            except Exception:
                pass
    return uid, password


def app(environ, start_response):
    method = (environ.get("REQUEST_METHOD") or "GET").upper()
    if method == "OPTIONS":
        return _wsgi_response(start_response, 200, {"ok": True})
    if method not in ("GET", "POST", "HEAD"):
        return _wsgi_response(start_response, 405, {"status": "error", "message": "method not allowed"})
    try:
        uid, password = _read_creds(environ)
    except Exception as e:
        return _wsgi_response(start_response, 400, {"status": "error", "message": f"bad request: {type(e).__name__}"})
    if not uid and not password:
        return _wsgi_response(start_response, 200, {
            "status": "ok",
            "service": "ff-ob56-vercel-jwt-api",
            "usage": "GET /api/token?uid=<guest_uid>&password=<guest_password>",
            "release_version": DEFAULT_RELEASE_VERSION,
        })
    try:
        result, status = generate_token(uid, password)
    except Exception as e:
        result, status = {"status": "error", "message": f"internal error: {type(e).__name__}: {str(e)[:120]}"}, 500
    return _wsgi_response(start_response, status, result)


if __name__ == "__main__":
    from wsgiref.simple_server import make_server
    port = int(os.environ.get("PORT", "8787"))
    print(f"ffjwt local server on http://127.0.0.1:{port}/api/token")
    make_server("127.0.0.1", port, app).serve_forever()
