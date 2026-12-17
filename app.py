# ============================================================
#  RAFIN-TxT  |  ফ্রি ফায়ার ফ্রেন্ড অ্যাড API
#  এন্ডপয়েন্ট: /add/UID/PASSWORD/FRIEND_ID
#  ডেভেলপার: RAFIN-TxT
# ============================================================

import random
import time
from datetime import datetime

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from flask import Flask, jsonify, request
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# ============================================================
#  ফ্লাস্ক অ্যাপ
# ============================================================

app = Flask(__name__)


# ============================================================
#  কনফিগ / কনস্ট্যান্ট
# ============================================================

DEV = "RAFIN-TxT"

xK = b"4>!?DMF*4U+:T$.4"
xV = b"tru1*eN!tIC.b}j~"
KEY = xK
IV = xV

xOBB = "OB56"
xCLV = "1.135.3"
xLGSU = "https://loginbp.ppmainecoonghj.com"
xCLU = "https://clientbp.ppmainecoonghj.com"

xField108 = (
    "47475245010101007a020000cff8833a5bee5906e5491c638e6fa114a744e3e5e131eac82310"
    "a768847fb8358a817489c1945625a1344568c754ead36f88f25313b5749eecaaaa3a81f91d6bf2"
    "efab57aec61f459261933d46ac0835f156906845d2bf0a36bc2dcbfaecd52f398451f027a960103"
    "c56929296c279bb428a2fb877d51a453853da6dae08a5cf7177ff990b78adcf8e13e4ec37ba9d65"
    "73f3fcbb33f24c455cdf062fec3ff9c2f920dbec40bd27f1703dbf258c6a335cfcc6a1da0ea6d8f1"
    "398c3c30cb71664fda515b81ea574bd5e9d17e0f4893a1fcbc9ad0397476ae29c6181d6bdaaef513"
    "9dda6120f23ba15654edbbf9b656ad8892debe8e2ca14be60c59ef8e02af8521c3fc7b6ca72be69a0"
    "124992a6149ce372031053a0de911d0b69fdab5eb3111e7bca4214ec70c770dce025496730de0e06"
    "74e3a9574872596193b399aa4ac78a77ba91499bb9eddd50d5bb76b74ed9bb34ffddfad145caa8c62"
    "7e09b1b9845c71a38bc4b8551d706a8bcb7906a1db46a8e28b93110e64aafe19c65fca22871b347a1"
    "bb1274ef34aa3dca5a13538039969970023565968470f021627f84062e8d6a86a527fd61e8bf0e5fe"
    "6a76a06bf338f4369ab0ebe1f1968d814ced7504ccc7fe6af86bb1eb3a2e243ededc38d72b41b414c3"
    "98500d3132147b991c589cd1096b1d3d777c2cfae8076f044e1812cdfc645af4eeacaa57ebc8636ae5"
    "390c52b7206754ed5674b94cdf124878f56682cfc10b4c9c2695a74afb63a47b106ad76688cf936554"
    "d9dca3bcf20da3c5f52842dc7449c32c4323bb748753eb5839303c482e3b25471ab4f75c507354a478f"
    "1f0c6cab601d4e63653c5bc756dd5cd687d47b0825bda0b728faef36a9db60cd2e8e2dfe001a94fc5f"
    "7773117c13ca7d97ea3578ef3933ce6db8f5394665aebebd4ea34b7e009744519255da18e0e8c11cd3e54"
)


# ============================================================
#  লগিং হেল্পার
# ============================================================

def log_info(message):
    print(f"[তথ্য] {message}")


def log_error(message):
    print(f"[ত্রুটি] {message}")


def log_debug(message):
    print(f"[ডিবাগ] {message}")


# ============================================================
#  রেসপন্স হেল্পার
# ============================================================

def add_signature(response_data):
    if isinstance(response_data, dict):
        response_data["Dev"] = DEV
    return response_data


# ============================================================
#  প্রোটোবাফ হেল্পার (ম্যানুয়াল এনকোডার/ডিকোডার)
# ============================================================

def EnV_VaRiAnT(n):
    val = max(0, int(n))
    d = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            b |= 0x80
        d.append(b)
        if not val:
            break
    return bytes(d)


def ProToBuF(Fields):
    p = bytearray()
    for f, v in Fields.items():
        if isinstance(v, bool):
            p.extend(EnV_VaRiAnT((f << 3) | 0))
            p.extend(EnV_VaRiAnT(1 if v else 0))
        elif isinstance(v, int):
            p.extend(EnV_VaRiAnT((f << 3) | 0))
            p.extend(EnV_VaRiAnT(v))
        elif isinstance(v, str):
            d = v.encode("utf-8")
            p.extend(EnV_VaRiAnT((f << 3) | 2))
            p.extend(EnV_VaRiAnT(len(d)))
            p.extend(d)
        elif isinstance(v, (bytes, bytearray)):
            d = bytes(v)
            p.extend(EnV_VaRiAnT((f << 3) | 2))
            p.extend(EnV_VaRiAnT(len(d)))
            p.extend(d)
    return bytes(p)


def Read_VaRiAnT(data, pos):
    result = 0
    shift = 0
    while pos < len(data):
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return result, pos


def Parse_ProToBuF(data):
    fields = {}
    pos = 0
    n = len(data)
    while pos < n:
        try:
            key, pos = Read_VaRiAnT(data, pos)
        except Exception:
            break
        fn = key >> 3
        wt = key & 0x07
        try:
            if wt == 0:
                val, pos = Read_VaRiAnT(data, pos)
            elif wt == 2:
                ln, pos = Read_VaRiAnT(data, pos)
                if ln < 0 or pos + ln > n:
                    break
                val = data[pos : pos + ln]
                pos += ln
            elif wt == 5:
                if pos + 4 > n:
                    break
                val = data[pos : pos + 4]
                pos += 4
            elif wt == 1:
                if pos + 8 > n:
                    break
                val = data[pos : pos + 8]
                pos += 8
            else:
                break
        except Exception:
            break
        fields.setdefault(fn, []).append(val)
    return fields


# ============================================================
#  ক্রিপ্টো হেল্পার
# ============================================================

def encrypt_api(plain_text):
    raw = bytes.fromhex(plain_text)
    cipher = AES.new(KEY, AES.MODE_CBC, IV)
    return cipher.encrypt(pad(raw, AES.block_size)).hex()


def encode_id(number):
    return EnV_VaRiAnT(int(number)).hex()


# ============================================================
#  ইউজার এজেন্ট
# ============================================================

def Ua():
    versions = [
        "4.0.18P6", "4.0.19P7", "4.0.20P1", "4.1.0P3", "4.1.5P2",
        "4.2.1P8", "4.2.3P1", "5.0.1B2", "5.0.2P4", "5.1.0P1",
        "5.2.0B1", "5.2.5P3", "5.3.0B1", "5.3.2P2", "5.4.0P1",
        "5.4.3B2", "5.5.0P1", "5.5.2P3",
    ]
    return random.choice(versions)


# ============================================================
#  লগইন পেলোড বিল্ডার
# ============================================================

def PyL(access_token, open_id):
    payload_fields = {}
    payload_fields[3] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    payload_fields[4] = "free fire"
    payload_fields[5] = 1
    payload_fields[7] = xCLV
    payload_fields[8] = "Android OS 14 / API-34 (UP1A.231005.007/V816.0.15.0.UNQMIXM)"
    payload_fields[9] = "Handheld"
    payload_fields[10] = "Mobilis"
    payload_fields[11] = "WIFI"
    payload_fields[12] = 1280
    payload_fields[13] = 720
    payload_fields[14] = "240"
    payload_fields[15] = "x86-64 SSE3 SSE4.1 SSE4.2 AVX | 2865 | 4"
    payload_fields[16] = 7971
    payload_fields[17] = "Adreno (TM) 750"
    payload_fields[18] = "OpenGL ES 3.1 v1"
    payload_fields[19] = "Google|9cc73f7a-91f6-40f6-87ec-5b67e597eb8c"
    payload_fields[20] = f"{random.randint(103, 223)}.{random.randint(10, 250)}.{random.randint(10, 250)}.{random.randint(10, 250)}"
    payload_fields[21] = "ar"
    payload_fields[22] = open_id
    payload_fields[23] = "4"
    payload_fields[24] = "Handheld"
    payload_fields[25] = "Xiaomi 2210132C"
    payload_fields[26] = "ME"
    payload_fields[29] = access_token
    payload_fields[30] = 1
    payload_fields[41] = "Mobilis"
    payload_fields[42] = "WIFI"
    payload_fields[57] = "7428b253defc164018c604a1ebbfebdf"
    payload_fields[60] = 51606
    payload_fields[61] = 48000
    payload_fields[62] = 2519
    payload_fields[63] = 726
    payload_fields[64] = 24030
    payload_fields[65] = 28234
    payload_fields[66] = 50282
    payload_fields[67] = 51606
    payload_fields[73] = 2
    payload_fields[74] = "/data/app/com.dts.freefireth-IvlePL3CBy1rVOMJGfd-wA==/lib/arm64"
    payload_fields[76] = 1
    payload_fields[77] = "2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-IvlePL3CBy1rVOMJGfd-wA==/base.apk"
    payload_fields[78] = 3
    payload_fields[79] = 2
    payload_fields[81] = "64"
    payload_fields[83] = "2019121489"
    payload_fields[85] = 3
    payload_fields[86] = "OpenGLES2"
    payload_fields[87] = 4095
    payload_fields[88] = 4
    payload_fields[89] = b"FwQVTgUPX1UaUllDDwcWCRBpWAUOUgsvA1snWlBaO1kFYg=="
    payload_fields[92] = 7210
    payload_fields[93] = "android"
    payload_fields[94] = "KqsHT60SZJ2vbUIUIKXlL1vAhOPCowY+c96F3FQ1xVV6FLAULrqvG8rcurMU2tygUYH9ae+rcUYyH9rNoJ/pdHo7KP0="
    payload_fields[95] = 21111207
    payload_fields[96] = '{"cur_rate":null,"support_etc2":false}'
    payload_fields[97] = 1
    payload_fields[98] = 1
    payload_fields[99] = "4"
    payload_fields[100] = "4"
    payload_fields[102] = bytes.fromhex("42501612005d5e004a570f445e07160e4a6e0f020f5d0f7d5c0f7c0b535d6d0f0262")
    payload_fields[104] = 43321
    payload_fields[105] = 1
    payload_fields[106] = "https://dl.ak.freefiremobile.com/live/ABHotUpdates/|https://core-ak.freefiremobile.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685"
    payload_fields[107] = "1.108e74e66cea27d2"
    payload_fields[108] = bytes.fromhex(xField108)
    return AES.new(KEY, AES.MODE_CBC, IV).encrypt(pad(ProToBuF(payload_fields), 16))


# ============================================================
#  অথ ফ্লো  (গারেনা -> অ্যাক্সেস টোকেন -> মেজর লগইন -> JWT)
# ============================================================

def Strip_MajorLogin_Prefix(body):
    if not body or len(body) <= 64:
        return body
    try:
        if 8 in Parse_ProToBuF(body):
            return body
    except Exception:
        pass
    try:
        if 8 in Parse_ProToBuF(body[64:]):
            return body[64:]
    except Exception:
        pass
    return body[64:]


def GeT_AccEss(uid, password):
    url = "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant"
    headers = {"User-Agent": Ua(), "Content-Type": "application/json; charset=utf-8"}
    r = requests.post(
        url,
        headers=headers,
        json={
            "client_id": 100067,
            "client_secret": "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3",
            "client_type": 2,
            "device_id": "",
            "password": str(password).strip(),
            "response_type": "token",
            "uid": int(str(uid).strip()),
        },
        verify=True,
        timeout=15,
    )
    log_info(f"অ্যাক্সেস টোকেন সংগ্রহ => {r.status_code}")
    if r.status_code not in (200, 201):
        return None
    try:
        j = r.json()
    except Exception:
        return None
    if j.get("code") != 0:
        return None
    data = j.get("data") or {}
    if not data.get("access_token") or not data.get("open_id"):
        return None
    return {
        "access_token": data.get("access_token"),
        "open_id": data.get("open_id"),
        "refresh_token": data.get("refresh_token", "N/A"),
        "expires_in": data.get("expires_in", "N/A"),
        "scope": data.get("scope", "N/A"),
        "raw": j,
    }


def MajorLogin(payload):
    url = f"{xLGSU}/MajorLogin"
    headers = {
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept-Encoding": "identity",
        "X-GA-SV": str(int(time.time())),
        "Authorization": "Bearer",
        "X-GA": "v1 1",
        "ReleaseVersion": xOBB,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
        "Host": "loginbp.ppmainecoonghj.com",
    }
    r = requests.post(url, headers=headers, data=payload, verify=True, timeout=15)
    log_info(f"মেজর লগইন => {r.status_code}")
    if r.status_code not in (200, 201):
        log_error(f"মেজর লগইন => {r.status_code} | {r.content[:120]!r}")
        return None
    return r.content if r.content else None


def perform_login_jwt(access_token, open_id):
    login_payload = PyL(access_token, open_id)
    ml = MajorLogin(login_payload)
    if not ml:
        return None, xCLU
    body = Strip_MajorLogin_Prefix(ml)
    parsed = Parse_ProToBuF(body)
    jwt_raw = parsed.get(8)
    if not jwt_raw:
        log_error("মেজর লগইন রেসপন্সে JWT ফিল্ড (8) পাওয়া যায়নি।")
        return None, xCLU
    jwt_val = jwt_raw[0]
    jwt_token = jwt_val.decode(errors="ignore").strip() if isinstance(jwt_val, bytes) else str(jwt_val).strip()
    if not jwt_token:
        return None, xCLU

    url_raw = parsed.get(10)
    client_url = xCLU
    if url_raw:
        u_val = url_raw[0]
        u_str = (u_val.decode(errors="ignore") if isinstance(u_val, bytes) else str(u_val)).strip()
        if u_str:
            client_url = u_str if u_str.startswith(("http://", "https://")) else f"https://{u_str}"
    return jwt_token, client_url.rstrip("/")


def get_jwt_direct(uid, password):
    td = GeT_AccEss(uid, password)
    if not td:
        return None, None, "গারেনা থেকে অ্যাক্সেস টোকেন পেতে ব্যর্থ হয়েছে"
    jwt_token, client_url = perform_login_jwt(td["access_token"], td["open_id"])
    if jwt_token:
        return jwt_token, client_url, None
    return None, client_url, "মেজর লগইনের মাধ্যমে অ্যাক্সেস টোকেনকে JWT-তে রূপান্তর করতে ব্যর্থ হয়েছে"


# ============================================================
#  রাউট
# ============================================================

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"স্ট্যাটাস": "সচল", "ডেভেলপার": DEV, "প্ল্যাটফর্ম": "Vercel"})


@app.route("/", methods=["GET"])
def home():
    response_data = {
        "স্ট্যাটাস": "অনলাইন",
        "ডেভেলপার": DEV,
        "সংস্করণ": xOBB,
        "ক্লায়েন্ট সংস্করণ": xCLV,
        "এন্ডপয়েন্ট": {
            "বন্ধু যোগ করুন (নিরাপদ POST)": "/add",
            "স্বাস্থ্য পরীক্ষা": "/health",
            "পুরোনো GET": "/add/UID/PASSWORD/FRIEND_ID",
        },
        "নোট": f"{DEV} | ফ্রি ফায়ার ফ্রেন্ড অ্যাড API",
    }
    return jsonify(add_signature(response_data))


@app.route("/add", methods=["POST"])
def add_friend_post():
    data = request.get_json(silent=True) or {}
    uid = str(data.get("uid", "")).strip()
    password = str(data.get("password", "")).strip()
    friend_id = str(data.get("friend_id", "")).strip()

    if not uid.isdigit() or not password or not friend_id.isdigit():
        return jsonify(add_signature({
            "স্ট্যাটাস": "ত্রুটি",
            "বার্তা": "uid, password এবং friend_id সঠিকভাবে JSON-এ দিতে হবে"
        })), 400

    return add_friend(uid, password, friend_id)


@app.route("/add/<uid>/<password>/<friend_id>", methods=["GET"])
def add_friend(uid, password, friend_id):
    jwt_token, client_url, _ = get_jwt_direct(uid, password)
    if not jwt_token:
        return jsonify(add_signature({"ত্রুটি": "JWT সংগ্রহ করতে ব্যর্থ হয়েছে", "স্ট্যাটাস": "ত্রুটি"})), 401

    enc_id = encode_id(friend_id)
    payload = f"08a7c4839f1e10{enc_id}1801"
    enc_data = encrypt_api(payload)

    try:
        base_url = (client_url or xCLU).rstrip("/")
        response = requests.post(
            f"{base_url}/RequestAddingFriend",
            headers={
                "Authorization": f"Bearer {jwt_token}",
                "X-Unity-Version": "2018.4.12f1",
                "X-GA": "v1 1",
                "ReleaseVersion": xOBB,
                "Content-Type": "application/x-www-form-urlencoded",
                "X-GA-SV": str(int(time.time())),
                "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
                "Connection": "close",
                "Accept-Encoding": "gzip, deflate, br",
            },
            data=bytes.fromhex(enc_data),
            verify=True,
            timeout=10,
        )

        if response.status_code == 200:
            return jsonify(
                add_signature(
                    {
                        "স্ট্যাটাস": "সফল",
                        "বার্তা": "বন্ধুত্বের অনুরোধ সফলভাবে পাঠানো হয়েছে",
                        "বিবরণ": {
                            "বন্ধুর আইডি": friend_id,
                            "রেসপন্স কোড": response.status_code,
                            "সার্ভার রেসপন্স": response.text,
                        },
                    }
                )
            )
        return jsonify(
            add_signature(
                {
                    "স্ট্যাটাস": "ত্রুটি",
                    "বার্তা": "বন্ধুত্বের অনুরোধ পাঠাতে ব্যর্থ হয়েছে",
                    "বিবরণ": {"রেসপন্স কোড": response.status_code, "সার্ভার রেসপন্স": response.text},
                }
            )
        )

    except Exception as e:
        return jsonify(
            add_signature({"স্ট্যাটাস": "ত্রুটি", "বার্তা": "বন্ধুত্বের অনুরোধ পাঠানোর সময় একটি ত্রুটি ঘটেছে", "ত্রুটির বিবরণ": str(e)})
        ), 500


# ============================================================
#  ত্রুটি হ্যান্ডলার
# ============================================================

@app.errorhandler(404)
def not_found(error):
    return jsonify(add_signature({"ত্রুটি": "পাওয়া যায়নি", "বার্তা": "পৃষ্ঠাটি পাওয়া যায়নি"})), 404


@app.errorhandler(500)
def internal_error(error):
    return jsonify(add_signature({"ত্রুটি": "সার্ভার ত্রুটি", "বার্তা": "সার্ভারে একটি অভ্যন্তরীণ ত্রুটি ঘটেছে"})), 500


# ============================================================
#  মেইন
# ============================================================

if __name__ == "__main__":
    print("=" * 55)
    print(f"  {DEV}  |  ফ্রি ফায়ার ফ্রেন্ড অ্যাড API")
    print("  এন্ডপয়েন্ট: /add/UID/PASSWORD/FRIEND_ID")
    print("  হোস্ট    : 0.0.0.0:5000")
    print("=" * 55)
    app.run(host="0.0.0.0", port=5000, debug=False)