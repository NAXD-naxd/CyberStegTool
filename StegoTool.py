"""隐写术工具 v4.3.1

7 个功能页保留，这一版主要解决三件事：

  1. 解密不用再手打文件名/后缀
     文件原名存进了容器头里（LSB / 噪点图都存），保存对话框自动带上
     原名和扩展名；旧版本做出来的图没有名字，就退回 <图片名>_extracted。
  2. 载入图片时直接显示容量
     选完载体就告诉你"这张图最多能藏多少 MB"，选完隐藏文件会附带"需要多少"。
  3. LSB 支持 1/2/3 位每通道
     1 位最隐蔽，3 位容量 ×3。写入密度自描述（解的时候三种深度依次试，
     靠 magic 判定），所以文件不需要额外记参数。

同时也保留了前两版的修复：
  · 工作线程不碰 Tk（日志走队列、保存框回主线程）
  · 按字节处理，不再造几百万个字符串
  · 旧格式（v1 分隔符 / v2 长度头 / 旧噪点图）全部还能解
  · 输出重名自动加 _1
"""

import os
import sys
import math
import queue
import shutil
import struct
import wave
import zlib
import hashlib
import hmac
import threading
import customtkinter as ctk
from tkinter import filedialog
from PIL import Image, ImageChops, ImageStat
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64

ctk.set_appearance_mode("System")
ctk.set_default_color_theme("blue")

# ================= 格式常量 =================
DELIMITER = b"====CYBER_SECRET_END===="   # v1（最早那版）用分隔符结尾

LSB_MAGIC = b"STG4"       # v3：magic + flags + namelen + name + length + data
LSB_MAGIC_V2 = b"STG2"    # v2：magic + length + data（没有名字）
AES_MAGIC = b"STG3"       # AES 内层：magic + iterations + salt + token

NOISE_MAGIC_V2 = b"STN2"  # v3：magic + namelen + name + length + data
NOISE_MAGIC_V1 = b"STN1"  # v2：magic + length + data

FLAG_ENCRYPTED = 0x01

KDF_ITERS = 600_000          # 新文件
KDF_ITERS_LEGACY = 100_000   # v1 文件

MAX_LSB_BYTES = 1 << 30      # 解出来的上限，防止被恶意图拖死
MAX_NAME_BYTES = 255

# 0-255 里每个值的奇偶（1=奇数），用来给探测器数 LSB 比例
_ODD_TABLE = bytes(1 if i & 1 else 0 for i in range(256))

# 每个字节 -> 8 个 0/1 字节，拼位流用
_BIT_TABLE = tuple(bytes(((b >> (7 - k)) & 1) for k in range(8)) for b in range(256))

DEPTH_CHOICES = {
    "1 位/通道（最隐蔽，默认）": 1,
    "2 位/通道（容量 ×2，仔细看略有噪点）": 2,
    "3 位/通道（容量 ×3，肉眼可能看出颗粒）": 3,
}

# 抗检测模式的矩阵编码强度：k 越大越难测，但容量越小
ROBUST_K_CHOICES = {
    "k=2（容量 67%，改动 1/4）": 2,
    "k=3（均衡，推荐）": 3,
    "k=4（最隐蔽，容量 27%）": 4,
}


# ================= 通用小工具 =================
def unique_path(path):
    """同名文件已存在就加 _1 / _2，不覆盖用户已有的东西"""
    if not os.path.exists(path):
        return path
    stem, ext = os.path.splitext(path)
    i = 1
    while os.path.exists("%s_%d%s" % (stem, i, ext)):
        i += 1
    return "%s_%d%s" % (stem, i, ext)


def human_size(n):
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "-"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return ("%.0f %s" % (n, unit)) if unit == "B" else ("%.2f %s" % (n, unit))
        n /= 1024
    return "%.2f GB" % n


def capacity_bytes(img, depth=1):
    """这张图在指定写入密度下最多能藏多少字节"""
    return (img.size[0] * img.size[1] * 3 * max(1, min(3, int(depth)))) // 8


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def write_bytes(path, data):
    with open(path, "wb") as f:
        f.write(data)


def atomic_write_bytes(path, data):
    """先写 <path>.part 并刷盘，再原子改名；任何失败都清理临时文件，不留半截输出"""
    part = path + ".part"
    try:
        with open(part, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(part, path)
    finally:
        if os.path.exists(part):
            try:
                os.remove(part)
            except OSError:
                pass


def safe_name(name):
    """只保留文件名本身，别让解出来的名字带路径（防 ../ 这类东西）"""
    base = os.path.basename(str(name or "").replace("\\", "/"))
    base = base.replace(":", "_").strip()
    return base[:MAX_NAME_BYTES]


# ================= LSB =================
def _payload_bits(data):
    return b"".join(_BIT_TABLE[b] for b in data)


def _iter_lsb_bytes(img, depth=1):
    """按指定密度逐字节产出 LSB 数据"""
    raw = img.tobytes()
    mask = (1 << depth) - 1
    acc = 0
    n = 0
    for ch in raw:
        v = ch & mask
        for k in range(depth - 1, -1, -1):
            acc = (acc << 1) | ((v >> k) & 1)
            n += 1
            if n == 8:
                yield acc
                acc = 0
                n = 0


def _read_lsb(img, depth, nbytes):
    out = bytearray()
    for v in _iter_lsb_bytes(img, depth):
        out.append(v)
        if len(out) >= nbytes:
            break
    return bytes(out)


def embed_lsb(img, payload, depth=1):
    """把 payload 按 depth 位/通道写进图片；装不下抛 ValueError"""
    depth = max(1, min(3, int(depth)))
    cap = capacity_bytes(img, depth)
    if len(payload) > cap:
        raise ValueError("图片容量不足：需要 %s，这张图（%d 位/通道）最多装 %s"
                         % (human_size(len(payload)), depth, human_size(cap)))
    bits = _payload_bits(payload)
    raw = bytearray(img.tobytes())
    mask = (1 << depth) - 1
    nch = (len(bits) + depth - 1) // depth
    for c in range(min(nch, len(raw))):
        base = c * depth
        v = 0
        for k in range(depth):
            idx = base + k
            v = (v << 1) | (bits[idx] if idx < len(bits) else 0)
        raw[c] = (raw[c] & ~mask) | v
    return Image.frombytes("RGB", img.size, bytes(raw))


# ---------- 容器头 ----------
def build_lsb_payload(data, name="", encrypted=False):
    """STG4 + flags + namelen + name + length + data"""
    name_b = safe_name(name).encode("utf-8")[:MAX_NAME_BYTES]
    flags = FLAG_ENCRYPTED if encrypted else 0
    return (LSB_MAGIC + bytes([flags, len(name_b)]) + name_b
            + len(data).to_bytes(8, "little") + data)


def _parse_header(blob):
    """只解头部：返回 (version, flags, name, length, header_size)，不够长返回 None"""
    if blob[:4] == LSB_MAGIC and len(blob) >= 6:
        flags = blob[4]
        nlen = blob[5]
        if len(blob) < 14 + nlen:
            return None
        name = blob[6:6 + nlen].decode("utf-8", "replace")
        length = int.from_bytes(blob[6 + nlen:14 + nlen], "little")
        return ("v3", flags, safe_name(name), length, 14 + nlen)
    if blob[:4] == LSB_MAGIC_V2 and len(blob) >= 12:
        return ("v2", 0, "", int.from_bytes(blob[4:12], "little"), 12)
    return None


def parse_lsb_payload(blob):
    """解析完整容器；认不出返回 None"""
    hdr = _parse_header(blob)
    if hdr is None:
        return None
    version, flags, name, length, hsize = hdr
    body = blob[hsize:]
    if length > len(body):
        return None
    return {"version": version, "name": name,
            "encrypted": bool(flags & FLAG_ENCRYPTED), "data": body[:length]}


def extract_lsb(img, header_only=False):
    """依次按 1/2/3 位/通道试探，认出来返回 dict，认不出返回 None

    header_only=True 时只读头部（拿原文件名），不把整份数据解出来。
    """
    for depth in (1, 2, 3):
        magic = _read_lsb(img, depth, 4)
        if magic != LSB_MAGIC and magic != LSB_MAGIC_V2:
            continue
        probe = _read_lsb(img, depth, 14 + MAX_NAME_BYTES + 8)
        hdr = _parse_header(probe)
        if hdr is None:
            continue
        version, flags, name, length, hsize = hdr
        if length > MAX_LSB_BYTES:
            raise ValueError("长度字段异常（%d 字节），这张图可能不是本工具生成的" % length)
        info = {"version": version, "name": name,
                "encrypted": bool(flags & FLAG_ENCRYPTED), "length": length,
                "depth": depth}
        if header_only:
            return info
        need = hsize + length
        blob = probe if len(probe) >= need else _read_lsb(img, depth, need)
        body = blob[hsize:hsize + length]
        if len(body) < length:
            raise ValueError("数据不完整：头部说有 %s，图里只读到 %s"
                             % (human_size(length), human_size(len(body))))
        info["data"] = body
        return info

    # v1：老格式，扫到分隔符为止（只可能是 1 位/通道）
    data = bytearray()
    for v in _iter_lsb_bytes(img, 1):
        data.append(v)
        if len(data) >= len(DELIMITER) and data[-len(DELIMITER):] == DELIMITER:
            if header_only:
                return {"version": "v1", "name": "", "encrypted": False,
                        "length": len(data) - len(DELIMITER), "depth": 1}
            return {"version": "v1", "name": "", "encrypted": False,
                    "data": bytes(data[:-len(DELIMITER)]), "depth": 1}
        if len(data) > MAX_LSB_BYTES:
            break
    return None


def peek_lsb(path):
    """只读头部拿原文件名，用于预填保存对话框（很快，不会解整份数据）"""
    try:
        with Image.open(path) as im:
            img = im.convert("RGB")
        return extract_lsb(img, header_only=True)
    except Exception:
        return None


# ================= 抗检测 LSB（匹配 + 矩阵编码 + 密钥置乱） =================
# 普通 LSB 是"把最低位改成 0/1"，统计特征很扎眼：
#   · 0/1、2/3、4/5…… 这些值对会被拉平 → 卡方分析一抓一个准
#   · 改动量 = 载荷位数的一半 → 样本对分析（SPA/RS）能估出来
#   · 从第一个像素开始顺序写 → 看改动位置的分布就知道有没有东西
#
# 这里换成三件事叠加：
#   1. LSB 匹配（±1）：需要改的时候把像素值 ±1，最低位自然翻转，
#      值对不会被拉平，直方图基本保持原样
#   2. 矩阵编码（Hamming (2^k-1, k)）：7 个像素装 3 bit，只有 7/8 的组需要改 1 个像素，
#      平均每 bit 改动量从 0.5 降到 ~0.29，改动越少越难被估出来
#   3. 密钥置乱：写入位置按 (a*i+b) mod N 打散，没有密钥连"写到哪"都不知道，
#      顺序嵌入那套位置分析直接失效
ROBUST_MAGIC = b"STG6"
ROBUST_DEFAULT_K = 3          # 每组 2^3-1=7 个通道，装 3 bit


def _key_seed(key_text):
    """任意字符串密钥 → 32 字节种子（空密钥也有一份固定的，保证能解回来）"""
    return hashlib.sha256(("stego-robust:" + str(key_text or "")).encode("utf-8")).digest()


def _perm_params(n_slots, seed):
    """由种子算出一个"步长 + 起点"，保证 (a*i+b) mod N 遍历所有位置且不重复"""
    if n_slots <= 1:
        return 1, 0
    a = int.from_bytes(seed[:8], "little") | 1      # 保证是奇数
    while math.gcd(a, n_slots) != 1:                 # 和 N 互质才能遍历
        a += 2
        if a >= n_slots:
            a = 1
    b = int.from_bytes(seed[8:16], "little") % n_slots
    return a % n_slots or 1, b


def robust_group_size(k):
    return (1 << int(k)) - 1


def robust_capacity_bits(img, k=ROBUST_DEFAULT_K):
    n = robust_group_size(k)
    return (img.size[0] * img.size[1] * 3 // n) * int(k)


def robust_capacity_bytes(img, k=ROBUST_DEFAULT_K):
    return robust_capacity_bits(img, k) // 8


def build_robust_payload(data, name="", k=ROBUST_DEFAULT_K):
    """STG6 + flags + k + namelen + name + length + data"""
    name_b = safe_name(name).encode("utf-8")[:MAX_NAME_BYTES]
    return (ROBUST_MAGIC + bytes([0, int(k), len(name_b)]) + name_b
            + len(data).to_bytes(8, "little") + data)


def parse_robust_header(blob):
    """认不出返回 None；只解头，不碰数据"""
    if len(blob) < 7 or blob[:4] != ROBUST_MAGIC:
        return None
    flags, k, nlen = blob[4], blob[5], blob[6]
    if not (1 <= k <= 8) or len(blob) < 15 + nlen:
        return None
    name = blob[7:7 + nlen].decode("utf-8", "replace")
    length = int.from_bytes(blob[7 + nlen:15 + nlen], "little")
    return {"flags": flags, "k": k, "name": safe_name(name),
            "length": length, "hsize": 15 + nlen}


def _lsb_match_value(v, want, plus):
    """把最低位改成 want，但用 ±1 实现，不做位替换"""
    if (v & 1) == want:
        return v
    if v <= 0:
        return 1
    if v >= 255:
        return 254
    return v + 1 if plus else v - 1


def embed_robust(img, payload, k=ROBUST_DEFAULT_K, key=""):
    """抗检测写入：矩阵编码 + LSB 匹配 + 密钥置乱"""
    k = max(1, min(8, int(k)))
    n = robust_group_size(k)
    raw = bytearray(img.tobytes())
    total_slots = len(raw)
    bits_need = len(payload) * 8
    groups = (bits_need + k - 1) // k
    if groups * n > total_slots:
        raise ValueError("图片容量不足（抗检测模式）：需要 %s，这张图最多装 %s"
                         % (human_size(len(payload)),
                            human_size(robust_capacity_bytes(img, k))))
    seed = _key_seed(key)
    a, b = _perm_params(total_slots, seed)
    rng = int.from_bytes(seed[16:24], "little") | 1

    def rnd_plus():
        nonlocal rng
        rng = (rng * 6364136223846793005 + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
        return (rng >> 33) & 1

    p = b % total_slots
    bi = 0
    for _g in range(groups):
        slots = []
        syndrome = 0
        for j in range(1, n + 1):
            slots.append(p)
            if raw[p] & 1:
                syndrome ^= j
            p += a
            if p >= total_slots:
                p -= total_slots
        msg = 0
        for _ in range(k):
            bit = 0
            if bi < bits_need:                      # 最后一组不够就补 0
                bit = (payload[bi >> 3] >> (7 - (bi & 7))) & 1
            msg = (msg << 1) | bit
            bi += 1
        diff = syndrome ^ msg
        if diff:
            slot = slots[diff - 1]
            raw[slot] = _lsb_match_value(raw[slot], 1 - (raw[slot] & 1), rnd_plus())
    return Image.frombytes("RGB", img.size, bytes(raw))


def _robust_bits(img, k, key, nbits):
    """按同样的顺序把每组 7 个通道的 syndrome 算出来，就是 k 位消息"""
    n = robust_group_size(k)
    raw = img.tobytes()
    total_slots = len(raw)
    groups = (nbits + k - 1) // k
    if groups * n > total_slots:
        raise ValueError("容量不足")
    a, b = _perm_params(total_slots, _key_seed(key))
    out = bytearray()
    acc = 0
    cnt = 0
    p = b % total_slots
    for _g in range(groups):
        syndrome = 0
        for j in range(1, n + 1):
            if raw[p] & 1:
                syndrome ^= j
            p += a
            if p >= total_slots:
                p -= total_slots
        for shift in range(k - 1, -1, -1):
            acc = (acc << 1) | ((syndrome >> shift) & 1)
            cnt += 1
            if cnt == 8:
                out.append(acc)
                acc = 0
                cnt = 0
    return bytes(out)


def extract_robust(img, key="", header_only=False):
    """抗检测提取；k 写在头里，但读头得先知道 k，所以 2/3/4 都试一遍"""
    probe_bits = (15 + MAX_NAME_BYTES) * 8
    for k in (ROBUST_DEFAULT_K, 2, 4):
        try:
            head = _robust_bits(img, k, key, probe_bits)
        except ValueError:
            continue
        hdr = parse_robust_header(head)
        if hdr is None:
            continue
        info = {"version": "v4", "name": hdr["name"], "k": k,
                "encrypted": bool(hdr["flags"] & FLAG_ENCRYPTED),
                "length": hdr["length"]}
        if header_only:
            return info
        need_bits = (hdr["hsize"] + hdr["length"]) * 8
        blob = _robust_bits(img, k, key, need_bits)
        body = blob[hdr["hsize"]:hdr["hsize"] + hdr["length"]]
        if len(body) < hdr["length"]:
            raise ValueError("数据不完整：头部说有 %s，图里只读到 %s"
                             % (human_size(hdr["length"]), human_size(len(body))))
        info["data"] = body
        return info
    return None


def peek_robust(path, key=""):
    try:
        with Image.open(path) as im:
            img = im.convert("RGB")
        return extract_robust(img, key=key, header_only=True)
    except Exception:
        return None


# ================= AES（STG7：scrypt/PBKDF2 + AES-256-GCM 分块 + 可选 zlib） =================
# 老格式（STG3 → Fernet）仍然能解，新加密一律走 STG7。
STG7_MAGIC = b"STG7"
STG7_VERSION = 1
STG7_FLAG_ZLIB = 0x01
KDF_PBKDF2 = 1
KDF_SCRYPT = 2
CIPHER_AESGCM = 1
STG7_CHUNK = 64 * 1024
STG7_HEADER = struct.Struct("<4sBBBB16sIII8sIQQ32s")
# 字段：magic, ver, flags, kdf, cipher, salt(16), p1, p2, p3, nonce_prefix(8),
#       chunk_size, plain_len, comp_len, sha256(32)
SCRYPT_N_LOG_DEFAULT = 15      # N = 32768，约 32 MB 内存、0.2 秒
SCRYPT_R_DEFAULT = 8
SCRYPT_P_DEFAULT = 1
SCRYPT_MAXMEM = 256 * 1024 * 1024        # 实际分配时的 scrypt 内存上限
SCRYPT_MAX_N_LOG = 20                     # 头部里 N 的指数上限（N ≤ 2^20）
SCRYPT_MAX_R = 32
SCRYPT_MAX_P = 8
_SCRYPT_MAX_ALLOWED_BYTES = 1 << 30       # 128*N*r 的上限（1 GiB）
PBKDF2_MAX_ITERS = 10_000_000
STG7_MAX_PLAIN = MAX_LSB_BYTES            # 头部声明的明文/压缩长度上限
STG7_MAX_CHUNKS = 1 << 17                 # 分块数量上限


def _bytes_key_pbkdf2(password, salt, iterations):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                     iterations=int(iterations))
    return kdf.derive(password.encode("utf-8"))


def _bytes_key_scrypt(password, salt, n_log, r, p):
    n_log, r, p = int(n_log), int(r), int(p)
    if not (1 <= n_log <= SCRYPT_MAX_N_LOG):
        raise ValueError("scrypt N 参数超出允许范围")
    if not (1 <= r <= SCRYPT_MAX_R) or not (1 <= p <= SCRYPT_MAX_P):
        raise ValueError("scrypt r/p 参数超出允许范围")
    if 128 * (1 << n_log) * r > _SCRYPT_MAX_ALLOWED_BYTES:
        raise ValueError("scrypt 内存参数超出上限")
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=1 << n_log,
                          r=r, p=p, maxmem=SCRYPT_MAXMEM, dklen=32)


def _zlib_decompress_checked(comp, expected_len):
    """带输出上限的解压：最大只允许解出 expected_len 字节，防 zlib 炸弹"""
    if expected_len < 0 or expected_len > STG7_MAX_PLAIN:
        raise ValueError("头部声明的明文长度异常")
    d = zlib.decompressobj()
    try:
        out = d.decompress(comp, expected_len + 1)
        if d.unconsumed_tail or len(out) > expected_len:
            raise ValueError("压缩数据异常：解压后超过头部声明的长度（疑似 zlib bomb）")
        out += d.flush()
    except zlib.error as e:
        raise ValueError("zlib 解压失败：%s" % e)
    if len(out) > expected_len:
        raise ValueError("压缩数据异常：解压后超过头部声明的长度（疑似 zlib bomb）")
    if not d.eof:
        raise ValueError("压缩数据不完整（缺少 zlib 流结束标记）")
    return out


def stg7_info(blob):
    """只解 STG7 头部；不是 STG7 返回 None"""
    if len(blob) < STG7_HEADER.size or blob[:4] != STG7_MAGIC:
        return None
    (magic, ver, flags, kdf, cipher, salt, p1, p2, p3, prefix,
     chunk_size, plain_len, comp_len, digest) = STG7_HEADER.unpack_from(blob)
    return {"version": ver, "flags": flags, "kdf": kdf, "cipher": cipher,
            "compressed": bool(flags & STG7_FLAG_ZLIB),
            "chunk_size": chunk_size, "plain_len": plain_len, "comp_len": comp_len}


def stg7_pack(password, data, kdf="scrypt", compress=True,
              iterations=KDF_ITERS, n_log=SCRYPT_N_LOG_DEFAULT,
              r=SCRYPT_R_DEFAULT, p=SCRYPT_P_DEFAULT, chunk_size=STG7_CHUNK):
    """加密：可选 zlib 预压缩 → 分块 AES-256-GCM → STG7 容器。

    每个分块用 nonce_prefix(8) + 块序号(4) 作为 nonce，AAD 绑定整个头部和块序号，
    所以改任何头部字段/块顺序/密文都会被 GCM 校验拦下。
    """
    if not password:
        raise ValueError("密码不能为空")
    if chunk_size < 1024 or chunk_size > 1 << 24:
        raise ValueError("分块大小异常")

    plain_len = len(data)
    flags = 0
    body = data
    if compress and data:
        try:
            packed = zlib.compress(data, 6)
            if len(packed) < len(data):
                body = packed
                flags |= STG7_FLAG_ZLIB
        except Exception:
            pass
    comp_len = len(body)
    digest = hashlib.sha256(data).digest()
    # nonce 约束（GCM 的命门）：
    #   · 8 字节前缀每次加密都用 os.urandom 重新生成，绝不从密码/文件哈希派生、绝不复用
    #   · 同一文件内每块 nonce = 前缀(8) + 块序号(4)，块序号从 0 递增，同密钥下不会重复
    #   · 每个文件的 salt 也随机，密钥本身就不同
    salt = os.urandom(16)
    prefix = os.urandom(8)

    if kdf == "pbkdf2":
        kdf_id, p1, p2, p3 = KDF_PBKDF2, int(iterations), 0, 0
        key = _bytes_key_pbkdf2(password, salt, iterations)
    else:
        kdf_id, p1, p2, p3 = KDF_SCRYPT, int(n_log), int(r), int(p)
        key = _bytes_key_scrypt(password, salt, n_log, r, p)

    header = STG7_HEADER.pack(STG7_MAGIC, STG7_VERSION, flags, kdf_id, CIPHER_AESGCM,
                              salt, p1, p2, p3, prefix, chunk_size,
                              plain_len, comp_len, digest)
    cipher = AESGCM(key)
    out = bytearray(header)
    count = max(1, (comp_len + chunk_size - 1) // chunk_size)
    for idx in range(count):
        chunk = body[idx * chunk_size:(idx + 1) * chunk_size]
        nonce = prefix + struct.pack("<I", idx)
        aad = header + struct.pack("<I", idx)
        out += cipher.encrypt(nonce, chunk, aad)
    return bytes(out)


def stg7_unpack(password, blob):
    """解密 STG7；密码错/被篡改抛同一类 InvalidToken（不区分原因），结构异常抛 ValueError"""
    if len(blob) < STG7_HEADER.size:
        raise ValueError("加密数据太短")
    header = blob[:STG7_HEADER.size]
    (magic, ver, flags, kdf_id, cipher_id, salt, p1, p2, p3, prefix,
     chunk_size, plain_len, comp_len, digest) = STG7_HEADER.unpack(header)
    if magic != STG7_MAGIC:
        raise ValueError("不是 STG7 容器")
    if ver != STG7_VERSION:
        raise ValueError("不支持的 STG7 版本（v%d）" % ver)
    if cipher_id != CIPHER_AESGCM:
        raise ValueError("不支持的加密算法 ID")
    if chunk_size < 1024 or chunk_size > 1 << 24:
        raise ValueError("分块大小异常，文件可能损坏")
    if comp_len > STG7_MAX_PLAIN or plain_len > STG7_MAX_PLAIN:
        raise ValueError("长度字段超过允许上限，拒绝解密")

    # KDF 参数来自头部，必须设上限：伪造一个 N=2^30 的头能把内存吃干
    if kdf_id == KDF_SCRYPT:
        if not (1 <= p1 <= SCRYPT_MAX_N_LOG and 1 <= p2 <= SCRYPT_MAX_R
                and 1 <= p3 <= SCRYPT_MAX_P):
            raise ValueError("scrypt 参数超出允许范围，拒绝解密")
        if 128 * (1 << p1) * p2 > _SCRYPT_MAX_ALLOWED_BYTES:
            raise ValueError("scrypt 内存参数超出上限，拒绝解密")
        key = _bytes_key_scrypt(password, salt, p1, p2, p3)
    elif kdf_id == KDF_PBKDF2:
        if not (1 <= p1 <= PBKDF2_MAX_ITERS):
            raise ValueError("迭代次数字段异常，文件可能损坏")
        key = _bytes_key_pbkdf2(password, salt, p1)
    else:
        raise ValueError("不支持的密钥派生算法 ID")

    # 块数由头部算出，必须和实际长度严格对上（不能多也不能少）
    count = max(1, (comp_len + chunk_size - 1) // chunk_size)
    if count > STG7_MAX_CHUNKS:
        raise ValueError("分块数量异常，拒绝解密")
    need = STG7_HEADER.size + comp_len + 16 * count
    if len(blob) != need:
        raise ValueError("数据长度和头部记录不一致（截断或多余数据）")

    cipher = AESGCM(key)
    out = bytearray()
    pos = STG7_HEADER.size
    for idx in range(count):
        clen = min(chunk_size, comp_len - idx * chunk_size) if comp_len else 0
        ct = blob[pos:pos + clen + 16]
        pos += clen + 16
        nonce = prefix + struct.pack("<I", idx)
        aad = header + struct.pack("<I", idx)
        try:
            out += cipher.decrypt(nonce, ct, aad)
        except InvalidTag:
            # 密码错 / 被改过 都是这个异常，统一报法；块号只放进异常内容便于排查
            raise InvalidToken("第 %d 块校验失败：密码错误或数据损坏" % idx)
    if pos != len(blob):
        raise ValueError("块数和解密后的长度不一致")
    if len(out) != comp_len:
        raise ValueError("解出的长度和头部记录不一致")

    if flags & STG7_FLAG_ZLIB:
        data = _zlib_decompress_checked(bytes(out), plain_len)
    else:
        if len(out) != plain_len:
            raise ValueError("明文长度和头部记录不一致")
        data = bytes(out)
    if not hmac.compare_digest(hashlib.sha256(data).digest(), digest):
        raise ValueError("完整性校验失败：数据被改动")
    return data


# ---------- 老格式（STG3 / v1）的 Fernet 实现，保留兼容 ----------
# ================= AES =================
def derive_key(password, salt, iterations=KDF_ITERS):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                     iterations=iterations)
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def aes_pack(password, data, iterations=KDF_ITERS):
    """向后兼容的入口：新加密写 STG7（scrypt + AES-256-GCM + zlib）"""
    return stg7_pack(password, data)


def aes_unpack(password, blob):
    """STG7 → 新格式；STG3 / v1 → 老 Fernet。密码错或篡改抛 InvalidToken"""
    if blob[:4] == STG7_MAGIC:
        return stg7_unpack(password, blob)
    if blob[:4] == AES_MAGIC and len(blob) > 24:
        iterations = int.from_bytes(blob[4:8], "little")
        if not (1 <= iterations <= 10_000_000):
            raise ValueError("迭代次数字段异常，文件可能损坏")
        salt, token = blob[8:24], blob[24:]
    else:
        salt, token = blob[:16], blob[16:]
        iterations = KDF_ITERS_LEGACY
    return Fernet(derive_key(password, salt, iterations)).decrypt(token)


def aes_overhead(size):
    """STG7 的固定开销（头 96 + 每块 16 字节 tag + 余量）；压缩只会更小"""
    chunks = max(1, (int(size) + STG7_CHUNK - 1) // STG7_CHUNK)
    return STG7_HEADER.size + 16 * chunks + 64


# ================= 噪点图 =================
def noise_pack(data, name=""):
    """文件 -> 噪点图；STN2 + namelen + name + length + data"""
    name_b = safe_name(name).encode("utf-8")[:MAX_NAME_BYTES]
    payload = (NOISE_MAGIC_V2 + bytes([len(name_b)]) + name_b
               + len(data).to_bytes(8, "little") + data)
    need = (len(payload) + 2) // 3
    side = int(need ** 0.5)
    while side * side < need:
        side += 1
    payload = payload + b"\x00" * (side * side * 3 - len(payload))
    return Image.frombytes("RGB", (side, side), payload)


def noise_unpack(img):
    """返回 dict(data/name/version)，格式不对抛 ValueError"""
    raw = bytearray(img.tobytes())
    if len(raw) < 12:
        raise ValueError("图片太小，不是本工具生成的噪点图")
    if raw[:4] == NOISE_MAGIC_V2:
        nlen = raw[4]
        if len(raw) < 5 + nlen + 8:
            raise ValueError("头部不完整，数据可能损坏")
        name = bytes(raw[5:5 + nlen]).decode("utf-8", "replace")
        length = int.from_bytes(raw[5 + nlen:13 + nlen], "little")
        body = raw[13 + nlen:]
        if length > len(body):
            raise ValueError("长度字段比图片还大，数据可能损坏")
        return {"data": bytes(body[:length]), "name": safe_name(name), "version": "v2"}
    if raw[:4] == NOISE_MAGIC_V1:
        length = int.from_bytes(raw[4:12], "little")
        body = raw[12:]
        if length > len(body):
            raise ValueError("长度字段比图片还大，数据可能损坏")
        return {"data": bytes(body[:length]), "name": "", "version": "v1"}
    # 最早那版：4 字节长度 + 数据，没有 magic
    length = int.from_bytes(raw[:4], "little")
    body = raw[4:]
    if length > len(body):
        raise ValueError("长度字段比图片还大；这张图可能不是本工具生成的")
    return {"data": bytes(body[:length]), "name": "", "version": "v1"}


def peek_noise(path):
    try:
        with Image.open(path) as im:
            return noise_unpack(im.convert("RGB"))
    except Exception:
        return None


# ================= 音频隐写（WAV LSB） =================
def wav_params(path):
    with wave.open(path, "rb") as w:
        return {"channels": w.getnchannels(), "sampwidth": w.getsampwidth(),
                "framerate": w.getframerate(), "nframes": w.getnframes()}


def audio_capacity_bytes(params):
    """每个采样值藏 1 bit（16 位深时刚好是样本最低位）"""
    return (params["nframes"] * params["channels"]) // 8


def audio_hide(wav_path, out_path, payload):
    """把 payload 写进每个采样值的最低位，输出仍是能正常播放的 WAV"""
    with wave.open(wav_path, "rb") as w:
        params = w.getparams()
        frames = bytearray(w.readframes(w.getnframes()))

    if params.sampwidth < 2:
        raise ValueError("8 位 WAV 改最低位太明显（会听到沙沙声），请换 16 位或更高")
    cap = (len(frames) // params.sampwidth) // 8
    if len(payload) > cap:
        raise ValueError("容量不足：需要 %s，这个 WAV 最多装 %s"
                         % (human_size(len(payload)), human_size(cap)))

    bits = _payload_bits(payload)
    step = params.sampwidth
    for k, bit in enumerate(bits):
        pos = k * step              # 16/24/32 位小端：最低字节就是样本最低位
        frames[pos] = (frames[pos] & 0xFE) | bit

    with wave.open(out_path, "wb") as out:
        out.setparams(params)
        out.writeframes(bytes(frames))


def _audio_byte_iter(wav_path):
    with wave.open(wav_path, "rb") as w:
        step = w.getsampwidth()
        frames = w.readframes(w.getnframes())
    acc = 0
    n = 0
    for i in range(0, len(frames), step):
        acc = (acc << 1) | (frames[i] & 1)
        n += 1
        if n == 8:
            yield acc
            acc = 0
            n = 0


def audio_extract(wav_path, header_only=False):
    """返回 dict(data/name/version) 或 None"""
    return extract_stream(_audio_byte_iter(wav_path), header_only=header_only)


def peek_audio(path):
    try:
        return audio_extract_auto(path, header_only=True)
    except Exception:
        return None


# ================= MP3 隐写（ID3 私有帧） =================
# MP3 是有损压缩，采样位没法用；这里把数据放进 ID3v2 的 PRIV 私有帧，
# 播放器照常播、标签编辑器里最多看到一条私有帧。
ID3_OWNER = b"StegoTool\x00"


def _synchsafe_to_int(b):
    return ((b[0] & 0x7F) << 21 | (b[1] & 0x7F) << 14
            | (b[2] & 0x7F) << 7 | (b[3] & 0x7F))


def _int_to_synchsafe(n):
    return bytes([(n >> 21) & 0x7F, (n >> 14) & 0x7F, (n >> 7) & 0x7F, n & 0x7F])


def _id3_frames(body, ver):
    """遍历 ID3 帧，产出 (偏移, 帧ID, 帧数据)"""
    i = 0
    while i + 10 <= len(body):
        fid = body[i:i + 4]
        if fid[:1] == b"\x00":          # 到了 padding
            break
        size = (_synchsafe_to_int(body[i + 4:i + 8]) if ver >= 4
                else int.from_bytes(body[i + 4:i + 8], "big"))
        if size <= 0 or i + 10 + size > len(body):
            break
        yield i, fid, body[i + 10:i + 10 + size]
        i += 10 + size


def _id3_frame(fid, data, ver=3):
    size = _int_to_synchsafe(len(data)) if ver >= 4 else len(data).to_bytes(4, "big")
    return fid + size + b"\x00\x00" + data


def mp3_embed(src, out_path, payload):
    """把 payload 塞进 ID3 的 PRIV 帧；已有同 owner 的旧帧会被替换掉"""
    raw = read_bytes(src)
    if raw[:3] == b"ID3":
        ver = raw[3] if raw[3] in (3, 4) else 3
        size = _synchsafe_to_int(raw[6:10])
        if 10 + size > len(raw):
            raise ValueError("ID3 标签长度异常，文件可能损坏")
        body = raw[10:10 + size]
        rest = raw[10 + size:]

        keep = bytearray()
        for off, fid, data in _id3_frames(body, ver):
            if fid == b"PRIV" and data.startswith(ID3_OWNER):
                continue                # 去掉旧的那份，别越写越大
            keep += body[off:off + 10 + len(data)]
        keep += _id3_frame(b"PRIV", ID3_OWNER + payload, ver)

        header = (b"ID3" + raw[3:4] + raw[4:5] + bytes([0])
                  + _int_to_synchsafe(len(keep)))
        write_bytes(out_path, header + bytes(keep) + rest)
    else:
        frame = _id3_frame(b"PRIV", ID3_OWNER + payload, 3)
        header = b"ID3\x03\x00\x00" + _int_to_synchsafe(len(frame))
        write_bytes(out_path, header + frame + raw)
    return os.path.getsize(out_path)


def mp3_extract(path, header_only=False):
    raw = read_bytes(path)
    if raw[:3] != b"ID3":
        raise ValueError("这个文件没有 ID3 标签")
    ver = raw[3]
    size = _synchsafe_to_int(raw[6:10])
    if 10 + size > len(raw):
        raise ValueError("ID3 标签长度异常，文件可能损坏")
    body = raw[10:10 + size]
    for _off, fid, data in _id3_frames(body, ver):
        if fid != b"PRIV" or not data.startswith(ID3_OWNER):
            continue
        payload = data[len(ID3_OWNER):]
        hdr = _parse_header(payload)
        if hdr is None:
            continue
        version, flags, name, length, hsize = hdr
        info = {"version": version, "name": name,
                "encrypted": bool(flags & FLAG_ENCRYPTED), "length": length}
        if header_only:
            return info
        content = payload[hsize:hsize + length]
        if len(content) != length:
            raise ValueError("数据不完整")
        info["data"] = content
        return info
    return None


def audio_hide_auto(cover, out_path, payload):
    """WAV 走采样位；MP3 走 ID3 私有帧"""
    if cover.lower().endswith(".mp3"):
        return mp3_embed(cover, out_path, payload)
    return audio_hide(cover, out_path, payload)


def audio_extract_auto(path, header_only=False):
    if path.lower().endswith(".mp3"):
        return mp3_extract(path, header_only)
    return audio_extract(path, header_only)


# ================= 视频隐写（容器尾部嵌入） =================
# 说明：H.264/H.265 是有损压缩，像素最低位会被量化掉，所以"改像素"对成品 MP4 不成立。
# 这里用的是容器级方案：在文件尾部追加一段带标记的数据，视频照常播放。
APPEND_MAGIC = b"STG5"
TRAILER_MAGIC = b"STGE"


def build_append_payload(data, name=""):
    nm = safe_name(name).encode("utf-8")[:MAX_NAME_BYTES]
    return (APPEND_MAGIC + bytes([len(nm)]) + nm
            + len(data).to_bytes(8, "little") + data)


def video_append(src, out_path, data, name=""):
    """把数据追加到视频末尾，原来的视频内容一个字节都不动"""
    payload = build_append_payload(data, name)
    trailer = (TRAILER_MAGIC + len(payload).to_bytes(8, "little")
               + (zlib.crc32(payload) & 0xFFFFFFFF).to_bytes(4, "little"))
    with open(src, "rb") as fi, open(out_path, "wb") as fo:
        shutil.copyfileobj(fi, fo, 1024 * 1024)
        fo.write(payload)
        fo.write(trailer)
    return len(payload) + len(trailer)


def _read_trailer(f):
    f.seek(0, 2)
    size = f.tell()
    if size < 16:
        raise ValueError("文件太小，不可能是本工具写入的")
    f.seek(-16, 2)
    tail = f.read(16)
    if tail[:4] != TRAILER_MAGIC:
        raise ValueError("没有找到隐藏数据（文件尾没有 STGE 标记）")
    length = int.from_bytes(tail[4:12], "little")
    crc = int.from_bytes(tail[12:16], "little")
    if length <= 0 or length > size - 16:
        raise ValueError("长度字段异常，文件可能被改过")
    return size, length, crc


def video_extract(path, header_only=False):
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        size, length, crc = _read_trailer(f)
        start = size - 16 - length
        f.seek(start)
        head = f.read(min(13 + MAX_NAME_BYTES, length))
        if len(head) < 5 or head[:4] != APPEND_MAGIC:
            raise ValueError("载荷标记不对，不像是本工具写入的")
        nlen = head[4]
        if len(head) < 13 + nlen:
            raise ValueError("数据被截断")
        name = safe_name(head[5:5 + nlen].decode("utf-8", "replace"))
        dlen = int.from_bytes(head[5 + nlen:13 + nlen], "little")
        info = {"name": name, "length": dlen, "version": "v4"}
        if header_only:
            return info
        f.seek(start)
        payload = f.read(length)
    if len(payload) != length:
        raise ValueError("数据不完整")
    if (zlib.crc32(payload) & 0xFFFFFFFF) != crc:
        raise ValueError("校验失败：数据被改过或损坏")
    body = payload[13 + nlen:13 + nlen + dlen]
    if len(body) != dlen:
        raise ValueError("数据不完整")
    info["data"] = body
    return info


def peek_video(path):
    try:
        return video_extract(path, header_only=True)
    except Exception:
        return None


def probe_trailer(path):
    """只查文件尾有没有 STGE 标记（视频/MP3 追加式隐写）"""
    try:
        size = os.path.getsize(path)
        if size < 16:
            return None
        with open(path, "rb") as f:
            f.seek(-16, 2)
            if f.read(4) != TRAILER_MAGIC:
                return None
        return video_extract(path, header_only=True)
    except Exception:
        return None


# ================= 通用容器解析（音频用） =================
def extract_stream(byte_iter, header_only=False):
    """从"每次产出一个字节"的流里解析 STG4/STG2 容器"""
    buf = bytearray()
    hdr = None
    for v in byte_iter:
        buf.append(v)
        if hdr is None:
            if len(buf) == 4 and bytes(buf) not in (LSB_MAGIC, LSB_MAGIC_V2):
                return None
            if len(buf) >= 6:
                hdr = _parse_header(bytes(buf))
                if hdr is None and len(buf) > 14 + MAX_NAME_BYTES:
                    return None
            continue
        version, flags, name, length, hsize = hdr
        if length > MAX_LSB_BYTES:
            raise ValueError("长度字段异常（%d 字节），文件可能不是本工具生成的" % length)
        info = {"version": version, "name": name,
                "encrypted": bool(flags & FLAG_ENCRYPTED),
                "length": length, "depth": 1}
        if header_only:
            if len(buf) >= hsize:
                return info
            continue
        if len(buf) >= hsize + length:
            info["data"] = bytes(buf[hsize:hsize + length])
            return info
    return None


# ================= 零宽文本 =================
ZW0 = "\u200b"
ZW1 = "\u200c"


def zw_encode(text):
    bits = "".join(format(b, "08b") for b in text.encode("utf-8"))
    return "".join(ZW0 if bit == "0" else ZW1 for bit in bits)


def zw_decode(text):
    bits = "".join("0" if c == ZW0 else "1" for c in text if c in (ZW0, ZW1))
    if not bits:
        return None
    ba = bytearray()
    for i in range(0, len(bits), 8):
        chunk = bits[i:i + 8]
        if len(chunk) == 8:
            ba.append(int(chunk, 2))
    return bytes(ba)


def _chi_per_df(img):
    hist = img.histogram()
    chi = 0.0
    df = 0
    for band in range(3):
        hh = hist[band * 256:(band + 1) * 256]
        for k in range(128):
            n0, n1 = hh[2 * k], hh[2 * k + 1]
            e = (n0 + n1) / 2.0
            if e <= 0:
                continue
            chi += ((n0 - e) ** 2) / e + ((n1 - e) ** 2) / e
            df += 1
    return (chi / df if df else 0.0)


def lsb_metrics(img):
    """返回 (ratio, chi_per_df)

    ratio 只是"奇数低位占多少"，纯色截图会天然偏离 0.5，单看它必然误判。
    chi_per_df 是相邻值对（2k, 2k+1）的卡方统计量除以自由度。
    注意：平滑渐变/高噪声照片也会让它很小，所以它只能当参考，不能单独定性。
    """
    raw = img.tobytes()
    odd = raw.translate(_ODD_TABLE).count(1)
    ratio = odd / len(raw) if raw else 0.0
    return ratio, _chi_per_df(img)


def split_uniformity(img):
    """上半 / 下半 的 chi_per_df 对比

    我们这类工具都是从第一行开始顺序写的：如果数据只填了一半，上半部分的
    低位会明显比下半更"随机"。这个比值比整图统计更有区分度。
    """
    w, h = img.size
    if h < 8:
        return None, None
    top = img.crop((0, 0, w, h // 2))
    bottom = img.crop((0, h // 2, w, h))
    return _chi_per_df(top), _chi_per_df(bottom)


# ================= 前后对比 =================
def compare_images(before_path, after_path):
    """算出原图/结果图的差异，返回 dict（含 PIL 图，供预览用）"""
    a = Image.open(before_path).convert("RGB")
    b = Image.open(after_path).convert("RGB")
    if a.size != b.size:
        raise ValueError("两张图尺寸不同：%dx%d 对 %dx%d"
                         % (a.size[0], a.size[1], b.size[0], b.size[1]))

    diff = ImageChops.difference(a, b)      # 这个和下面的统计都是 C 层做的
    st = ImageStat.Stat(diff)
    w, h = a.size
    mse = sum(st.sum2) / float(w * h * 3)
    psnr = None if mse <= 0 else 10.0 * math.log10((255.0 ** 2) / mse)
    return {
        "before": a,
        "after": b,
        "diff": diff,
        "max_diff": max(e[1] for e in diff.getextrema()),
        "mean_diff": sum(st.mean) / 3.0,
        "psnr": psnr,
        "size": (w, h),
    }


def amplify_diff(diff, factor):
    """把差异放大，肉眼才看得出改动集中在哪"""
    if factor <= 1:
        return diff.copy()
    lut = [min(255, v * factor) for v in range(256)]
    return diff.point(lut * 3)      # point 对多通道图要按通道给 LUT


def diff_verdict(psnr):
    if psnr is None:
        return "两张图完全一致"
    if psnr >= 50:
        return "几乎不可能被看出来"
    if psnr >= 40:
        return "基本看不出来（>40dB 通常算肉眼不可见）"
    if psnr >= 35:
        return "仔细看可能有点痕迹"
    return "比较明显了，建议换 1 位/通道或换张更复杂的图"


class CompareWindow(ctk.CTkToplevel):
    """原图 / 隐写后 / 差异放大 三栏对比"""

    def __init__(self, master, data, log=None, auto=True):
        super().__init__(master)
        self.data = data
        self.log = log or (lambda m: None)
        self.title("对比：原图 vs 隐写后")
        self.geometry("1000x600")
        self.minsize(900, 560)
        if auto:
            self.after(120, self.grab_set)

        w, h = data["size"]
        ctk.CTkLabel(self, text="%d × %d" % (w, h), text_color="gray",
                     font=ctk.CTkFont(size=12)).pack(pady=(10, 4))

        panes = ctk.CTkFrame(self, fg_color="transparent")
        panes.pack(fill="both", expand=True, padx=14)
        self.lbl_before = self._pane(panes, "原图")
        self.lbl_after = self._pane(panes, "隐写后")
        self.lbl_diff = self._pane(panes, "差异放大")

        ctl = ctk.CTkFrame(self, fg_color="transparent")
        ctl.pack(fill="x", padx=16, pady=(4, 2))
        ctk.CTkLabel(ctl, text="差异放大倍数:").pack(side="left")
        self.factor = ctk.StringVar(value="×32")
        ctk.CTkSegmentedButton(ctl, values=["×1", "×8", "×32"], variable=self.factor,
                               command=lambda _v: self._refresh(),
                               width=200).pack(side="left", padx=8)
        ctk.CTkButton(ctl, text="保存对比图", width=110, fg_color="#555555",
                      command=self._save_pair).pack(side="right")

        psnr = data["psnr"]
        txt = ("最大差异 %d/255，平均 %.2f" % (data["max_diff"], data["mean_diff"]))
        txt += "，PSNR %s dB —— %s" % ("∞" if psnr is None else "%.1f" % psnr,
                                       diff_verdict(psnr))
        self.lbl_stats = ctk.CTkLabel(self, text=txt, font=ctk.CTkFont(size=12))
        self.lbl_stats.pack(pady=(0, 2))
        self.lbl_note = ctk.CTkLabel(
            self, text="提示：差异图里亮点就是被改动的像素；1 位/通道通常只有零星亮点，"
                       "3 位/通道会成片发亮。",
            text_color="gray", font=ctk.CTkFont(size=11))
        self.lbl_note.pack(pady=(0, 10))

        self._thumbs = {}
        self._refresh()

    def _pane(self, parent, caption):
        box = ctk.CTkFrame(parent)
        box.pack(side="left", fill="both", expand=True, padx=6, pady=4)
        ctk.CTkLabel(box, text=caption, font=ctk.CTkFont(size=12, weight="bold")).pack(pady=(6, 2))
        lbl = ctk.CTkLabel(box, text="")
        lbl.pack(padx=6, pady=(0, 8))
        return lbl

    def _thumb(self, img, box=(300, 300)):
        im = img.copy()
        im.thumbnail(box, Image.LANCZOS)
        return im

    def _refresh(self):
        factor = {"×1": 1, "×8": 8, "×32": 32}.get(self.factor.get(), 32)
        d = self.data
        pair = (
            (self.lbl_before, d["before"]),
            (self.lbl_after, d["after"]),
            (self.lbl_diff, amplify_diff(d["diff"], factor)),
        )
        for lbl, img in pair:
            thumb = self._thumb(img)
            cimg = ctk.CTkImage(light_image=thumb, dark_image=thumb, size=thumb.size)
            lbl.configure(image=cimg, text="")
            lbl.image = cimg            # 别让 GC 回收
            self._thumbs[id(lbl)] = cimg

    def _save_pair(self):
        out = filedialog.asksaveasfilename(
            title="保存对比图", initialfile="对比图.png",
            defaultextension=".png", filetypes=[("PNG", "*.png")])
        if not out:
            return
        d = self.data
        factor = {"×1": 1, "×8": 8, "×32": 32}.get(self.factor.get(), 32)
        sides = [d["before"], d["after"], amplify_diff(d["diff"], factor)]
        unit = 320
        canvas = Image.new("RGB", (unit * 3 + 20, unit), (20, 20, 20))
        for i, img in enumerate(sides):
            im = img.copy()
            im.thumbnail((unit - 10, unit - 10), Image.LANCZOS)
            canvas.paste(im, (i * (unit + 10) + 5, 5))
        canvas.save(unique_path(out), format="PNG")
        self.log("[🎉] 对比图已保存: %s" % out)


# ================= GUI =================
class StegoApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("隐写术工具 v4.3.1")
        self.geometry("860x760")
        self.resizable(False, False)

        self.log_queue = queue.Queue()
        self.ui_queue = queue.Queue()
        self._busy = False

        self.tabview = ctk.CTkTabview(self, width=820, height=560)
        self.tabview.pack(padx=20, pady=10)

        self.tabview.add("图片 LSB 隐写")
        self.tabview.add("多面体 (MP4+ZIP)")
        self.tabview.add("AES 加密隐写")
        self.tabview.add("零宽文本")
        self.tabview.add("NTFS 数据流")
        self.tabview.add("噪点图隐写")
        self.tabview.add("音频隐写")
        self.tabview.add("视频隐写")
        self.tabview.add("隐写探测器")

        self._build_tab_lsb()
        self._build_tab_polyglot()
        self._build_tab_aes()
        self._build_tab_text()
        self._build_tab_ads()
        self._build_tab_noise()
        self._build_tab_audio()
        self._build_tab_video()
        self._build_tab_detector()

        self.log_box = ctk.CTkTextbox(self, height=110, font=("Consolas", 12),
                                      text_color="#00FF00", fg_color="#1E1E1E")
        self.log_box.pack(padx=20, pady=(0, 16), fill="both", expand=True)

        self.after(80, self._drain)
        self.log("系统就绪。欢迎使用隐写术工具，请选择上方标签页进行操作...\n")
        self.log("v4.3：AES 页升级为 STG7 —— scrypt / PBKDF2 动态密钥派生 + "
                 "AES-256-GCM 认证加密（64KB 分块）+ 可选 zlib 预压缩 + SHA-256 完整性校验。\n")
        self.log("      旧 STG3 / v1 加密图仍可解密；其余功能（抗检测 LSB、音频、视频、探测器）不变。\n")
        self._refresh_capacity()

    # ---------- 日志 ----------
    def log(self, msg):
        self.log_queue.put(str(msg))

    def _drain(self):
        while not self.ui_queue.empty():
            try:
                fn = self.ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                fn()
            except Exception as e:
                self.log("[❌] 界面回调出错: %s" % e)
        while not self.log_queue.empty():
            try:
                msg = self.log_queue.get_nowait()
            except queue.Empty:
                break
            self.log_box.insert("end", msg + "\n")
            self.log_box.see("end")
        self.after(80, self._drain)

    def post(self, fn):
        """工作线程要动界面，只能走这里（Tk 不是线程安全的）"""
        self.ui_queue.put(fn)

    def show_compare(self, before, after):
        """原图 / 隐写后 / 差异放大 三栏对比"""
        try:
            data = compare_images(before, after)
        except Exception as e:
            self.log("[!] 对比图打不开: %s" % e)
            return
        psnr = data["psnr"]
        self.log("[i] 对比：最大差异 %d/255，PSNR %s dB"
                 % (data["max_diff"], "∞" if psnr is None else "%.1f" % psnr))
        CompareWindow(self, data, self.log)

    def _spawn(self, func, *args):
        if self._busy:
            self.log("[!] 上一个任务还没结束，稍等一下")
            return
        self._busy = True

        def runner():
            try:
                func(*args)
            except Exception as e:
                self.log("[❌] 错误: %s" % e)
            finally:
                self._busy = False

        threading.Thread(target=runner, daemon=True).start()

    # ---------- 选文件 / 保存 ----------
    def _select_file(self, entry, filetypes=None):
        path = filedialog.askopenfilename(filetypes=filetypes or [("All Files", "*.*")])
        if path:
            entry.delete(0, "end")
            entry.insert(0, path)
            self._refresh_capacity()
            self._refresh_media_hints()

    def _refresh_media_hints(self):
        """选了音频就把容量/方式算出来"""
        if not hasattr(self, "lbl_audio_cap"):
            return
        path = self.entry_audio_cover.get().strip()
        if not path or not os.path.isfile(path):
            self.lbl_audio_cap.configure(text="选一个 WAV / MP3，这里会显示能藏多少")
            return
        secret = self.entry_audio_secret.get().strip()
        need = os.path.getsize(secret) if secret and os.path.isfile(secret) else 0

        if path.lower().endswith(".mp3"):
            txt = "🎧 MP3 · ID3 私有帧 · 容量基本不限"
            if need:
                txt += "；要藏的文件约 %s（放得下 ✓）" % human_size(need)
            self.lbl_audio_cap.configure(text=txt)
            return
        try:
            params = wav_params(path)
        except Exception as e:
            self.lbl_audio_cap.configure(text="读不了这个 WAV（需要未压缩 PCM）：%s" % e)
            return
        cap = audio_capacity_bytes(params)
        txt = "🎵 %dHz · %d 声道 · %d 位 → 最多能藏 %s" % (
            params["framerate"], params["channels"],
            params["sampwidth"] * 8, human_size(cap))
        if need:
            txt += "；要藏的文件约 %s" % human_size(need)
            txt += "（放得下 ✓）" if need <= cap else "（⚠️ 放不下）"
        self.lbl_audio_cap.configure(text=txt)

    def _depth_of(self, var):
        return DEPTH_CHOICES.get(var.get(), 1)

    def _ask_save(self, title, default_name="", default_ext=""):
        kw = {"title": title}
        if default_name:
            kw["initialfile"] = default_name
        if default_ext:
            kw["defaultextension"] = default_ext
        return filedialog.asksaveasfilename(**kw)

    @staticmethod
    def _ensure_ext(path, ext):
        """用户把后缀删了也给他补回去"""
        if ext and not os.path.splitext(path)[1]:
            return path + ext
        return path

    def _refresh_capacity(self):
        """载体图片一选好就把容量算出来，别等点了才知道装不下"""
        rows = (
            (getattr(self, "entry_lsb_cover", None), getattr(self, "entry_lsb_secret", None),
             getattr(self, "lbl_lsb_cap", None), getattr(self, "depth_lsb", None), False),
            (getattr(self, "entry_aes_cover", None), getattr(self, "entry_aes_secret", None),
             getattr(self, "lbl_aes_cap", None), getattr(self, "depth_aes", None), True),
        )
        for cover_entry, secret_entry, label, depth_var, encrypted in rows:
            if label is None or cover_entry is None:
                continue
            cover = cover_entry.get().strip()
            if not cover or not os.path.isfile(cover):
                label.configure(text="选一张载体图片，这里会显示最多能藏多少")
                continue
            try:
                with Image.open(cover) as im:
                    w, h = im.size
                    rgb = im.convert("RGB")
            except Exception as e:
                label.configure(text="读不出这张图：%s" % e)
                continue
            robust_on = (not encrypted and getattr(self, "robust_lsb", None) is not None
                         and self.robust_lsb.get())
            if robust_on:
                k = ROBUST_K_CHOICES.get(self.robust_k.get(), ROBUST_DEFAULT_K)
                cap = robust_capacity_bytes(rgb, k)
                txt = "🛡️ %d×%d，抗检测 k=%d（矩阵编码）→ 最多能藏 %s" % (w, h, k, human_size(cap))
            else:
                depth = self._depth_of(depth_var) if depth_var is not None else 1
                cap = (w * h * 3 * depth) // 8
                txt = "📦 %d×%d，%d 位/通道 → 最多能藏 %s" % (w, h, depth, human_size(cap))
            secret = secret_entry.get().strip() if secret_entry is not None else ""
            if secret and os.path.isfile(secret):
                need = os.path.getsize(secret)
                if encrypted:
                    need = aes_overhead(need)
                txt += "；要藏的文件约 %s" % human_size(need)
                txt += "（放得下 ✓）" if need <= cap else "（⚠️ 放不下）"
            label.configure(text=txt)

    # ================= Tab 1: 基础 LSB =================
    def _build_tab_lsb(self):
        tab = self.tabview.tab("图片 LSB 隐写")
        ctk.CTkLabel(tab, text="把文件二进制写入图片像素的最低有效位。必须保存为 PNG 格式。",
                     text_color="gray").pack(pady=(5, 8))

        ctk.CTkLabel(tab, text="隐藏文件:").pack(anchor="w", padx=20)
        f1 = ctk.CTkFrame(tab, fg_color="transparent")
        f1.pack(fill="x", padx=20, pady=2)
        self.entry_lsb_secret = ctk.CTkEntry(f1, width=560, placeholder_text="选择要隐藏的文件")
        self.entry_lsb_secret.pack(side="left", padx=(0, 10))
        ctk.CTkButton(f1, text="选择", width=70,
                      command=lambda: self._select_file(self.entry_lsb_secret)).pack(side="left")

        ctk.CTkLabel(tab, text="载体图片 (需PNG/BMP):").pack(anchor="w", padx=20)
        f2 = ctk.CTkFrame(tab, fg_color="transparent")
        f2.pack(fill="x", padx=20, pady=2)
        self.entry_lsb_cover = ctk.CTkEntry(f2, width=560, placeholder_text="选择一张图片")
        self.entry_lsb_cover.pack(side="left", padx=(0, 10))
        ctk.CTkButton(f2, text="选择", width=70,
                      command=lambda: self._select_file(
                          self.entry_lsb_cover, [("Image", "*.png *.bmp")])).pack(side="left")

        f3 = ctk.CTkFrame(tab, fg_color="transparent")
        f3.pack(fill="x", padx=20, pady=(6, 0))
        ctk.CTkLabel(f3, text="写入密度:").pack(side="left")
        self.depth_lsb = ctk.StringVar(value=list(DEPTH_CHOICES)[0])
        self.depth_menu = ctk.CTkOptionMenu(f3, values=list(DEPTH_CHOICES), variable=self.depth_lsb,
                                            width=300, command=lambda _v: self._refresh_capacity())
        self.depth_menu.pack(side="left", padx=(6, 0))

        f3b = ctk.CTkFrame(tab, fg_color="transparent")
        f3b.pack(fill="x", padx=20, pady=(4, 0))
        self.robust_lsb = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(f3b, text="🛡️ 抗检测", variable=self.robust_lsb, width=110,
                        command=self._on_robust_toggle).pack(side="left")
        ctk.CTkLabel(f3b, text="密钥:").pack(side="left", padx=(6, 4))
        self.entry_lsb_key = ctk.CTkEntry(f3b, width=190, placeholder_text="可选，建议填上")
        self.entry_lsb_key.pack(side="left")
        ctk.CTkLabel(f3b, text="强度:").pack(side="left", padx=(8, 4))
        self.robust_k = ctk.StringVar(value="k=3（均衡，推荐）")
        self.k_menu = ctk.CTkOptionMenu(f3b, values=list(ROBUST_K_CHOICES), variable=self.robust_k,
                                        width=185, state="disabled",
                                        command=lambda _v: self._refresh_capacity())
        self.k_menu.pack(side="left")

        self.lbl_lsb_cap = ctk.CTkLabel(tab, text="", text_color="#6cb6ff",
                                        font=ctk.CTkFont(size=12))
        self.lbl_lsb_cap.pack(anchor="w", padx=20, pady=(4, 0))

        ctk.CTkButton(tab, text="🚀 执行隐藏",
                      command=lambda: self._spawn(self._lsb_hide,
                                                  self.entry_lsb_secret.get(),
                                                  self.entry_lsb_cover.get(),
                                                  self._depth_of(self.depth_lsb),
                                                  self.compare_auto.get(),
                                                  bool(self.robust_lsb.get()),
                                                  self.entry_lsb_key.get(),
                                                  ROBUST_K_CHOICES.get(self.robust_k.get(),
                                                                       ROBUST_DEFAULT_K))
                      ).pack(pady=8)

        self.compare_auto = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(tab, text="隐藏后自动弹出对比图（原图 / 隐写后 / 差异放大）",
                        variable=self.compare_auto,
                        font=ctk.CTkFont(size=11)).pack(pady=(0, 4))

        ctk.CTkLabel(tab, text="提取图片:").pack(anchor="w", padx=20, pady=(6, 0))
        f4 = ctk.CTkFrame(tab, fg_color="transparent")
        f4.pack(fill="x", padx=20, pady=2)
        self.entry_lsb_extract = ctk.CTkEntry(f4, width=560, placeholder_text="选择包含秘密的图片")
        self.entry_lsb_extract.pack(side="left", padx=(0, 10))
        ctk.CTkButton(f4, text="选择", width=70,
                      command=lambda: self._select_file(
                          self.entry_lsb_extract, [("Image", "*.png")])).pack(side="left")

        ctk.CTkButton(tab, text="🔓 执行提取", fg_color="#8B0000",
                      command=self._lsb_extract_click).pack(pady=8)

    def _on_robust_toggle(self):
        on = bool(self.robust_lsb.get())
        self.depth_menu.configure(state="disabled" if on else "normal")
        self.k_menu.configure(state="normal" if on else "disabled")
        if on:
            self.log("[i] 抗检测模式：LSB 匹配 + 矩阵编码 + 密钥置乱。"
                     "改动量降到约 0.29 次/bit，值对不会被拉平，位置也打散了。")
            self.log("    注意：提取时密钥必须一致；忘了密钥就解不回来。")
        self._refresh_capacity()

    def _lsb_hide(self, secret_path, cover_path, depth=1, want_compare=True,
                  robust=False, key="", k=ROBUST_DEFAULT_K):
        if not secret_path or not cover_path:
            return self.log("[!] 先选好隐藏文件和载体图片")
        if not os.path.isfile(secret_path):
            return self.log("[❌] 隐藏文件不存在: %s" % secret_path)
        if not os.path.isfile(cover_path):
            return self.log("[❌] 载体图片不存在: %s" % cover_path)

        secret_data = read_bytes(secret_path)
        with Image.open(cover_path) as im:
            img = im.convert("RGB")

        if robust:
            payload = build_robust_payload(secret_data, os.path.basename(secret_path), k)
            self.log("[*] 抗检测模式 k=%d：载体 %dx%d，最多能藏 %s；本次要藏 %s"
                     % (k, img.size[0], img.size[1],
                        human_size(robust_capacity_bytes(img, k)), human_size(len(payload))))
            new_img = embed_robust(img, payload, k, key)
            out = unique_path(os.path.splitext(cover_path)[0] + "_robust.png")
        else:
            payload = build_lsb_payload(secret_data, os.path.basename(secret_path))
            self.log("[*] 载体 %dx%d，%d 位/通道，最多能藏 %s；本次要藏 %s"
                     % (img.size[0], img.size[1], depth,
                        human_size(capacity_bytes(img, depth)), human_size(len(payload))))
            new_img = embed_lsb(img, payload, depth)
            out = unique_path(os.path.splitext(cover_path)[0] + "_secret.png")

        new_img.save(out, format="PNG")
        self.log("[🎉] 隐写成功: %s" % out)
        if want_compare:
            self.post(lambda: self.show_compare(cover_path, out))

    def _lsb_extract_click(self):
        path = self.entry_lsb_extract.get().strip()
        if not path:
            return self.log("[!] 先选一张要提取的图片")
        if not os.path.isfile(path):
            return self.log("[❌] 图片不存在: %s" % path)

        key = self.entry_lsb_key.get()
        info = peek_robust(path, key)      # 先按抗检测格式找（带密钥）
        use_robust = info is not None
        if not info:
            info = peek_lsb(path)          # 再按老格式找
        default_name = (info or {}).get("name") or \
            os.path.splitext(os.path.basename(path))[0] + "_extracted"
        default_name = safe_name(default_name) or "extracted.bin"
        ext = os.path.splitext(default_name)[1]
        if use_robust:
            self.log("[i] 这张图是抗检测格式（k=%d）" % info.get("k", 3))
        elif (info or {}).get("name"):
            self.log("[*] 读到原文件名：%s" % default_name)
        else:
            self.log("[i] 没读到原名（旧版本做的，或不是本工具的图），按图片名生成默认名")

        out_path = self._ask_save("保存提取的文件", default_name, ext)
        if not out_path:
            return
        out_path = self._ensure_ext(out_path, ext)
        self._spawn(self._lsb_extract, path, out_path, use_robust, key)

    def _lsb_extract(self, img_path, out_path, use_robust=False, key=""):
        with Image.open(img_path) as im:
            img = im.convert("RGB")
        if use_robust:
            info = extract_robust(img, key)
        else:
            info = extract_lsb(img)
        if info is None:
            self.log("[❌] 未找到隐藏数据。")
            if self.entry_lsb_key.get().strip():
                self.log("[i] 如果这张图是用抗检测模式做的，检查一下密钥对不对。")
            return
        data = info["data"]
        if not data:
            self.log("[❌] 找到了标记，但数据是空的。")
            return
        out_path = unique_path(out_path)
        write_bytes(out_path, data)
        if info.get("version") == "v4":
            self.log("[🎉] 提取成功（抗检测 v4，k=%d，%s）: %s"
                     % (info.get("k", 3), human_size(len(data)), out_path))
        else:
            self.log("[🎉] 提取成功（%s 格式，%d 位/通道，%s）: %s"
                     % (info["version"], info.get("depth", 1), human_size(len(data)), out_path))

    # ================= Tab 2: 多面体 (拼接) =================
    def _build_tab_polyglot(self):
        tab = self.tabview.tab("多面体 (MP4+ZIP)")
        ctk.CTkLabel(tab, text="把 ZIP 拼接在 MP4/图片尾部。双击能看，用 WinRAR 打开能解压。",
                     text_color="gray").pack(pady=(5, 15))

        f1 = ctk.CTkFrame(tab, fg_color="transparent")
        f1.pack(fill="x", padx=20, pady=5)
        ctk.CTkLabel(f1, text="外壳文件 (MP4/JPG):").pack(side="left")
        self.entry_poly_media = ctk.CTkEntry(f1, width=480)
        self.entry_poly_media.pack(side="left", padx=5)
        ctk.CTkButton(f1, text="选择", width=60,
                      command=lambda: self._select_file(
                          self.entry_poly_media,
                          [("Media", "*.mp4 *.mkv *.jpg *.png")])).pack(side="left")

        f2 = ctk.CTkFrame(tab, fg_color="transparent")
        f2.pack(fill="x", padx=20, pady=5)
        ctk.CTkLabel(f2, text="隐藏的 ZIP 文件:").pack(side="left")
        self.entry_poly_zip = ctk.CTkEntry(f2, width=480)
        self.entry_poly_zip.pack(side="left", padx=5)
        ctk.CTkButton(f2, text="选择", width=60,
                      command=lambda: self._select_file(
                          self.entry_poly_zip, [("ZIP", "*.zip")])).pack(side="left")

        ctk.CTkButton(tab, text="🚀 执行拼接",
                      command=lambda: self._spawn(
                          self._polyglot_merge,
                          self.entry_poly_media.get(),
                          self.entry_poly_zip.get())).pack(pady=20)

    def _polyglot_merge(self, m_path, z_path):
        if not m_path or not z_path:
            return self.log("[!] 先选好外壳文件和 ZIP")
        if not os.path.isfile(m_path) or not os.path.isfile(z_path):
            return self.log("[❌] 文件不存在，检查一下路径")
        ext = os.path.splitext(m_path)[1]
        out = unique_path(os.path.splitext(m_path)[0] + "_polyglot" + ext)
        with open(m_path, "rb") as fm, open(z_path, "rb") as fz, open(out, "wb") as fo:
            shutil.copyfileobj(fm, fo, 1024 * 1024)
            shutil.copyfileobj(fz, fo, 1024 * 1024)
        self.log("[🎉] 拼接成功: %s（%s）" % (out, human_size(os.path.getsize(out))))
        self.log("    -> 用 WinRAR 强行打开它试试")

    # ================= Tab 3: AES 加密隐写 (套娃) =================
    def _build_tab_aes(self):
        tab = self.tabview.tab("AES 加密隐写")
        ctk.CTkLabel(tab, text="scrypt/PBKDF2 派生密钥 → zlib 预压缩 → AES-256-GCM 分块加密 → 藏进图片。",
                     text_color="gray").pack(pady=(5, 8))

        ctk.CTkLabel(tab, text="设置密码:").pack(anchor="w", padx=20)
        self.entry_aes_pwd = ctk.CTkEntry(tab, width=320, show="*")
        self.entry_aes_pwd.pack(anchor="w", padx=20, pady=2)

        f1 = ctk.CTkFrame(tab, fg_color="transparent")
        f1.pack(fill="x", padx=20, pady=5)
        ctk.CTkLabel(f1, text="隐藏文件:").pack(side="left")
        self.entry_aes_secret = ctk.CTkEntry(f1, width=480)
        self.entry_aes_secret.pack(side="left", padx=5)
        ctk.CTkButton(f1, text="选择", width=60,
                      command=lambda: self._select_file(self.entry_aes_secret)).pack(side="left")

        f2 = ctk.CTkFrame(tab, fg_color="transparent")
        f2.pack(fill="x", padx=20, pady=5)
        ctk.CTkLabel(f2, text="载体图片:").pack(side="left")
        self.entry_aes_cover = ctk.CTkEntry(f2, width=480)
        self.entry_aes_cover.pack(side="left", padx=5)
        ctk.CTkButton(f2, text="选择", width=60,
                      command=lambda: self._select_file(
                          self.entry_aes_cover, [("Image", "*.png")])).pack(side="left")

        f2b = ctk.CTkFrame(tab, fg_color="transparent")
        f2b.pack(fill="x", padx=20, pady=(2, 0))
        ctk.CTkLabel(f2b, text="写入密度:").pack(side="left")
        self.depth_aes = ctk.StringVar(value=list(DEPTH_CHOICES)[0])
        ctk.CTkOptionMenu(f2b, values=list(DEPTH_CHOICES), variable=self.depth_aes,
                          width=300, command=lambda _v: self._refresh_capacity()
                          ).pack(side="left", padx=(6, 0))

        f2c = ctk.CTkFrame(tab, fg_color="transparent")
        f2c.pack(fill="x", padx=20, pady=(4, 0))
        ctk.CTkLabel(f2c, text="密钥派生:").pack(side="left")
        self.aes_kdf = ctk.StringVar(value="scrypt（推荐，吃内存抗 GPU）")
        ctk.CTkOptionMenu(f2c, values=["scrypt（推荐，吃内存抗 GPU）", "PBKDF2-SHA256 60万次"],
                          variable=self.aes_kdf, width=250).pack(side="left", padx=(6, 12))
        self.aes_compress = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(f2c, text="zlib 预压缩", variable=self.aes_compress).pack(side="left")

        self.lbl_aes_cap = ctk.CTkLabel(tab, text="", text_color="#6cb6ff",
                                        font=ctk.CTkFont(size=12))
        self.lbl_aes_cap.pack(anchor="w", padx=20, pady=(4, 0))

        ctk.CTkButton(tab, text="🔒 加密并隐藏",
                      command=lambda: self._spawn(self._aes_hide,
                                                  self.entry_aes_pwd.get(),
                                                  self.entry_aes_secret.get(),
                                                  self.entry_aes_cover.get(),
                                                  self._depth_of(self.depth_aes),
                                                  self.compare_auto.get(),
                                                  self.aes_kdf.get(),
                                                  bool(self.aes_compress.get()))
                      ).pack(pady=8)

        f3 = ctk.CTkFrame(tab, fg_color="transparent")
        f3.pack(fill="x", padx=20, pady=10)
        ctk.CTkLabel(f3, text="提取并解密:").pack(side="left")
        self.entry_aes_extract = ctk.CTkEntry(f3, width=480)
        self.entry_aes_extract.pack(side="left", padx=5)
        ctk.CTkButton(f3, text="选择", width=60,
                      command=lambda: self._select_file(
                          self.entry_aes_extract, [("Image", "*.png")])).pack(side="left")

        ctk.CTkButton(tab, text="🔓 提取并解密", fg_color="#8B0000",
                      command=self._aes_extract_click).pack(pady=5)

    def _aes_hide(self, pwd, secret_path, cover_path, depth=1, want_compare=True,
                  kdf_choice="scrypt（推荐，吃内存抗 GPU）", compress=True):
        if not pwd or not secret_path or not cover_path:
            return self.log("[!] 密码、隐藏文件、载体图片都要填")
        if not os.path.isfile(secret_path):
            return self.log("[❌] 隐藏文件不存在: %s" % secret_path)
        if not os.path.isfile(cover_path):
            return self.log("[❌] 载体图片不存在: %s" % cover_path)
        if len(pwd) < 8:
            self.log("[⚠️] 密码短于 8 位，离线爆破会容易很多")

        data = read_bytes(secret_path)
        name = os.path.basename(secret_path)
        kdf = "pbkdf2" if "pbkdf2" in (kdf_choice or "").lower() else "scrypt"
        self.log("[*] 正在加密（%s + AES-256-GCM 分块%s）..."
                 % (kdf.upper(), " + zlib 预压缩" if compress else ""))
        blob = stg7_pack(pwd, data, kdf=kdf, compress=compress)
        info7 = stg7_info(blob)
        self.log("[i] STG7 容器：%s / %d 块 / 明文 %s → 密文 %s%s"
                 % ("scrypt" if info7["kdf"] == KDF_SCRYPT else "PBKDF2",
                    max(1, (info7["comp_len"] + info7["chunk_size"] - 1) // info7["chunk_size"]),
                    human_size(info7["plain_len"]), human_size(len(blob)),
                    "（已压缩）" if info7["compressed"] else ""))
        payload = build_lsb_payload(blob, name, encrypted=True)
        with Image.open(cover_path) as im:
            img = im.convert("RGB")
        self.log("[*] 载体 %dx%d，%d 位/通道，最多能藏 %s；加密后约 %s"
                 % (img.size[0], img.size[1], depth,
                    human_size(capacity_bytes(img, depth)), human_size(len(payload))))
        new_img = embed_lsb(img, payload, depth)
        out = unique_path(os.path.splitext(cover_path)[0] + "_aes_secret.png")
        new_img.save(out, format="PNG")
        self.log("[🎉] 加密隐写成功: %s" % out)
        if want_compare:
            self.post(lambda: self.show_compare(cover_path, out))

    def _aes_extract_click(self):
        pwd = self.entry_aes_pwd.get()
        path = self.entry_aes_extract.get().strip()
        if not pwd or not path:
            return self.log("[!] 密码和图片都要填")
        if not os.path.isfile(path):
            return self.log("[❌] 图片不存在: %s" % path)

        info = peek_lsb(path)
        default_name = (info or {}).get("name") or \
            os.path.splitext(os.path.basename(path))[0] + "_decrypted"
        default_name = safe_name(default_name) or "decrypted.bin"
        ext = os.path.splitext(default_name)[1]
        if (info or {}).get("name"):
            self.log("[*] 读到原文件名：%s" % default_name)

        out_path = self._ask_save("保存解密的文件", default_name, ext)
        if not out_path:
            return
        out_path = self._ensure_ext(out_path, ext)
        self._spawn(self._aes_extract, pwd, path, out_path)

    def _aes_extract(self, pwd, img_path, out_path):
        with Image.open(img_path) as im:
            img = im.convert("RGB")
        info = extract_lsb(img)
        if info is None:
            return self.log("[❌] 未找到隐藏数据。")
        try:
            decrypted = aes_unpack(pwd, info["data"])
        except InvalidToken as e:
            # 密码错 / 密文被篡改 都走这里，统一提示；块号只在括号里，方便排查
            detail = str(e) or "校验失败"
            return self.log("[❌] 密码错误或数据损坏，解密失败（%s）" % detail)
        except ValueError as e:
            return self.log("[❌] 数据损坏：%s" % e)
        if not decrypted:
            return self.log("[❌] 解密出来是空文件。")
        out_path = unique_path(out_path)
        try:
            atomic_write_bytes(out_path, decrypted)
        except OSError as e:
            return self.log("[❌] 写文件失败：%s" % e)
        head = info.get("data", b"")[:4]
        fmt = "STG7" if head == STG7_MAGIC else ("STG3" if head == AES_MAGIC else "v1/Fernet")
        self.log("[🎉] 解密提取成功（%s 格式，%s）: %s"
                 % (fmt, human_size(len(decrypted)), out_path))

    # ================= Tab 4: 零宽文本 =================
    def _build_tab_text(self):
        tab = self.tabview.tab("零宽文本")
        ctk.CTkLabel(tab, text="用看不见的字符传递暗号，肉眼防伪。",
                     text_color="gray").pack(pady=5)

        ctk.CTkLabel(tab, text="秘密内容 (建议短句):").pack(anchor="w", padx=20)
        self.entry_txt_secret = ctk.CTkEntry(tab, width=720)
        self.entry_txt_secret.pack(pady=2)

        ctk.CTkButton(tab, text="🚀 生成隐形文本", command=self._text_hide).pack(pady=5)

        self.txt_out = ctk.CTkTextbox(tab, height=100, width=720)
        self.txt_out.pack(pady=5)

        ctk.CTkButton(tab, text="🔓 提取秘密", fg_color="#8B0000",
                      command=self._text_extract).pack(pady=5)

    def _text_hide(self):
        secret = self.entry_txt_secret.get()
        if not secret:
            return self.log("[!] 先把要藏的话写进去")
        invisible = zw_encode(secret)
        self.txt_out.delete("1.0", "end")
        self.txt_out.insert("1.0", "今天天气真不错。" + invisible)
        self.log("[🎉] 隐形文本已生成，复制上方文本即可。")

    def _text_extract(self):
        text = self.txt_out.get("1.0", "end-1c")
        raw = zw_decode(text)
        if raw is None:
            return self.log("[❌] 没有发现隐藏信息。")
        try:
            self.log("[🎉] 提取成功: %s" % raw.decode("utf-8"))
        except UnicodeDecodeError:
            self.log("[❌] 解析失败。")

    # ================= Tab 5: NTFS 数据流 (ADS) =================
    def _build_tab_ads(self):
        tab = self.tabview.tab("NTFS 数据流")
        ctk.CTkLabel(tab, text="Windows 文件系统的黑科技。隐藏在图片背后，文件大小完全不变！",
                     text_color="gray").pack(pady=(5, 15))

        f1 = ctk.CTkFrame(tab, fg_color="transparent")
        f1.pack(fill="x", padx=20, pady=5)
        ctk.CTkLabel(f1, text="宿主文件 (任意文件):").pack(side="left")
        self.entry_ads_host = ctk.CTkEntry(f1, width=480)
        self.entry_ads_host.pack(side="left", padx=5)
        ctk.CTkButton(f1, text="选择", width=60,
                      command=lambda: self._select_file(self.entry_ads_host)).pack(side="left")

        f2 = ctk.CTkFrame(tab, fg_color="transparent")
        f2.pack(fill="x", padx=20, pady=5)
        ctk.CTkLabel(f2, text="要隐藏的文件:").pack(side="left")
        self.entry_ads_secret = ctk.CTkEntry(f2, width=480)
        self.entry_ads_secret.pack(side="left", padx=5)
        ctk.CTkButton(f2, text="选择", width=60,
                      command=lambda: self._select_file(self.entry_ads_secret)).pack(side="left")

        ctk.CTkButton(tab, text="👻 写入 ADS 幽灵流",
                      command=lambda: self._spawn(self._ads_write,
                                                  self.entry_ads_host.get(),
                                                  self.entry_ads_secret.get())).pack(pady=10)

        f3 = ctk.CTkFrame(tab, fg_color="transparent")
        f3.pack(fill="x", padx=20, pady=15)
        ctk.CTkLabel(f3, text="提取隐藏文件:").pack(side="left")
        self.entry_ads_extract = ctk.CTkEntry(f3, width=480)
        self.entry_ads_extract.pack(side="left", padx=5)
        ctk.CTkButton(f3, text="选择", width=60,
                      command=lambda: self._select_file(self.entry_ads_extract)).pack(side="left")

        ctk.CTkButton(tab, text="🔓 提取幽灵流", fg_color="#8B0000",
                      command=self._ads_extract_click).pack(pady=5)

    def _ads_write(self, host, secret):
        if not host or not secret:
            return self.log("[!] 宿主文件和要隐藏的文件都要选")
        if sys.platform != "win32":
            return self.log("[❌] 仅支持 Windows 系统。")
        data = read_bytes(secret)
        ads_path = host + ":hidden_data"
        write_bytes(ads_path, data)
        self.log("[🎉] 幽灵流写入成功！宿主文件大小不变（藏了 %s）。" % human_size(len(data)))
        self.log("    -> 在命令行输入: dir /r 查看隐藏流。")

    def _ads_extract_click(self):
        host = self.entry_ads_extract.get().strip()
        if not host:
            return self.log("[!] 先选宿主文件")
        if not os.path.isfile(host):
            return self.log("[❌] 文件不存在: %s" % host)
        # ADS 里没存文件名，用宿主名 + _hidden
        default_name = os.path.splitext(os.path.basename(host))[0] + "_hidden.bin"
        out_path = self._ask_save("保存提取的幽灵文件", default_name)
        if not out_path:
            return
        self._spawn(self._ads_extract, host, out_path)

    def _ads_extract(self, host, out_path):
        if sys.platform != "win32":
            return self.log("[❌] 仅支持 Windows 系统。")
        ads_path = host + ":hidden_data"
        if not os.path.exists(ads_path):
            return self.log("[❌] 该文件没有幽灵流数据。")
        data = read_bytes(ads_path)
        out_path = unique_path(out_path)
        write_bytes(out_path, data)
        self.log("[🎉] 幽灵流提取成功（%s）: %s" % (human_size(len(data)), out_path))

    # ================= Tab 6: 噪点图 (Raw Binary) =================
    def _build_tab_noise(self):
        tab = self.tabview.tab("噪点图隐写")
        ctk.CTkLabel(tab, text="将任意文件转换为纯色噪点图。看起来像乱码，实则是原文件。",
                     text_color="gray").pack(pady=(5, 15))

        f1 = ctk.CTkFrame(tab, fg_color="transparent")
        f1.pack(fill="x", padx=20, pady=5)
        ctk.CTkLabel(f1, text="要转换的文件:").pack(side="left")
        self.entry_noise_in = ctk.CTkEntry(f1, width=480)
        self.entry_noise_in.pack(side="left", padx=5)
        ctk.CTkButton(f1, text="选择", width=60,
                      command=lambda: self._select_file(self.entry_noise_in)).pack(side="left")

        ctk.CTkButton(tab, text="🎨 生成噪点图",
                      command=lambda: self._spawn(self._noise_encode,
                                                  self.entry_noise_in.get())).pack(pady=15)

        f2 = ctk.CTkFrame(tab, fg_color="transparent")
        f2.pack(fill="x", padx=20, pady=5)
        ctk.CTkLabel(f2, text="还原噪点图:").pack(side="left")
        self.entry_noise_out = ctk.CTkEntry(f2, width=480)
        self.entry_noise_out.pack(side="left", padx=5)
        ctk.CTkButton(f2, text="选择", width=60,
                      command=lambda: self._select_file(
                          self.entry_noise_out, [("Image", "*.png")])).pack(side="left")

        ctk.CTkButton(tab, text="🔓 还原文件", fg_color="#8B0000",
                      command=self._noise_decode_click).pack(pady=15)

    def _noise_encode(self, path):
        if not path:
            return self.log("[!] 先选一个文件")
        if not os.path.isfile(path):
            return self.log("[❌] 文件不存在: %s" % path)
        data = read_bytes(path)
        img = noise_pack(data, os.path.basename(path))
        out = unique_path(os.path.splitext(path)[0] + "_noise.png")
        img.save(out, format="PNG")
        self.log("[🎉] 噪点图生成成功: %s（%dx%d，%s -> %s）"
                 % (out, img.size[0], img.size[1], human_size(len(data)),
                    human_size(os.path.getsize(out))))

    def _noise_decode_click(self):
        path = self.entry_noise_out.get().strip()
        if not path:
            return self.log("[!] 先选噪点图")
        if not os.path.isfile(path):
            return self.log("[❌] 图片不存在: %s" % path)
        info = peek_noise(path) or {}
        default_name = info.get("name") or \
            os.path.splitext(os.path.basename(path))[0] + "_restored.bin"
        default_name = safe_name(default_name) or "restored.bin"
        ext = os.path.splitext(default_name)[1]
        if info.get("name"):
            self.log("[*] 读到原文件名：%s" % default_name)
        out_path = self._ask_save("保存还原的文件", default_name, ext)
        if not out_path:
            return
        out_path = self._ensure_ext(out_path, ext)
        self._spawn(self._noise_decode, path, out_path)

    def _noise_decode(self, path, out_path):
        with Image.open(path) as im:
            img = im.convert("RGB")
        info = noise_unpack(img)
        if not info["data"]:
            return self.log("[❌] 还原出来是空文件。")
        out_path = unique_path(out_path)
        write_bytes(out_path, info["data"])
        self.log("[🎉] 文件还原成功（%s，%s）: %s"
                 % (info["version"], human_size(len(info["data"])), out_path))

    # ================= Tab 8: 音频隐写 =================
    def _build_tab_audio(self):
        tab = self.tabview.tab("音频隐写")
        ctk.CTkLabel(tab, text="WAV 写进采样最低位（听不出来）；MP3 写进 ID3 私有帧（照常播放）。",
                     text_color="gray").pack(pady=(5, 8))

        ctk.CTkLabel(tab, text="隐藏文件:").pack(anchor="w", padx=20)
        f1 = ctk.CTkFrame(tab, fg_color="transparent")
        f1.pack(fill="x", padx=20, pady=2)
        self.entry_audio_secret = ctk.CTkEntry(f1, width=560, placeholder_text="选择要隐藏的文件")
        self.entry_audio_secret.pack(side="left", padx=(0, 10))
        ctk.CTkButton(f1, text="选择", width=70,
                      command=lambda: self._select_file(self.entry_audio_secret)).pack(side="left")

        ctk.CTkLabel(tab, text="载体音频 (WAV / MP3):").pack(anchor="w", padx=20)
        f2 = ctk.CTkFrame(tab, fg_color="transparent")
        f2.pack(fill="x", padx=20, pady=2)
        self.entry_audio_cover = ctk.CTkEntry(f2, width=560, placeholder_text="选择 .wav 或 .mp3")
        self.entry_audio_cover.pack(side="left", padx=(0, 10))
        ctk.CTkButton(f2, text="选择", width=70,
                      command=lambda: self._select_file(
                          self.entry_audio_cover, [("音频", "*.wav *.mp3")])).pack(side="left")

        self.lbl_audio_cap = ctk.CTkLabel(tab, text="选一个 WAV，这里会显示最多能藏多少",
                                          text_color="#6cb6ff", font=ctk.CTkFont(size=12))
        self.lbl_audio_cap.pack(anchor="w", padx=20, pady=(4, 0))

        ctk.CTkButton(tab, text="🚀 隐藏到音频",
                      command=lambda: self._spawn(self._audio_hide,
                                                  self.entry_audio_secret.get(),
                                                  self.entry_audio_cover.get())
                      ).pack(pady=10)

        ctk.CTkLabel(tab, text="提取音频:").pack(anchor="w", padx=20, pady=(6, 0))
        f3 = ctk.CTkFrame(tab, fg_color="transparent")
        f3.pack(fill="x", padx=20, pady=2)
        self.entry_audio_extract = ctk.CTkEntry(f3, width=560, placeholder_text="选择带数据的 WAV / MP3")
        self.entry_audio_extract.pack(side="left", padx=(0, 10))
        ctk.CTkButton(f3, text="选择", width=70,
                      command=lambda: self._select_file(
                          self.entry_audio_extract, [("音频", "*.wav *.mp3")])).pack(side="left")

        ctk.CTkButton(tab, text="🔓 从音频提取", fg_color="#8B0000",
                      command=self._audio_extract_click).pack(pady=10)

    def _audio_hide(self, secret_path, wav_path):
        if not secret_path or not wav_path:
            return self.log("[!] 隐藏文件和载体音频都要选")
        if not os.path.isfile(secret_path):
            return self.log("[❌] 隐藏文件不存在: %s" % secret_path)
        if not os.path.isfile(wav_path):
            return self.log("[❌] 音频不存在: %s" % wav_path)

        is_mp3 = wav_path.lower().endswith(".mp3")
        data = read_bytes(secret_path)
        payload = build_lsb_payload(data, os.path.basename(secret_path))
        ext = ".mp3" if is_mp3 else ".wav"

        if is_mp3:
            if not (payload[:4] == LSB_MAGIC or payload[:4] == LSB_MAGIC_V2):
                raise ValueError("内部错误：载荷头不对")
            self.log("[*] MP3：数据会放进 ID3 的私有帧（PRIV），播放器照常播放，容量基本不限")
        else:
            try:
                params = wav_params(wav_path)
            except Exception as e:
                return self.log("[❌] 读不了这个 WAV（只支持未压缩 PCM）：%s" % e)
            cap = audio_capacity_bytes(params)
            self.log("[*] WAV %dHz · %d 声道 · %s，最多能藏 %s；本次要藏 %s"
                     % (params["framerate"], params["channels"],
                        human_size(params["nframes"] * params["sampwidth"] * params["channels"]),
                        human_size(cap), human_size(len(payload))))

        out = unique_path(os.path.splitext(wav_path)[0] + "_secret" + ext)
        audio_hide_auto(wav_path, out, payload)

        check = audio_extract_auto(out, header_only=True)
        if not check or check["length"] != len(data) or check["name"] != os.path.basename(secret_path):
            raise ValueError("自检失败：写进去的数据读不回来")
        self.log("[🎉] 音频隐写成功: %s（%s）" % (out, human_size(os.path.getsize(out))))

    def _audio_extract_click(self):
        path = self.entry_audio_extract.get().strip()
        if not path:
            return self.log("[!] 先选一个音频文件")
        if not os.path.isfile(path):
            return self.log("[❌] 文件不存在: %s" % path)
        info = peek_audio(path)
        default_name = (info or {}).get("name") or \
            os.path.splitext(os.path.basename(path))[0] + "_extracted"
        default_name = safe_name(default_name) or "extracted.bin"
        ext = os.path.splitext(default_name)[1]
        if (info or {}).get("name"):
            self.log("[*] 读到原文件名：%s" % default_name)
        out_path = self._ask_save("保存提取的文件", default_name, ext)
        if not out_path:
            return
        out_path = self._ensure_ext(out_path, ext)
        self._spawn(self._audio_extract, path, out_path)

    def _audio_extract(self, audio_path, out_path):
        info = audio_extract_auto(audio_path)
        if info is None:
            return self.log("[❌] 这个音频里没有隐藏数据。")
        data = info["data"]
        if not data:
            return self.log("[❌] 找到了标记，但数据是空的。")
        out_path = unique_path(out_path)
        write_bytes(out_path, data)
        self.log("[🎉] 提取成功（%s 格式，%s）: %s"
                 % (info["version"], human_size(len(data)), out_path))

    # ================= Tab 9: 视频隐写 =================
    def _build_tab_video(self):
        tab = self.tabview.tab("视频隐写")
        ctk.CTkLabel(tab, text="在视频文件尾部追加一段带标记的数据，视频照常播放。",
                     text_color="gray").pack(pady=(5, 4))
        ctk.CTkLabel(
            tab, justify="left", anchor="w", text_color="#888888",
            font=ctk.CTkFont(size=11), wraplength=740,
            text="· 为什么不做「改像素」：MP4 里的 H.264 是有损压缩，像素最低位会被量化掉，"
                 "写进去立刻消失。所以这里用容器级嵌入（尾部追加 + 标记 + CRC）。\n"
                 "· 代价：文件会变大（等于藏进去的东西大小），仔细看文件大小能看出来。\n"
                 "· 视频本身一个字节都不动，播放器忽略尾部数据；本工具能原样取回。"
        ).pack(fill="x", padx=20, pady=(0, 6))

        ctk.CTkLabel(tab, text="隐藏文件:").pack(anchor="w", padx=20)
        f1 = ctk.CTkFrame(tab, fg_color="transparent")
        f1.pack(fill="x", padx=20, pady=2)
        self.entry_video_secret = ctk.CTkEntry(f1, width=560, placeholder_text="选择要隐藏的文件")
        self.entry_video_secret.pack(side="left", padx=(0, 10))
        ctk.CTkButton(f1, text="选择", width=70,
                      command=lambda: self._select_file(self.entry_video_secret)).pack(side="left")

        ctk.CTkLabel(tab, text="载体视频 (MP4/MKV/MOV/AVI):").pack(anchor="w", padx=20)
        f2 = ctk.CTkFrame(tab, fg_color="transparent")
        f2.pack(fill="x", padx=20, pady=2)
        self.entry_video_cover = ctk.CTkEntry(f2, width=560, placeholder_text="选择视频文件")
        self.entry_video_cover.pack(side="left", padx=(0, 10))
        ctk.CTkButton(f2, text="选择", width=70,
                      command=lambda: self._select_file(
                          self.entry_video_cover,
                          [("Video", "*.mp4 *.mkv *.mov *.avi")])).pack(side="left")

        ctk.CTkButton(tab, text="🚀 嵌入视频",
                      command=lambda: self._spawn(self._video_hide,
                                                  self.entry_video_secret.get(),
                                                  self.entry_video_cover.get())
                      ).pack(pady=10)

        ctk.CTkLabel(tab, text="提取视频:").pack(anchor="w", padx=20, pady=(6, 0))
        f3 = ctk.CTkFrame(tab, fg_color="transparent")
        f3.pack(fill="x", padx=20, pady=2)
        self.entry_video_extract = ctk.CTkEntry(f3, width=560, placeholder_text="选择带数据的视频")
        self.entry_video_extract.pack(side="left", padx=(0, 10))
        ctk.CTkButton(f3, text="选择", width=70,
                      command=lambda: self._select_file(
                          self.entry_video_extract,
                          [("Video", "*.mp4 *.mkv *.mov *.avi")])).pack(side="left")

        ctk.CTkButton(tab, text="🔓 从视频提取", fg_color="#8B0000",
                      command=self._video_extract_click).pack(pady=10)

    def _video_hide(self, secret_path, video_path):
        if not secret_path or not video_path:
            return self.log("[!] 隐藏文件和载体视频都要选")
        if not os.path.isfile(secret_path):
            return self.log("[❌] 隐藏文件不存在: %s" % secret_path)
        if not os.path.isfile(video_path):
            return self.log("[❌] 视频不存在: %s" % video_path)

        data = read_bytes(secret_path)
        ext = os.path.splitext(video_path)[1] or ".mp4"
        out = unique_path(os.path.splitext(video_path)[0] + "_stego" + ext)
        before = os.path.getsize(video_path)
        added = video_append(video_path, out, data, os.path.basename(secret_path))

        check = video_extract(out, header_only=True)
        if not check or check["length"] != len(data):
            raise ValueError("自检失败：追加的数据读不回来")
        self.log("[🎉] 视频隐写成功: %s" % out)
        self.log("    %s -> %s（多出 %s；视频本身没动）"
                 % (human_size(before), human_size(before + added), human_size(added)))

    def _video_extract_click(self):
        path = self.entry_video_extract.get().strip()
        if not path:
            return self.log("[!] 先选一个视频")
        if not os.path.isfile(path):
            return self.log("[❌] 文件不存在: %s" % path)
        info = peek_video(path)
        default_name = (info or {}).get("name") or \
            os.path.splitext(os.path.basename(path))[0] + "_extracted"
        default_name = safe_name(default_name) or "extracted.bin"
        ext = os.path.splitext(default_name)[1]
        if (info or {}).get("name"):
            self.log("[*] 读到原文件名：%s" % default_name)
        out_path = self._ask_save("保存提取的文件", default_name, ext)
        if not out_path:
            return
        out_path = self._ensure_ext(out_path, ext)
        self._spawn(self._video_extract, path, out_path)

    def _video_extract(self, video_path, out_path):
        info = video_extract(video_path)
        data = info["data"]
        if not data:
            return self.log("[❌] 找到了标记，但数据是空的。")
        out_path = unique_path(out_path)
        write_bytes(out_path, data)
        self.log("[🎉] 提取成功（%s）: %s" % (human_size(len(data)), out_path))

    # ================= Tab 10: 隐写探测器 =================
    def _build_tab_detector(self):
        tab = self.tabview.tab("隐写探测器")
        ctk.CTkLabel(tab, text="检查文件里有没有本工具写入的数据：图片看 LSB，WAV 看采样位，MP3 看 ID3，视频看文件尾 STGE。",
                     text_color="gray").pack(pady=(5, 15))

        f1 = ctk.CTkFrame(tab, fg_color="transparent")
        f1.pack(fill="x", padx=20, pady=5)
        ctk.CTkLabel(f1, text="待检测文件:").pack(side="left")
        self.entry_det_path = ctk.CTkEntry(f1, width=480)
        self.entry_det_path.pack(side="left", padx=5)
        ctk.CTkButton(f1, text="选择", width=60,
                      command=lambda: self._select_file(
                          self.entry_det_path,
                          [("媒体", "*.png *.bmp *.jpg *.jpeg *.wav *.mp3 *.mp4 *.mkv *.mov *.avi"),
                           ("所有文件", "*.*")])).pack(side="left")

        ctk.CTkButton(tab, text="🔍 开始探测",
                      command=lambda: self._spawn(self._detect,
                                                  self.entry_det_path.get())).pack(pady=15)

    def _detect(self, path):
        if not path:
            return self.log("[!] 先选一个文件")
        if not os.path.isfile(path):
            return self.log("[❌] 文件不存在: %s" % path)

        ext = os.path.splitext(path)[1].lower()
        self.log("[*] 检查 %s（%s）" % (os.path.basename(path),
                                       human_size(os.path.getsize(path))))

        # 1) 通用：文件尾 STGE 标记（视频/MP3 追加式）
        tail = probe_trailer(path)
        if tail:
            self.log("[⚠️] 文件尾发现 STGE 标记：藏了 %s，原名：%s（CRC 校验通过）"
                     % (human_size(tail["length"]), tail["name"] or "未记录"))
        else:
            self.log("    文件尾没有 STGE 标记（不是「尾部追加」型隐写）")

        # 2) 按类型继续查
        if ext in (".png", ".bmp", ".jpg", ".jpeg", ".webp"):
            return self._detect_image(path)
        if ext == ".wav":
            try:
                info = audio_extract_auto(path, header_only=True)
            except Exception as e:
                return self.log("[❌] 读不了这个 WAV：%s" % e)
            if info:
                self.log("[⚠️] WAV 采样位里有本工具写入的数据：%s 格式，原名：%s，约 %s"
                         % (info["version"], info.get("name") or "未记录",
                            human_size(info["length"])))
            else:
                self.log("[✅] WAV 采样位里没有发现本工具的数据。")
            return
        if ext == ".mp3":
            try:
                info = mp3_extract(path, header_only=True)
            except Exception as e:
                return self.log("[❌] 读不了这个 MP3 的 ID3：%s" % e)
            if info:
                self.log("[⚠️] MP3 的 ID3 私有帧里有本工具写入的数据：原名：%s，约 %s"
                         % (info.get("name") or "未记录", human_size(info["length"])))
            else:
                self.log("[✅] ID3 里没有本工具写入的私有帧。")
            return
        self.log("[i] 这个类型只做了文件尾检查（不是图片/音频）。")

    def _detect_image(self, path):
        with Image.open(path) as im:
            img = im.convert("RGB")

        w, h = img.size
        ratio, uniform = lsb_metrics(img)
        top, bottom = split_uniformity(img)
        self.log("[*] 扫描完成：%d×%d（%s 个像素）" % (w, h, format(w * h, ",")))
        self.log("    LSB 0/1 比例 = %.4f" % ratio)
        self.log("        ↑ 只作参考：截图里大片纯色、文本抗锯齿都会让这个数偏离 0.5，"
                 "单凭它判断必然误报")
        self.log("    LSB 均匀度 chi/df = %.0f（数值越大越接近原图，越小才是「被随机填过」）"
                 % uniform)
        if top and bottom:
            self.log("    上半/下半 均匀度对比 = %.1f 倍" % (bottom / top if top else 0))

        info = extract_lsb(img, header_only=True)
        if info:
            self.log("[⚠️] 确定：这张图里有本工具写入的数据"
                     "（%s 格式，%d 位/通道，原名：%s）"
                     % (info["version"], info.get("depth", 1),
                        info.get("name") or "未记录"))
            if info.get("encrypted"):
                self.log("    而且带加密标记（AES 套娃），没有密码解不开内容。")
            return

        rinfo = extract_robust(img, "", header_only=True)
        if rinfo:
            self.log("[⚠️] 确定：这张图里有本工具【抗检测】格式（STG6）的数据"
                     "（k=%d，原名：%s，%s）"
                     % (rinfo.get("k", 3), rinfo.get("name") or "未记录",
                        human_size(rinfo.get("length", 0))))
            self.log("    它是用「匹配 + 矩阵编码 + 置乱」写的，像素统计上看不出异常。")
            return
        self.log("[i] 如果目标用了抗检测模式**并设了密钥**，头部也解不开，这里只能给出统计判断。")

        suspicious = False
        if top and bottom and top > 0 and (bottom / top) >= 5 and top < 200:
            suspicious = True
            self.log("[⚠️] 上半部分的低位明显比下半「随机」（%.0f 倍），"
                     "像是有数据从上往下顺序写入。"
                     % (bottom / top))
            self.log("    但请注意：如果上半部分本身就是天空/纯色这类平滑区域，也会是这个结果。")

        if not suspicious:
            self.log("[✅] 没有发现隐写痕迹，看起来是正常图片。")
        self.log("    说明：几百 KB 以下的小数据 LSB 分布几乎不变，任何统计方法都测不出来；"
                 "要确定的话，只能靠文件头（上面那行「确定」）。")


if __name__ == "__main__":
    app = StegoApp()
    app.mainloop()
