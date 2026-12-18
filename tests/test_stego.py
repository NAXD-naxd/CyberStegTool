"""隐写术工具核心功能自测

不依赖 GUI，也不需要外部文件：需要素材的地方都当场生成。
用法：python tests\\test_stego.py
"""

import math
import os
import shutil
import struct
import sys
import zlib
import tempfile
import wave

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJ)

# CI 的 Windows 控制台默认是 cp1252，直接 print 中文会 UnicodeEncodeError
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import StegoTool as S
from PIL import Image

failures = []


def check(name, cond, extra=""):
    print(("  ok   " if cond else "  FAIL ") + name + ("" if cond else "  -> " + str(extra)))
    if not cond:
        failures.append(name)


def make_gradient(size=240):
    """造一张 LSB 本身就比较杂的图，避免全 0 像素带来的假象"""
    img = Image.new("RGB", (size, size))
    px = img.load()
    for y in range(size):
        for x in range(size):
            px[x, y] = ((x * 7 + y * 3) & 0xFF, (x * 5 + y * 11) & 0xFF, (x * 13 + y) & 0xFF)
    return img


def make_wav(path, seconds=1.0, rate=44100, channels=1, width=2):
    n = int(seconds * rate)
    with wave.open(path, "wb") as w:
        w.setnchannels(channels)
        w.setsampwidth(width)
        w.setframerate(rate)
        frames = bytearray()
        for i in range(n):
            v = int(12000 * math.sin(2 * math.pi * 440 * i / rate))
            frames += struct.pack("<h", v) * channels if width == 2 else bytes([(v >> 8) & 0xFF])
        w.writeframes(bytes(frames))


tmp = tempfile.mkdtemp(prefix="stego_test_")
try:
    print("== 1. 工具函数 ==")
    check("human_size(B)", S.human_size(1024) == "1.00 KB", S.human_size(1024))
    check("human_size 取 basename", S.safe_name("../../etc/passwd") == "passwd", S.safe_name("../../etc/passwd"))
    check("safe_name 处理反斜杠", S.safe_name("C:\\x\\y.txt") == "y.txt", S.safe_name("C:\\x\\y.txt"))
    p = os.path.join(tmp, "x.png")
    open(p, "wb").close()
    check("unique_path 不覆盖", S.unique_path(p).endswith("x_1.png"), S.unique_path(p))

    print("== 2. 图片 LSB（1/2/3 位每通道）==")
    cover = make_gradient()
    secret = b"hello stego \x00\x01\xff" * 20
    payload = S.build_lsb_payload(secret, "secret.txt")
    check("容量公式", S.capacity_bytes(cover, 1) == 240 * 240 * 3 // 8, S.capacity_bytes(cover, 1))
    check("容量随密度线性增长", S.capacity_bytes(cover, 3) == S.capacity_bytes(cover, 1) * 3)

    for depth in (1, 2, 3):
        st = S.embed_lsb(cover, payload, depth)
        info = S.extract_lsb(st)
        check("LSB %d 位往返一致" % depth,
              info is not None and info["data"] == secret and info["name"] == "secret.txt",
              info and (info["name"], len(info.get("data") or b"")))
        check("LSB %d 位自描述深度" % depth, info and info.get("depth") == depth, info and info.get("depth"))

    st = S.embed_lsb(cover, payload, 1)
    hdr = S.extract_lsb(st, header_only=True)
    check("只读头不返回数据", hdr is not None and "data" not in hdr, hdr)

    stego_png = os.path.join(tmp, "stego.png")
    st.save(stego_png, format="PNG")
    peek = S.peek_lsb(stego_png)
    check("peek_lsb 读原名", peek and peek.get("name") == "secret.txt", peek)

    clean_png = os.path.join(tmp, "clean.png")
    cover.save(clean_png, format="PNG")
    check("干净图片读不出东西", S.peek_lsb(clean_png) is None)

    print("== 3. AES 加密 ==")
    secret2 = b"\x00\x01binary-data\xff" * 50
    blob = S.aes_pack("correct horse", secret2)
    check("AES 往返一致", S.aes_unpack("correct horse", blob) == secret2)
    try:
        S.aes_unpack("wrong", blob)
        check("错误密码应失败", False)
    except Exception:
        check("错误密码应失败", True)
    check("密文带 STG7 头", blob[:4] == b"STG7")
    check("开销预估合理", S.aes_overhead(len(secret2)) >= len(blob) - len(secret2))

    print("== 4. 噪点图 ==")
    noise_img = S.noise_pack(b"noise payload" * 30, "pic.jpg")
    ninfo = S.noise_unpack(noise_img)
    check("噪点图往返一致", ninfo["data"] == b"noise payload" * 30, len(ninfo["data"]))
    check("噪点图带原名", ninfo["name"] == "pic.jpg", ninfo["name"])
    noise_png = os.path.join(tmp, "noise.png")
    noise_img.save(noise_png, format="PNG")
    check("peek_noise 可用", (S.peek_noise(noise_png) or {}).get("name") == "pic.jpg")

    print("== 5. WAV 音频（采样位）==")
    wav = os.path.join(tmp, "cover.wav")
    make_wav(wav)
    params = S.wav_params(wav)
    cap = S.audio_capacity_bytes(params)
    check("WAV 容量 ≈ 采样数/8", cap == (params["nframes"] * params["channels"]) // 8, cap)

    apayload = S.build_lsb_payload(b"audio secret " * 100, "note.txt")
    out_wav = os.path.join(tmp, "hidden.wav")
    S.audio_hide(wav, out_wav, apayload)
    ainfo = S.audio_extract(out_wav)
    check("WAV 往返一致", ainfo and ainfo["data"] == b"audio secret " * 100, ainfo and len(ainfo["data"]))
    check("WAV 文件大小不变", os.path.getsize(wav) == os.path.getsize(out_wav),
          (os.path.getsize(wav), os.path.getsize(out_wav)))
    check("WAV 仍是合法音频", S.wav_params(out_wav)["framerate"] == 44100)

    wav8 = os.path.join(tmp, "cover8.wav")
    make_wav(wav8, width=1)
    try:
        S.audio_hide(wav8, os.path.join(tmp, "x.wav"), apayload)
        check("8 位 WAV 应被拒绝", False)
    except ValueError:
        check("8 位 WAV 应被拒绝", True)

    print("== 6. MP3（ID3 私有帧）==")
    fake_mp3 = os.path.join(tmp, "plain.mp3")
    audio = b"\xff\xfb\x90\x00" + bytes(range(256)) * 80
    open(fake_mp3, "wb").write(audio)
    mout = os.path.join(tmp, "hidden.mp3")
    S.mp3_embed(fake_mp3, mout, apayload)
    raw = open(mout, "rb").read()
    check("已生成 ID3 头", raw[:3] == b"ID3", raw[:4])
    check("原音频数据跟在新标签后", raw.endswith(audio))
    minfo = S.mp3_extract(mout)
    check("MP3 往返一致", minfo and minfo["data"] == b"audio secret " * 100, minfo and len(minfo["data"]))
    check("MP3 记录原名", minfo and minfo["name"] == "note.txt", minfo and minfo["name"])

    mout2 = os.path.join(tmp, "hidden2.mp3")
    S.mp3_embed(mout, mout2, S.build_lsb_payload(b"second write", "n2.txt"))
    check("重复写入会变小（旧帧被替换，不是累加）", os.path.getsize(mout2) < os.path.getsize(mout),
          (os.path.getsize(mout), os.path.getsize(mout2)))
    m2 = S.mp3_extract(mout2)
    check("第二次写入覆盖了第一次", m2 and m2["data"] == b"second write", m2 and len(m2["data"]))

    try:
        S.mp3_extract(fake_mp3)
        check("没有 ID3 应报错", False)
    except ValueError:
        check("没有 ID3 应报错", True)

    print("== 7. 视频（尾部追加）==")
    fake_mp4 = os.path.join(tmp, "clip.mp4")
    body = b"\x00\x00\x00\x18ftypisom" + bytes(range(256)) * 300
    open(fake_mp4, "wb").write(body)
    vout = os.path.join(tmp, "clip_secret.mp4")
    vpayload = b"video payload" * 200
    added = S.video_append(fake_mp4, vout, vpayload, "clip.txt")
    new_raw = open(vout, "rb").read()
    check("视频前缀逐字节一致", new_raw[:len(body)] == body)
    check("文件大小 = 原大小 + 追加量", os.path.getsize(vout) == len(body) + added,
          (os.path.getsize(vout), len(body) + added))
    vinfo = S.video_extract(vout)
    check("视频往返一致", vinfo and vinfo["data"] == vpayload, vinfo and len(vinfo["data"]))
    check("视频记录原名", vinfo and vinfo["name"] == "clip.txt")
    check("probe_trailer 认得出", (S.probe_trailer(vout) or {}).get("name") == "clip.txt")
    check("普通视频没有 STGE", S.probe_trailer(fake_mp4) is None)

    tampered = os.path.join(tmp, "tampered.mp4")
    data = bytearray(new_raw)
    data[-17] ^= 0xFF                      # 改尾巴前面一个字节
    open(tampered, "wb").write(bytes(data))
    try:
        S.video_extract(tampered)
        check("改过尾部应校验失败", False)
    except ValueError:
        check("改过尾部应校验失败", True)

    print("== 8. 零宽文本 ==")
    text = "密码是 hunter2 ，记得阅后即焚"
    enc = S.zw_encode(text)
    check("零宽编码长度变长", len(enc) > len(text))
    check("零宽往返一致", S.zw_decode(enc) == text.encode("utf-8"), repr(S.zw_decode(enc))[:60])
    check("普通文本解码为空", S.zw_decode("hello world") is None)

    print("== 9. 音频自动路由 ==")
    check("WAV 走采样位", S.audio_extract_auto(out_wav)["data"] == b"audio secret " * 100)
    check("MP3 走 ID3", S.audio_extract_auto(mout)["data"] == b"audio secret " * 100)

    print("== 10. 抗检测 LSB（匹配 + 矩阵编码 + 密钥置乱）==")
    rsecret = b"robust payload " * 300
    rpayload = S.build_robust_payload(rsecret, "robust.bin", 3)
    slots = cover.size[0] * cover.size[1] * 3
    check("抗检测容量公式", S.robust_capacity_bytes(cover, 3) == (slots // 7) * 3 // 8,
          S.robust_capacity_bytes(cover, 3))

    rimg = S.embed_robust(cover, rpayload, 3, "k3y")
    rinfo = S.extract_robust(rimg, "k3y")
    check("抗检测往返一致", rinfo is not None and rinfo["data"] == rsecret,
          rinfo and len(rinfo.get("data") or b""))
    check("抗检测记录原名", rinfo and rinfo["name"] == "robust.bin", rinfo and rinfo.get("name"))
    check("抗检测记录 k", rinfo and rinfo.get("k") == 3, rinfo and rinfo.get("k"))
    check("错误密钥解不出", S.extract_robust(rimg, "wrong") is None)
    check("空密钥也解不出（因为写入时用了密钥）", S.extract_robust(rimg, "") is None)

    plain_img = S.embed_lsb(cover, S.build_lsb_payload(rsecret, "x.bin"), 1)
    check("普通 LSB 图不会被当成抗检测格式", S.extract_robust(plain_img, "") is None)
    check("抗检测图不会被当成普通 LSB 格式", S.extract_lsb(rimg) is None)

    # 改动量：普通 LSB 是 0.5 次/bit，抗检测应该明显更低
    def _diff_count(a, b):
        return sum(1 for x, y in zip(a.tobytes(), b.tobytes()) if x != y)

    nbits = len(rpayload) * 8
    r_changes = _diff_count(cover, rimg)
    check("抗检测改动率 < 0.4 次/bit", r_changes / nbits < 0.4,
          "%.2f 次/bit" % (r_changes / nbits))

    p_changes = _diff_count(cover, plain_img)
    check("比普通 LSB 改动更少", r_changes < p_changes, (r_changes, p_changes))

    no_key_img = S.embed_robust(cover, rpayload, 3, "")
    check("空密钥也能往返", (S.extract_robust(no_key_img, "") or {}).get("data") == rsecret)

    for k in (2, 4):
        img_k = S.embed_robust(cover, rpayload, k, "kk")
        info_k = S.extract_robust(img_k, "kk")
        check("k=%d 往返一致" % k, info_k is not None and info_k["data"] == rsecret)
        check("k=%d 能自动识别" % k, info_k and info_k.get("k") == k, info_k and info_k.get("k"))
    print("== 11. STG7 加密（scrypt/PBKDF2 + AES-GCM 分块 + zlib）==")
    from cryptography.fernet import InvalidToken as _InvalidToken

    sample = b"ABCD" * 5000
    blob = S.stg7_pack("correct horse", sample, kdf="scrypt", compress=True)
    info7 = S.stg7_info(blob)
    check("STG7 头部可解析", info7 is not None and info7["version"] == 1, info7)
    check("zlib 压缩生效", info7["compressed"] and len(blob) < len(sample),
          (info7["compressed"], len(blob)))
    check("scrypt 往返一致", S.stg7_unpack("correct horse", blob) == sample)
    try:
        S.stg7_unpack("wrong", blob)
        check("错误密码被拒", False)
    except _InvalidToken:
        check("错误密码被拒", True)
    except Exception as e:
        check("错误密码被拒", False, type(e).__name__)

    tampered = bytearray(blob)
    tampered[-5] ^= 0x01
    try:
        S.stg7_unpack("correct horse", bytes(tampered))
        check("篡改密文被拒", False)
    except _InvalidToken:
        check("篡改密文被拒", True)
    except Exception as e:
        check("篡改密文被拒", False, type(e).__name__)

    big = os.urandom(200 * 1024)
    big_blob = S.stg7_pack("pw", big, kdf="scrypt", compress=True)
    info_big = S.stg7_info(big_blob)
    chunks = (info_big["comp_len"] + info_big["chunk_size"] - 1) // info_big["chunk_size"]
    check("大文件分成多块", chunks >= 4, chunks)
    check("大文件往返一致", S.stg7_unpack("pw", big_blob) == big)

    pb = S.stg7_pack("pw", sample, kdf="pbkdf2", compress=False, iterations=50_000)
    check("PBKDF2 往返一致", S.stg7_unpack("pw", pb) == sample)
    check("aes_pack 默认写 STG7", S.aes_pack("pw", b"x" * 100)[:4] == b"STG7")
    check("空明文也能往返", S.stg7_unpack("pw", S.stg7_pack("pw", b"")) == b"")

    try:
        S.stg7_unpack("correct horse", blob[:-20])
        check("截断被拒", False)
    except ValueError:
        check("截断被拒", True)
    except Exception as e:
        check("截断被拒", False, type(e).__name__)

    salt = os.urandom(16)
    legacy = (S.AES_MAGIC + (50_000).to_bytes(4, "little") + salt
              + S.Fernet(S.derive_key("pw123456", salt, 50_000)).encrypt(b"legacy ok"))
    check("旧 STG3 仍可解", S.aes_unpack("pw123456", legacy) == b"legacy ok")

    print("== 12. STG7 安全加固 ==")

    # zlib 炸弹防护
    bomb = zlib.compress(b"\x00" * (2 * 1024 * 1024))
    try:
        S._zlib_decompress_checked(bomb, 1024)
        check("zlib 解压超限被拒", False)
    except ValueError as e:
        check("zlib 解压超限被拒", "bomb" in str(e) or "超过" in str(e), str(e))
    check("正常 zlib 解压结果正确",
          S._zlib_decompress_checked(bomb, 2 * 1024 * 1024) == b"\x00" * (2 * 1024 * 1024))

    # KDF 参数上限：伪造一个 N=2^30 的 scrypt 头
    forged = bytearray(blob)
    struct.pack_into("<I", forged, 24, 30)
    try:
        S.stg7_unpack("correct horse", bytes(forged))
        check("伪造 scrypt N=2^30 被拒", False)
    except ValueError as e:
        check("伪造 scrypt N=2^30 被拒", "scrypt" in str(e), str(e))

    forged_r = bytearray(blob)
    struct.pack_into("<I", forged_r, 28, 1024)
    try:
        S.stg7_unpack("correct horse", bytes(forged_r))
        check("伪造 scrypt r=1024 被拒", False)
    except ValueError as e:
        check("伪造 scrypt r=1024 被拒", "scrypt" in str(e), str(e))

    forged_pb = bytearray(pb)
    struct.pack_into("<I", forged_pb, 24, 50_000_000)
    try:
        S.stg7_unpack("pw", bytes(forged_pb))
        check("伪造 PBKDF2 5千万次被拒", False)
    except ValueError as e:
        check("伪造 PBKDF2 5千万次被拒", "迭代" in str(e), str(e))

    # 长度 / 块数一致性
    try:
        S.stg7_unpack("correct horse", blob + b"\x00")
        check("尾部多余数据被拒", False)
    except ValueError:
        check("尾部多余数据被拒", True)
    try:
        S.stg7_unpack("pw", big_blob[:-16])
        check("少一个块被拒", False)
    except ValueError:
        check("少一个块被拒", True)

    # nonce / salt 随机性
    n1 = S.stg7_pack("pw", b"same data")
    n2 = S.stg7_pack("pw", b"same data")
    check("同样内容两次加密结果不同", n1 != n2)
    check("nonce 前缀每次随机", n1[36:44] != n2[36:44])
    check("salt 每次随机", n1[8:24] != n2[8:24])

    # 错误提示统一
    try:
        S.stg7_unpack("wrong", blob)
        check("错误提示统一", False)
    except _InvalidToken as e:
        check("错误提示统一为「密码错误或数据损坏」", "密码错误或数据损坏" in str(e), str(e))
    try:
        S.stg7_unpack("correct horse", bytes(tampered))
        check("篡改提示统一", False)
    except _InvalidToken as e:
        check("篡改提示同样是「密码错误或数据损坏」", "密码错误或数据损坏" in str(e), str(e))

finally:
    shutil.rmtree(tmp, ignore_errors=True)

print()
if failures:
    print("FAILED %d: %s" % (len(failures), failures))
    sys.exit(1)
print("ALL PASSED")
