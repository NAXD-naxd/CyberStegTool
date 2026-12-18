<p align="center">
  <img src="https://img.shields.io/badge/%E2%9A%A0%EF%B8%8F_%E5%85%8D%E8%B4%A3%E5%A3%B0%E6%98%8E-%E4%BB%85%E4%BE%9B%E7%BD%91%E7%BB%9C%E5%AE%89%E5%85%A8%E5%AD%A6%E4%B9%A0_%C2%B7_CTF_%C2%B7_%E6%8A%80%E6%9C%AF%E4%BA%A4%E6%B5%81-dc2626?style=for-the-badge&labelColor=7f1d1d" alt="免责声明">
  <img src="https://img.shields.io/badge/CyberStegTool-%E9%9A%90%E5%86%99%E6%9C%AF%E5%B7%A5%E5%85%B7-1e40af?style=for-the-badge" alt="CyberStegTool">
</p>

> ## ⚠️ 免责声明 · 使用前必读
>
> **本工具仅供网络安全学习、CTF 比赛和技术交流使用。**
>
> **严禁用于非法窃取他人隐私、未经授权的渗透测试、恶意传播，或任何违反当地法律法规的行为。**
>
> **使用者的一切行为及后果由使用者本人承担，与作者无关。**
>
> 下载、克隆、构建或使用本项目，即表示你已阅读并同意上述条款。如果你不同意，请立即停止使用并删除本项目的全部副本。

# CyberStegTool · 隐写术工具

一个 Windows 桌面版的**隐写术工具箱**：把文件藏进图片、音频、视频、NTFS 数据流，或者反过来检查一个文件里有没有藏东西。一共 9 个功能页，纯 Python + CustomTkinter，打包成单个 exe，双击即用。

[![release](https://img.shields.io/github/v/release/NAXD-naxd/CyberStegTool?sort=semver&label=release)](https://github.com/NAXD-naxd/CyberStegTool/releases)
[![license](https://img.shields.io/github/license/NAXD-naxd/CyberStegTool)](LICENSE)
[![python](https://img.shields.io/badge/python-3.10%2B-blue)](StegoTool.py)
[![platform](https://img.shields.io/badge/platform-Windows-lightgrey)](#)

<p align="center">
  <img src="docs/tabs/01-lsb.png" width="760" alt="主界面">
</p>

## 目录

- [功能一览](#功能一览)
- [界面截图](#界面截图)
- [快速开始](#快速开始)
- [每个标签页怎么用](#每个标签页怎么用)
- [作为库调用](#作为库调用)
- [FAQ（含杀软误报）](#faq含杀软误报)
- [技术细节：容器格式](#技术细节容器格式)
- [构建 / 测试](#构建--测试)
- [项目结构](#项目结构)
- [已知限制](#已知限制)
- [第三方组件](#第三方组件)
- [License](#license)

## 功能一览

| # | 标签页 | 做的事情 | 载体 / 产物 |
|---|---|---|---|
| 1 | **图片 LSB 隐写** | 把任意文件写进像素最低位，支持 1 / 2 / 3 位每通道；另有**抗检测模式** | PNG / BMP → PNG |
| 2 | **多面体 (MP4+ZIP)** | 把 ZIP 拼到 MP4 / 图片尾部，一个文件两种身份 | MP4、JPG |
| 3 | **AES 加密隐写** | 先用 AES-256 加密，再藏进图片 | PNG |
| 4 | **零宽文本** | 用不可见 Unicode 字符编码文本 | 纯文本 |
| 5 | **NTFS 数据流** | 写进 NTFS 备用数据流，文件大小完全不变 | 任意 NTFS 文件 |
| 6 | **噪点图隐写** | 把文件变成一张噪点图，图即是文件 | PNG |
| 7 | **音频隐写** | WAV 写采样位，MP3 写 ID3 私有帧 | WAV / MP3 |
| 8 | **视频隐写** | 视频尾部追加带 CRC 的数据，照常播放 | MP4 / MKV / MOV / AVI |
| 9 | **隐写探测器** | 反向检查：图片看 LSB 统计，音频/视频看容器标记 | 任意文件 |

另外还有一个**对比窗口**：隐藏完自动弹出「原图 / 隐写后 / 差异放大 ×8 ×32」，并给出最大差异、平均差异和 PSNR，用来证明肉眼看不出来。

## 界面截图

| 图片 LSB 隐写 | 多面体 (MP4+ZIP) | AES 加密隐写 |
|---|---|---|
| ![](docs/tabs/01-lsb.png) | ![](docs/tabs/02-polyglot.png) | ![](docs/tabs/03-aes.png) |
| **零宽文本** | **NTFS 数据流** | **噪点图隐写** |
| ![](docs/tabs/04-zero-width.png) | ![](docs/tabs/05-ads.png) | ![](docs/tabs/06-noise.png) |
| **音频隐写** | **视频隐写** | **隐写探测器** |
| ![](docs/tabs/07-audio.png) | ![](docs/tabs/08-video.png) | ![](docs/tabs/09-detector.png) |

抗检测模式（v4.2 新增，勾上后写入密度交给矩阵编码管）：

<p align="center">
  <img src="docs/tabs/10-robust.png" width="680" alt="抗检测模式">
</p>

对比窗口（原图 / 隐写后 / 差异放大，PSNR 52.3 dB）：

<p align="center">
  <img src="docs/compare.png" width="720" alt="对比窗口">
</p>

## 快速开始

### 方式一：直接用打包好的 exe

到 [Releases](https://github.com/NAXD-naxd/CyberStegTool/releases) 下载 `CyberStegTool.exe`（约 25 MB，不需要装 Python），双击运行。窗口标题是「隐写术工具」。

> 未签名 + 会写 NTFS 数据流，首次运行 SmartScreen / 杀软大概率提示一次，**这是正常现象**，原因和处置办法见 [FAQ](#faq含杀软误报)。

### 方式二：从源码运行

```powershell
python -m pip install customtkinter pillow cryptography
python StegoTool.py
```

需要 Python 3.10+。从源码跑通常不会被杀软拦（因为不涉及新编译的未知 exe）。

## 每个标签页怎么用

### 1. 图片 LSB 隐写

选「隐藏文件」→ 选「载体图片」(PNG/BMP) → 选写入密度 → 执行。输出是 `原图名_secret.png`。

- 容量 = `宽 × 高 × 3 × 密度 ÷ 8` 字节，界面上会实时显示这张图最多能藏多少
- **必须存成 PNG**：JPEG 是有损压缩，会把最低位抹掉，藏进去的数据直接失效
- 1 位/通道最隐蔽，3 位/通道容量 ×3（但噪点会明显一些）
- 原文件名存在容器头里，提取时保存对话框会自动带上原名和扩展名
- 旧格式（v1 分隔符、v2 长度头）照样能解，不用管版本

#### 抗检测模式（v4.2 新增）

勾上「🛡️ 抗检测」，写入密度会自动交给矩阵编码管；填一个密钥可选（**建议填**，提取时要一致）。

它把三件事叠在一起，专门对付初级隐写分析：

| 手段 | 解决什么 | 怎么做的 |
|---|---|---|
| **LSB 匹配（±1）** | 卡方分析 | 需要改的时候把像素值 ±1，最低位自然翻转；不做「位替换」，所以 0/1、2/3… 值对不会被拉平，直方图基本保持原样 |
| **矩阵编码** | 样本对 / 改动率分析 | Hamming (2^k−1, k)：7 个通道装 3 bit，只有 7/8 的组需要改 1 个通道，**平均每 bit 改动量从 0.50 降到 0.29** |
| **密钥置乱** | 位置/顺序分析 | 写入位置按 `(a·i+b) mod N` 打散（a、b 由密钥派生），没有密钥连"写到哪"都不知道 |

强度选项（k 越大越难测，容量越小）：

| 强度 | 每组通道 | 容量 | 每 bit 改动 | 适用 |
|---|---|---|---|---|
| k=2 | 3 | 67% | 0.25 | 载荷偏大 |
| k=3（默认） | 7 | 43% | 0.29 | 均衡 |
| k=4 | 15 | 27% | 0.31 | 载荷小、想更隐蔽 |

实测（640×480 图、20 KB 载荷、本工具自己的度量函数）：

| 方案 | chi/df（越大越像原图） | 上半/下半均匀度比 | 改动通道 | 本工具探测器 |
|---|---|---|---|---|
| 原图 | 12.3 | 0.87 | — | — |
| 普通 LSB | 8.7 | 1.53 | 81908（0.50/bit） | ❌ **【确定】找到 STG4** |
| 抗检测 + 密钥 | **11.7** | **0.88** | **47930（0.29/bit）** | ✅ 没有发现 |
| 抗检测无密钥 | 12.5 | 0.85 | 47973 | ✅ 没有发现 |

**边界要说清楚**：

- 这不是"无法检测"，是"把统计特征压回原图水平、并且让基于文件头的确定性检测失效"。面对 SRM 特征 + CNN 的现代隐写分析（比如 Aletheia、StegExpose 的进阶版），它仍然可能被识别，只是比裸 LSB 难得多。
- 真正的安全性依赖**载体选择**：别用纯色图、截图、Logo——再好的嵌入也会在平滑区域留下痕迹。用纹理丰富的照片。
- 密钥只保护"位置和头部"，不保护"有没有藏"。同一张原图 + 同一密钥反复写入是可以比对出来的。
- 忘了密钥 = 解不回来。这一点和 AES 页是一样的。

### 2. 多面体 (MP4+ZIP)

选一个 MP4（或 JPG）+ 一个 ZIP，点执行。产物 `原文件_polyglot.mp4`：双击能播，用 WinRAR / 7-Zip 强行打开能解压。

这不是加密，只是把两个文件首尾相接。适合做 CTF 的「一个文件两种打开方式」类题目。

### 3. AES 加密隐写

先输密码，再选隐藏文件和载体图。流程是「AES 加密 → 塞进 LSB」，即使别人把数据抠出来，没有密码也只是一坨密文。

- **格式 STG7**（v4.3 起）：`scrypt` / PBKDF2 动态密钥派生 → 可选 zlib 预压缩 → **AES-256-GCM 分块认证加密**（64 KB/块）→ 塞进 LSB
- 密钥派生：默认 **scrypt**（N=32768、r=8、p=1，约 32 MB 内存），也可切换 PBKDF2-SHA256 600,000 次；参数写进容器头，解密自动跟随
- 每个分块有独立 nonce（随机 8 字节前缀 + 块序号），AAD 绑定整个头部 + 块序号——改头部、换块顺序、改密文都会被 GCM 拦下
- 头部记录明文长度、压缩后长度、**SHA-256 明文校验和**；解密后再校验一次
- 密码错 / 被篡改 → 明确报「解密失败」，不会给你半截乱码
- **完全兼容旧格式**：STG3（Fernet）/ v1（salt+token）仍能解；新加密一律写 STG7
- **解密侧防 DoS**（头部参数一律先校验上限）：
  - scrypt：N ≤ 2^20、r ≤ 32、p ≤ 8、128·N·r ≤ 1 GiB；PBKDF2：迭代 ≤ 10,000,000
  - 明文/压缩长度 ≤ 1 GiB、分块数 ≤ 131072、块大小 1 KB~16 MB
  - 超出直接拒绝，防止伪造一个 `N=2^30` 的头把内存吃干
- **防 zlib 炸弹**：`zlib.decompressobj().decompress(data, expected_len + 1)` 限制输出，
  超过头部声明的明文长度就拒绝，并检查流结束标记
- **长度/块数严格一致**：块数 = `max(1, ceil(压缩后长度 / 块大小))`，必须和头部、实际字节数完全对上；
  截断或尾部多余数据直接拒绝
- **错误提示不区分「密码错」还是「被改过」**：统一报「密码错误或数据损坏」，块号只写进括号里便于排查
- **nonce 约束**：8 字节前缀每次加密都用 `os.urandom` 重新生成，不从密码/文件哈希派生、不复用；
  同一文件内 nonce = 前缀(8) + 块序号(4)
- **原子落盘**：解密结果先写 `.part` → fsync → 改名，失败自动清理临时文件

### 4. 零宽文本

输入一段文本，生成一串看起来「什么都没变」的字符。复制到微信 / QQ / 邮件里，肉眼看不出，选中也看不出。

原理是把 UTF-8 的每个比特映射成 U+200B（0）和 U+200C（1）。注意：**有些平台会清洗不可见字符**，发出去之前先自己粘回来测一次。

### 5. NTFS 数据流

选一个宿主文件（比如 logo.png）→ 选要隐藏的文件 → 写入。产物是 `logo.png:hidden.bin` 这样的**备用数据流**。

- 宿主文件大小、修改时间都不变，资源管理器里完全看不出
- 只能在 **NTFS** 上用；复制到 U 盘（FAT32）、网盘、压缩包里，数据流会丢
- 工具自己也提供提取功能，不用去敲 PowerShell

### 6. 噪点图隐写

任意文件 → 一张方形的 RGB 噪点 PNG。每个像素的 3 个字节就是原始数据的字节，头部记录文件名和长度。看起来像电视雪花，实际是文件本体。

体积大约是原文件的 1.33 倍（PNG 对随机噪点几乎压不动），适合藏小文件。

### 7. 音频隐写

- **WAV**：写进每个采样值的最低位。44.1 kHz / 16 bit 单声道 ≈ 11 KB/秒，立体声 ≈ 22 KB/秒。输出文件大小不变，听不出来（只是多了一点量化噪声）
- **MP3**：写进 ID3v2 的 `PRIV` 私有帧。播放器照常播放，标签编辑器里最多看到一条 owner 为 `StegoTool` 的私有帧。容量基本不限，重复写入会替换旧帧、不会越写越大

8 位 WAV 会被直接拒绝——那种改最低位会听到明显的沙沙声。

### 8. 视频隐写

选视频 + 隐藏文件，产物是 `原视频_secret.mp4`：

```
[原始视频，一个字节都不动] + [STG5 头 + 数据] + [STGE 标记 + 长度 + CRC32]
```

视频照常播放（播放器读到 moov/mdat 就结束），提取时从文件尾往前找 `STGE`，校验 CRC 后再解析。

代价是文件会**变大**，等于藏进去的数据大小，看文件大小能看出来——这是这个方法最大的破绽。

### 9. 隐写探测器

选一个文件，它会按类型分流检查：

| 类型 | 检查内容 |
|---|---|
| 任意文件 | 文件尾 16 字节有没有 `STGE` 标记（有就报大小、原名，并校验 CRC） |
| PNG / BMP / JPG | LSB 统计（卡方 / 分块均匀性）+ `STG4` 容器头 |
| WAV | 采样位里有没有 `STG4` 容器 |
| MP3 | ID3 里有没有 `StegoTool` 的私有帧 |

探测器只对本工具写的数据有确定性判定；对「别人用别的工具做的隐写」，它给的是**统计学线索**（“这张图的 LSB 分布异常”），不是结论，界面里也写得很克制，不会瞎报警。

## 作为库调用

没有命令行接口，但核心函数是纯函数，可以直接 import 用在自己的脚本里：

```python
from PIL import Image
import StegoTool as S

# 藏
img = Image.open("cover.png").convert("RGB")
payload = S.build_lsb_payload(b"secret bytes", "secret.txt")
stego = S.embed_lsb(img, payload, depth=1)      # depth: 1/2/3
stego.save("out.png", format="PNG")

# 取
info = S.extract_lsb(Image.open("out.png").convert("RGB"))
print(info["name"], len(info["data"]))          # secret.txt 12
```

音频 / 视频同样有 `audio_hide_auto` / `video_append` / `video_extract` 等函数，签名都带类型明确的参数，`tests/test_stego.py` 里有完整用例。

## FAQ（含杀软误报）

<details open>
<summary><b>为什么 Windows Defender / 360 会报毒？</b></summary>

因为这类工具天生踩在启发式引擎的雷点上，不是真的有恶意代码：

1. **PyInstaller 单文件 exe**——解压自身到临时目录再执行，是勒索软件最爱的行为特征
2. **会写 NTFS 备用数据流**——这是「隐藏文件」的经典手法，杀软盯得很紧
3. **带 cryptography 加密库**——熵很高，容易被判定为「加壳 / 混淆」
4. **没有代码签名**——新面孔 + 高风险行为 = 直接拦

这是**所有安全工具的通病**（mimikatz、Cobalt Strike 的 loader、各种隐写工具都一样）。

建议的做法：

- **首选：在虚拟机里跑**（VMware / VirtualBox / Hyper-V，快照随便造）
- 或者把文件加进白名单 / 排除项，再运行
- 想彻底避开误报：**直接跑源码**（`python StegoTool.py`），不涉及新编译的未知 exe
- 想确认没鬼：源码全在这，一千八百行，`pip install -r` 只有三个依赖，自己审一遍

</details>

<details>
<summary><b>为什么图片必须存 PNG，不能存 JPG？</b></summary>

JPEG 是有损压缩，编码时会做 DCT 量化，最低位那些变化会被直接抹平。藏进去的数据再保存成 JPG 就没了。同理，把隐写后的 PNG 用微信「发原图」以外的压缩方式发出去，也可能被重新编码。

</details>

<details>
<summary><b>能藏多大？</b></summary>

| 载体 | 容量 |
|---|---|
| PNG（1 位/通道） | 宽 × 高 × 3 ÷ 8 字节，例如 1920×1080 ≈ 760 KB |
| PNG（3 位/通道） | 上面 × 3 ≈ 2.2 MB |
| WAV 44.1k/16bit 单声道 | ≈ 11 KB/秒 |
| WAV 44.1k/16bit 立体声 | ≈ 22 KB/秒 |
| MP3（ID3 私有帧） | 基本不限 |
| 视频（尾部追加） | 不限，但文件会明显变大 |
| NTFS 数据流 | 只受磁盘剩余空间限制 |

</details>

<details>
<summary><b>为什么视频不做像素级 LSB？</b></summary>

MP4 里的 H.264 / H.265 是有损压缩，像素最低位在编码时就被量化掉了，写进去等于没写。所以视频走的是**容器级追加**——不改一个像素，只在文件尾部加一段带 CRC 的数据。代价是文件会变大。

</details>

<details>
<summary><b>隐藏之后图片看得出来吗？</b></summary>

1 位/通道时每个像素最多变 1 个色阶，PSNR 通常 50 dB 以上，肉眼看不出。工具里的对比窗口会给你「最大差异 / 平均差异 / PSNR」三个数字，自己判断。

3 位/通道会明显一些，大图不明显，纯色图（天空、白墙）容易看出色带。

</details>

<details>
<summary><b>NTFS 数据流为什么复制一下就没了？</b></summary>

备用数据流（ADS）是 NTFS 的特性。把它复制到 FAT32 / exFAT 的 U 盘、上传到网盘、打进普通 ZIP，文件系统层面就装不下这部分数据，会被静默丢弃。这是特性，不是 bug。

</details>

<details>
<summary><b>这些隐写别人能检测出来吗？</b></summary>

能，而且不难：

- LSB 隐写会被卡方分析、RS 分析、样本对分析打出来
- 尾部追加看文件大小 / 结构就露馅
- ID3 私有帧用 `ffprobe` 一行命令就能看到

本工具定位是**教学和 CTF**，不是对抗取证的隐蔽信道。想让 LSB 这类统计检测失效，v4.2 起图片页有「抗检测模式」（LSB 匹配 + 矩阵编码 + 密钥置乱），实测能把 chi/df 和上下半均匀度拉回原图水平、并让基于容器头的确定性检测失效；但它挡不住 SRM + CNN 那一档的现代隐写分析——那需要扩频、自适应代价函数（UNIWARD / HILL）甚至生成模型，不在本项目范围内。

</details>

<details>
<summary><b>密码忘了还能解吗？</b></summary>

不能。AES 那页不存密码也不存任何可逆的提示，忘了就是永久打不开。

</details>

<details>
<summary><b>macOS / Linux 能用吗？</b></summary>

GUI 和大部分逻辑是跨平台的（`tkinter` + `PIL` + `cryptography`），但：

- NTFS 数据流只在 Windows/NTFS 上有效
- 本项目只在 Windows 10 上做过完整测试

</details>

## 技术细节：容器格式

所有格式都自带 magic 和长度，解的时候不依赖外部参数：

| 格式 | 版本 | 结构 |
|---|---|---|
| 图片 LSB | v3（当前） | `STG4 + flags + 名字长度 + 名字 + 数据长度 + 数据` |
| 图片 LSB | v2（兼容） | `STG2 + 数据长度 + 数据` |
| 图片 LSB | v1（兼容） | `数据 + ====CYBER_SECRET_END====` |
| AES 内层（新） | v4.3 | `STG7 + 头(96B) + AES-256-GCM 分块（每块16B tag）` |
| AES 内层（旧） | 兼容 | `STG3 + 迭代次数(4) + salt(16) + Fernet token` |
| 噪点图 | v2 / v1 | `STN2 + 名字长度 + 名字 + 长度 + 数据` / `STN1 + 长度 + 数据` |
| 音频 WAV | — | 复用 `STG4`，写进采样最低位 |
| 音频 MP3 | — | ID3v2 `PRIV` 帧，owner = `StegoTool\0`，载荷是 `STG4` |
| 视频 | — | `STG5 + 名字长度 + 名字 + 数据长度 + 数据` + 尾部 `STGE + 长度 + CRC32` |

写入密度（1/2/3 位每通道）是**自描述**的：提取时三种密度依次试，靠 magic 判断，所以文件本身不需要记参数。

## 构建 / 测试

```powershell
python -m pip install pyinstaller customtkinter pillow cryptography
python -m PyInstaller CyberStegTool.spec --noconfirm --clean
# 产物：dist\CyberStegTool.exe
```

`CyberStegTool.spec` 里没有写死任何本机路径（customtkinter 的数据文件用 `collect_data_files` 收集），换台机器也能直接构建。

测试不依赖 GUI、不需要外部素材，素材都是当场生成的：

```powershell
python tests\test_stego.py
# 覆盖 LSB(1/2/3 位)、容量公式、AES 往返与错误密码、噪点图、
# WAV(含 8 位拒绝)、MP3(ID3 往返/覆盖写)、视频(前缀不变/CRC 校验)、
# 零宽文本、音频自动路由
```

## 项目结构

```
StegoTool.py            主程序（单文件，约 1800 行，UI + 格式逻辑都在里面）
CyberStegTool.spec      PyInstaller 配置（路径无关）
version_info.txt        exe 版本信息资源
favicon.ico             图标（版权见 LICENSE，不在 MIT 范围内）
docs/tabs/              9 个标签页截图
docs/compare.png        对比窗口截图
tests/test_stego.py     核心功能自测
CHANGELOG.md            版本改动记录
```

## 已知限制

- 只做 Windows 优先；NTFS 数据流部分在其他系统上无意义
- 图片 LSB 一次把整张图读进内存，超大图（>5000×5000）会比较吃内存
- 视频隐写是「尾部追加」，文件大小必然变大，隐藏性有限
- 没有命令行接口
- 未签名，首次运行会有 SmartScreen 提示

## 第三方组件

| 组件 | 用途 | 许可证 |
|---|---|---|
| [CustomTkinter](https://github.com/TomSchimansky/CustomTkinter) | GUI 控件 | MIT |
| [Pillow](https://python-pillow.org/) | 图片读写与差异计算 | MIT-CMU |
| [cryptography](https://cryptography.io/) | AES / PBKDF2 | Apache-2.0 / BSD |

## License

代码与文档以 [MIT](LICENSE) 授权，署名 NAXD-naxd。

**图标 `favicon.ico` 不在 MIT 范围内**：它是网络上的二次元头像（《蔚蓝档案》角色 砂狼白子），版权归 NEXON / Yostar 及原画作者。要再分发或商用，请换成你有权使用的图。详见 [LICENSE](LICENSE) 末尾的「第三方素材」一节。

---

## English

**CyberStegTool** is a Windows GUI steganography toolbox (Python + CustomTkinter): hide files in PNG LSBs (1/2/3 bits per channel), AES-encrypted payloads, polyglot MP4+ZIP files, zero-width Unicode text, NTFS alternate data streams, noise images, WAV sample LSBs, MP3 ID3 private frames, and video tail-append with CRC. It also ships a detector that checks all of the above.

**Intended for authorized security education, CTF competitions and research only.** Do not use it to exfiltrate data you do not own or to violate anyone's privacy. The author takes no responsibility for misuse.

MIT licensed (code only; the icon is third-party art).
