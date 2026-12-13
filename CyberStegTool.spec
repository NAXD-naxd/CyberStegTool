# -*- mode: python ; coding: utf-8 -*-
# 构建：python -m PyInstaller CyberStegTool.spec --noconfirm --clean
#
# 相对 PyInstaller 自动生成版本做的改动：
#   1. customtkinter 的数据文件（主题 JSON / 字体）用 collect_data_files 收集，
#      **不写死任何本机路径**，换台机器也能直接构建
#   2. excludes 排掉 numpy / setuptools / pkg_resources
#      —— setuptools 的 hook 写死了 hiddenimports += ['numpy']，不排会白带 20 MB OpenBLAS
#   3. upx=False —— 省不了多少体积，反而更容易被杀软误报
#   4. 带上 version_info.txt，文件属性页有版本号
#   5. 产物用英文名 CyberStegTool.exe（GitHub Release 会丢弃非 ASCII 的资源名）

from PyInstaller.utils.hooks import collect_data_files

a = Analysis(
    ['StegoTool.py'],
    pathex=[],
    binaries=[],
    datas=collect_data_files('customtkinter'),
    hiddenimports=['cryptography', 'PIL.Image', 'PIL.ImageChops', 'PIL.ImageStat'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['numpy', 'setuptools', 'pkg_resources', 'pytest', 'pip', 'PIL.ImageQt'],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='CyberStegTool',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['favicon.ico'],
    version='version_info.txt',
)
