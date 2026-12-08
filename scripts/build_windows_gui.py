"""Reproducible PyInstaller --onedir build script for portable F50Pro-Flasher-win64.zip (clean-commit, sanitization & ZIP audit gates)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

# Explicitly include every stdlib & third-party module needed when running kit.py via --run-kit.
HIDDEN_IMPORTS: tuple[str, ...] = (
    "paramiko",
    "serial",
    "serial.tools",
    "serial.tools.list_ports",
    "cryptography",
    "bcrypt",
    "nacl",
    "sqlite3",
    "lzma",
    "zlib",
    "xml.etree.ElementTree",
    "plistlib",
    "http.client",
    "http.cookiejar",
    "urllib.request",
    "urllib.parse",
    "urllib.error",
    "runpy",
    "shlex",
    "secrets",
    "uuid",
    "hmac",
    "ipaddress",
    "tarfile",
    "zipfile",
    "ctypes",
    "ctypes.wintypes",
    "concurrent.futures",
    "queue",
    "socket",
    "tkinter",
    "tkinter.ttk",
    "tkinter.filedialog",
    "tkinter.messagebox",
    "tkinter.scrolledtext",
    "webbrowser",
    "ast",
    "stat",
    "contextlib",
    "importlib",
    "importlib.abc",
    "importlib.machinery",
    "importlib.util",
    "argparse",
    "datetime",
    "errno",
    "gzip",
    "platform",
    "posixpath",
    "py_compile",
    "signal",
    "string",
    "struct",
    "tempfile",
    "threading",
    "time",
    "cryptography.hazmat.primitives.asymmetric.ed25519",
    "cryptography.hazmat.primitives.serialization",
    "cryptography.exceptions",
)

SANITIZE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_header", re.compile(r"BEGIN (?:RSA|EC|DSA|OPENSSH|PGP|PRIVATE) KEY")),
    ("raw_ed25519_private_hex", re.compile(r'"private_hex"\s*:\s*"[0-9a-fA-F]{64}"')),
    ("github_or_cloud_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{10,}\b|\b(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{20,})\b")),
    ("ssh_public_key_material", re.compile(r"\b(?:ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp256)\s+[A-Za-z0-9+/=]{32,}")),
    ("raw_imei_15_digits", re.compile(r"(?<![0-9a-fA-F])86\d{13}(?![0-9a-fA-F])")),
    ("raw_iccid_or_imsi", re.compile(r"(?<![0-9a-fA-F])(?:8986\d{14,16}|460\d{12})(?![0-9a-fA-F])")),
    ("proxy_subscription_uri", re.compile(r"\b(?:vmess|vless|trojan|ssr|hysteria2?|tuic)://[^\s\"'<>`]+", re.I)),
    ("local_windows_user_path", re.compile(r"[A-Za-z]:[/\\]+Users[/\\]+(?!(?:Public|Default|runneradmin)\b|<)[A-Za-z0-9._-]+", re.I)),
    ("local_unix_user_path", re.compile(r"(?:/Users|/home)/(?!(?:runner|ubuntu|user|admin)\b|<)[a-z_][a-z0-9._-]*(?=/|$)")),
)

FORBIDDEN_BUNDLE_FILENAMES: frozenset[str] = frozenset(
    {
        "prodnv",
        "calinv",
        "miscdata",
        "persist",
        "partition_list.xml",
        "openwrt-credentials.json",
        "android-ttyd-credentials.json",
        "adbkey",
        "adbkey.pub",
        "ed25519.key.json",
    }
)

FORBIDDEN_PERSONAL_POLICY_TOKENS: tuple[str, ...] = ("theme-f50v3", "vowifi")

QUICKSTART_TXT = """============================================================
  中兴 F50 Pro (MU3356) 一键双系统刷机助手 (Windows 绿色版)
============================================================

【使用前必看 3 条】
1. 请务必先把整个压缩包完整解压到纯英文简短路径（例如 D:\\F50Pro-Flasher），
   不要直接在压缩软件里双击运行，避免中文或编码问题影响底层驱动/刷机工具。
2. 双击 F50Pro-Flasher.exe 启动（系统弹出 UAC 管理员确认框时请点「是」）。
3. 仅支持中兴 F50 Pro（型号 MU3356；已实机验证插卡版 B28 [board_id=6] 与双 eSIM 版 B15 [board_id=1]）。
   B16 等同代 MU3356 固件目前仅完成备份与干跑兼容支持，实机写入前请先完成只读全量备份与干跑清单核验；严禁用于普通 F50 (MU300)、U30 Air 或 U30 Pro。

【稳妥 3 步】
1. 在「① 环境体检与自动拉取」点击「一键拉取并完成全部体检」
   - 刷机脚本摘要严格直连官方 GitHub 校验并核验协议兼容与 25.12.6 公共策略；
   - 大体积固件包支持通过国内 HTTPS 加速镜像下载，并强制与内置官方清单 SHA-256 核对；
   - 驱动安装前先绑定校验官方 zip 内的 qmk_driver_installer.exe 哈希，再以 --force --all
     预装并核验 1782:4D00 与 1782:4D03 均已入库且无实机冲突绑定。
2. 在「② 方案与密码设置」选好方案（推荐方案 3 双系统全功能），输入原厂
   后台密码（机身背面贴纸）并点「立即验证密码」；默认自动生成本机唯一高强度
   OpenWrt root 密码与 Wi-Fi 密码（刷完保存在本机凭据文件）。
3. 在「③ 备份、预览与一键刷机」依次执行：
   ① 只读备份原厂分区 -> ② 生成离线干跑预览（核对设备指纹、写入清单与计划哈希） -> ③ 正式刷入。
   刷写期间窗口会自动锁定防止误关，严禁拔线或断电。

如遇报错，底部会自动弹出「自动排查诊断」与「一键修复」按钮，也可点击
「导出脱敏诊断报告」发群排查（仅导出白名单字段与结构化事件，自动隐藏密码、设备标识与路径）。

【开源协议与严禁商用声明】
本工具包原创代码与图形助手采用 PolyForm Noncommercial License 1.0.0（详见同目录
LICENSE 与 NOTICE），仅限个人自用、学习研究及保留署名的非商业分享；未经原作者
tanjiu90 事先书面授权，严禁用于闲鱼/淘宝/拼多多售卖预刷设备、收费代刷、付费转售
整合包或任何商业盈利用途。所含第三方上游开源组件仍遵循各自原协议（见
THIRD_PARTY_NOTICES.md）。
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def _git_working_tree_dirty(repo_root: Path) -> list[str]:
    res = subprocess.run(
        [
            "git",
            "-C",
            str(repo_root),
            "status",
            "--porcelain",
            "--untracked-files=normal",
            "--",
            "gui",
            "scripts",
            "assets",
            "docs/beginner-guide.md",
            "gui_bootstrap.py",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return [ln for ln in res.stdout.splitlines() if ln.strip()]


def _list_tracked_bundle_files(
    repo_root: Path,
    *,
    include_untracked: bool = False,
    commit_sha: str | None = None,
) -> list[Path]:
    """Return tracked (or tracked + non-ignored untracked when dirty builds allowed) bundle files."""
    targets = ("gui", "scripts", "assets", "docs/beginner-guide.md")
    if commit_sha and not include_untracked:
        cmd = ["git", "-C", str(repo_root), "ls-tree", "-r", "--name-only", "-z", commit_sha, "--", *targets]
        from_tree = True
    else:
        cmd = ["git", "-C", str(repo_root), "ls-files"]
        if include_untracked:
            cmd.extend(["--cached", "--others", "--exclude-standard"])
        cmd.extend(["-z", "--", *targets])
        from_tree = False
    res = subprocess.run(cmd, capture_output=True, check=True)
    out_set: set[Path] = set()
    for raw in res.stdout.split(b"\x00"):
        if not raw:
            continue
        rel = raw.decode("utf-8")
        if rel in ("scripts/build_windows_gui.py", "scripts/build_patch.py"):
            continue
        if "/__pycache__/" in f"/{rel}" or rel.endswith((".pyc", ".pyo")):
            continue
        if from_tree or (repo_root / rel).is_file():
            out_set.add(Path(rel))
    if not out_set:
        raise RuntimeError("No git bundle files found under gui/, scripts/, and assets/.")
    return sorted(out_set)


def _scan_bytes_sanitization(rel_label: str, raw: bytes) -> list[str]:
    violations: list[str] = []
    fname = Path(rel_label).name.lower()
    if fname in FORBIDDEN_BUNDLE_FILENAMES or fname.endswith((".pem", ".key")):
        violations.append(f"{rel_label}: forbidden raw backup or secret filename")
    try:
        txt = raw.decode("utf-8")
    except UnicodeDecodeError:
        txt = raw.decode("latin-1", errors="ignore")
    for label, pat in SANITIZE_PATTERNS:
        if pat.search(txt):
            violations.append(f"{rel_label}: matched {label}")
    low = txt.lower()
    norm_rel = rel_label.replace("\\", "/")
    is_policy_checker_or_test = (
        norm_rel.endswith("github_updater.py")
        or norm_rel.endswith("build_windows_gui.py")
        or "/tests/" in f"/{norm_rel}"
    )
    if not is_policy_checker_or_test:
        for bad in FORBIDDEN_PERSONAL_POLICY_TOKENS:
            if bad in low:
                violations.append(f"{rel_label}: matched forbidden personal customization token {bad!r}")
    return violations


def _audit_staged_tree_sanitization(staged_root: Path) -> None:
    violations: list[str] = []
    for p in sorted(staged_root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(staged_root).as_posix()
        violations.extend(_scan_bytes_sanitization(rel, p.read_bytes()))
    if violations:
        raise RuntimeError(f"Refusing to package GUI due to sanitization/policy violations: {violations}")


def _audit_finished_zip(output_zip: Path) -> dict[str, object]:
    """Verify completed ZIP CRC integrity, required payload paths, public 25.12.6 manifest, and text sanitization."""
    with zipfile.ZipFile(output_zip, "r") as zf:
        bad_member = zf.testzip()
        if bad_member is not None:
            raise RuntimeError(f"ZIP CRC verification failed on member: {bad_member}")
        names = set(zf.namelist())
        required = (
            "F50Pro-Flasher/F50Pro-Flasher.exe",
            "F50Pro-Flasher/_internal/gui/flasher_app.py",
            "F50Pro-Flasher/_internal/gui/diagnostics.py",
            "F50Pro-Flasher/_internal/gui/github_updater.py",
            "F50Pro-Flasher/_internal/gui/patch_manager.py",
            "F50Pro-Flasher/_internal/scripts/kit.py",
            "F50Pro-Flasher/_internal/scripts/build_images.py",
            "F50Pro-Flasher/_internal/assets/release-manifest.json",
            "F50Pro-Flasher/_internal/docs/beginner-guide.md",
        )
        missing = [r for r in required if r not in names]
        if missing:
            raise RuntimeError(f"Finished ZIP missing required members: {missing}")

        build_py = zf.read("F50Pro-Flasher/_internal/scripts/build_images.py").decode("utf-8")
        if "openwrt-f50pro-25.12.6-base-rootfs.ext4" not in build_py:
            raise RuntimeError("Finished ZIP build_images.py does not pin public OpenWrt 25.12.6")

        violations: list[str] = []
        text_exts = {".py", ".sh", ".rpcd", ".js", ".json", ".md", ".txt", ".bat", ".ps1", ".yaml", ".yml", ".rules", ".rc", ".tpl", ".cfg", ".conf"}
        for member in sorted(names):
            low_m = member.lower()
            if (
                member.startswith("F50Pro-Flasher/_internal/gui/")
                or member.startswith("F50Pro-Flasher/_internal/scripts/")
                or member.startswith("F50Pro-Flasher/_internal/assets/")
                or Path(low_m).suffix in text_exts
            ):
                violations.extend(_scan_bytes_sanitization(member, zf.read(member)))
        if violations:
            raise RuntimeError(f"Finished ZIP failed post-build sanitization audit: {violations}")
        return {"member_count": len(names), "crc_ok": True, "sanitization_ok": True}


def audit_source_tarball(tar_path: Path) -> dict[str, object]:
    """Audit a release source tarball for sanitization, raw-backup absence, and public OpenWrt 25.12.6 policy."""
    import tarfile

    violations: list[str] = []
    seen_build = False
    count = 0
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            raw_nm = str(member.name or "")
            norm_nm = raw_nm.replace("\\", "/")
            parts = [p for p in norm_nm.split("/") if p not in ("", ".")]
            if norm_nm.startswith("/") or ".." in parts:
                violations.append(f"{raw_nm}: unsafe tarball member path")
            base_nm = Path(norm_nm).name
            if base_nm in FORBIDDEN_BUNDLE_FILENAMES or base_nm.endswith(".key.json"):
                violations.append(f"{raw_nm}: forbidden sensitive filename in source tarball")
            if member.issym() or member.islnk():
                link_t = str(member.linkname or "").replace("\\", "/")
                link_parts = [p for p in link_t.split("/") if p not in ("", ".")]
                if link_t.startswith("/") or ".." in link_parts:
                    violations.append(f"{raw_nm}: unsafe link target {member.linkname!r}")
                continue
            if not member.isfile():
                continue
            count += 1
            fh = tf.extractfile(member)
            if fh is None:
                continue
            data = fh.read()
            if member.name.endswith("scripts/build_images.py"):
                seen_build = True
                if b"openwrt-f50pro-25.12.6-base-rootfs.ext4" not in data:
                    violations.append(f"{member.name}: missing pinned public OpenWrt 25.12.6 rootfs")
            violations.extend(_scan_bytes_sanitization(member.name, data))
    if not seen_build:
        violations.append("Source tarball missing scripts/build_images.py")
    if violations:
        raise RuntimeError(f"Source tarball failed sanitization/policy audit: {violations}")
    return {"tarball": tar_path.name, "file_count": count, "sha256": sha256_file(tar_path), "sanitization_ok": True}


def build_portable_gui(
    *,
    output_zip: Path,
    uac_admin: bool = True,
    allow_dirty: bool = False,
    metadata_out: Path | None = None,
    patch_pubkey_hex: str | None = None,
) -> dict[str, object]:
    if sys.platform != "win32":
        raise RuntimeError("F50Pro-Flasher-win64.zip must be built on Windows.")
    if patch_pubkey_hex is not None:
        patch_pubkey_hex = patch_pubkey_hex.strip().lower()
        if patch_pubkey_hex and not re.fullmatch(r"[0-9a-f]{64}", patch_pubkey_hex):
            raise ValueError("--patch-pubkey-hex must be a 64-char hex Ed25519 public key")

    dirty_files = _git_working_tree_dirty(REPO_ROOT)
    if dirty_files and not allow_dirty:
        raise RuntimeError(
            f"Refusing to build release artifact from dirty working tree ({len(dirty_files)} modified tracked files); "
            "commit changes first or pass --allow-dirty for local smoke builds only."
        )

    pyinstaller_cmd = [sys.executable, "-m", "PyInstaller"]
    chk = subprocess.run([*pyinstaller_cmd, "--version"], capture_output=True, text=True)
    if chk.returncode != 0:
        exe = shutil.which("pyinstaller")
        if not exe:
            raise RuntimeError(
                "PyInstaller not found in active Python environment. "
                "Install with: python -m pip install pyinstaller"
            )
        pyinstaller_cmd = [exe]

    commit_sha = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()

    work_build = REPO_ROOT / "build" / "pyinstaller-gui"
    dist_stage = REPO_ROOT / "build" / "pyinstaller-dist"
    spec_dir = REPO_ROOT / "build" / "pyinstaller-spec"
    for d in (work_build, dist_stage, spec_dir):
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True, exist_ok=True)

    # Stage verified bundle files (strictly from pinned commit_sha when clean; working tree + untracked only if --allow-dirty) and scan.
    clean_data = work_build / "staged-data"
    use_working_tree = bool(allow_dirty or dirty_files)
    tracked_rels = _list_tracked_bundle_files(
        REPO_ROOT,
        include_untracked=use_working_tree,
        commit_sha=None if use_working_tree else commit_sha,
    )
    for rel in tracked_rels:
        dst = clean_data / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if not use_working_tree:
            blob = subprocess.run(
                ["git", "-C", str(REPO_ROOT), "show", f"{commit_sha}:{rel.as_posix()}"],
                capture_output=True,
                check=True,
            ).stdout
            dst.write_bytes(blob)
        else:
            shutil.copy2(REPO_ROOT / rel, dst)
    _audit_staged_tree_sanitization(clean_data)
    staged_bootstrap_dir = work_build / "staged-bootstrap"
    staged_bootstrap_dir.mkdir(parents=True, exist_ok=True)
    staged_bootstrap_py = staged_bootstrap_dir / "gui_bootstrap.py"
    if not use_working_tree:
        bs_blob = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "show", f"{commit_sha}:gui_bootstrap.py"],
            capture_output=True,
            check=True,
        ).stdout
        staged_bootstrap_py.write_bytes(bs_blob)
    else:
        bs_blob = (REPO_ROOT / "gui_bootstrap.py").read_bytes()
        shutil.copy2(REPO_ROOT / "gui_bootstrap.py", staged_bootstrap_py)
    bs_viols = _scan_bytes_sanitization("gui_bootstrap.py", bs_blob)
    if bs_viols:
        raise RuntimeError("Staging sanitization failed on gui_bootstrap.py:\n  " + "\n  ".join(bs_viols))
    print(
        f"Staged {len(tracked_rels)} git-tracked files from commit {commit_sha[:12]} "
        f"(dirty={use_working_tree}, sanitization PASS)",
        flush=True,
    )

    cmd: list[str] = [
        *pyinstaller_cmd,
        "--noconfirm",
        "--clean",
        "--onedir",
        "--windowed",
        "--name",
        "F50Pro-Flasher",
        "--distpath",
        str(dist_stage),
        "--workpath",
        str(work_build / "work"),
        "--specpath",
        str(spec_dir),
        "--exclude-module",
        "gui",
        "--add-data",
        f"{clean_data / 'gui'};gui",
        "--add-data",
        f"{clean_data / 'scripts'};scripts",
        "--add-data",
        f"{clean_data / 'assets'};assets",
        "--add-data",
        f"{clean_data / 'docs'};docs",
        "--collect-submodules",
        "paramiko",
        "--collect-submodules",
        "serial",
    ]
    build_paths = work_build / "build-paths"
    build_paths.mkdir(parents=True, exist_ok=True)
    clean_pubkey = (patch_pubkey_hex or "").strip().lower()
    (build_paths / "_f50_build_pubkey.py").write_text(
        f'EMBEDDED_PATCH_PUBKEY_HEX = "{clean_pubkey}"\nFROZEN_BUILD = True\n',
        encoding="utf-8",
    )
    bundled_hashes = {
        rel_p.relative_to(clean_data).as_posix(): sha256_file(rel_p)
        for rel_p in sorted(clean_data.rglob("*"))
        if rel_p.is_file()
    }
    (build_paths / "_f50_build_manifest.py").write_text(
        f"BUNDLED_FILES_SHA256 = {json.dumps(bundled_hashes, sort_keys=True, indent=2)}\n",
        encoding="utf-8",
    )
    shutil.copy2(clean_data / "gui" / "patch_manager.py", build_paths / "_f50_shell_pm.py")
    shutil.copy2(clean_data / "gui" / "github_updater.py", build_paths / "_f50_shell_upd.py")
    cmd += [
        "--paths",
        str(build_paths),
        "--hidden-import",
        "_f50_build_pubkey",
        "--hidden-import",
        "_f50_build_manifest",
        "--hidden-import",
        "_f50_shell_pm",
        "--hidden-import",
        "_f50_shell_upd",
    ]
    if uac_admin:
        cmd.append("--uac-admin")
    for mod in HIDDEN_IMPORTS:
        cmd += ["--hidden-import", mod]
    cmd.append(str(staged_bootstrap_py))

    print("Running:", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, cwd=str(REPO_ROOT))

    app_dir = dist_stage / "F50Pro-Flasher"
    exe_path = app_dir / "F50Pro-Flasher.exe"
    if not exe_path.is_file():
        raise RuntimeError(f"Expected built executable missing: {exe_path}")

    (app_dir / "使用说明-请先解压再双击运行.txt").write_text(QUICKSTART_TXT, encoding="utf-8")
    for doc_name in ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md"):
        if not use_working_tree:
            doc_blob = subprocess.run(
                ["git", "-C", str(REPO_ROOT), "show", f"{commit_sha}:{doc_name}"],
                capture_output=True,
                check=True,
            ).stdout
        else:
            doc_blob = (REPO_ROOT / doc_name).read_bytes()
        doc_viols = _scan_bytes_sanitization(doc_name, doc_blob)
        if doc_viols:
            raise RuntimeError(f"Refusing to package {doc_name} due to sanitization violations: {doc_viols}")
        (app_dir / doc_name).write_bytes(doc_blob)

    output_zip.parent.mkdir(parents=True, exist_ok=True)
    tmp_zip = output_zip.parent / f".{output_zip.name}.{os.getpid()}.tmp"
    tmp_zip.unlink(missing_ok=True)
    try:
        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for item in sorted(app_dir.rglob("*")):
                if item.is_file():
                    arcname = Path("F50Pro-Flasher") / item.relative_to(app_dir)
                    zf.write(item, arcname.as_posix())

        zip_audit = _audit_finished_zip(tmp_zip)
        tmp_zip.replace(output_zip)
    finally:
        tmp_zip.unlink(missing_ok=True)
    digest = sha256_file(output_zip)
    size = output_zip.stat().st_size
    meta: dict[str, object] = {
        "commit": commit_sha,
        "dirty": bool(dirty_files),
        "uac_admin": uac_admin,
        "staged_file_count": len(tracked_rels),
        "zip_audit": zip_audit,
        "exe_name": exe_path.name,
        "zip_name": output_zip.name,
        "bytes": size,
        "sha256": digest,
    }
    if metadata_out is not None:
        metadata_out.parent.mkdir(parents=True, exist_ok=True)
        metadata_out.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"Built portable archive: {output_zip} ({size / (1024 * 1024):.2f} MiB, commit={commit_sha[:12]}, "
        f"dirty={bool(dirty_files)}, members={zip_audit['member_count']}, sha256={digest})"
    )
    return meta


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-zip",
        type=Path,
        default=REPO_ROOT / "dist" / "F50Pro-Flasher-win64.zip",
    )
    parser.add_argument("--no-uac-admin", action="store_true", help="Disable UAC admin manifest (e.g. for non-admin smoke tests)")
    parser.add_argument("--allow-dirty", action="store_true", help="Allow building from an uncommitted working tree (local smoke only)")
    parser.add_argument("--metadata-out", type=Path, help="Optional JSON file to record sanitized build provenance and SHA-256")
    parser.add_argument("--patch-pubkey-hex", help="Optional 64-hex Ed25519 public key to embed in thin-shell bootstrap")
    parser.add_argument("--require-patch-pubkey", action="store_true", help="Fail closed if --patch-pubkey-hex was not provided (release CI gate)")
    parser.add_argument("--audit-tarball", type=Path, help="Audit an existing release source .tar.gz for sanitization & 25.12.6 policy and exit")
    args = parser.parse_args()
    if args.audit_tarball:
        res = audit_source_tarball(args.audit_tarball)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    if args.require_patch_pubkey and not (args.patch_pubkey_hex or "").strip():
        raise SystemExit("ERROR: --require-patch-pubkey set without a non-empty --patch-pubkey-hex")
    build_portable_gui(
        output_zip=args.output_zip,
        uac_admin=not args.no_uac_admin,
        allow_dirty=args.allow_dirty,
        metadata_out=args.metadata_out,
        patch_pubkey_hex=args.patch_pubkey_hex,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
