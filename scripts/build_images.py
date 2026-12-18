"""Pure-Python offline builder for all 3 F50 Pro flashing profiles (no WSL required)."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import lzma
import re
import secrets
import shutil
import struct
import zipfile
from pathlib import Path
from typing import Any

from common import (
    ASSETS_DIR,
    BSP_SYNC_PAIRS_F50PRO,
    DEFAULT_TOOLS_DIR,
    F50PRO_VENDOR_BOOT_EXTRA_ARGS,
    FORBIDDEN_PARTITIONS,
    MISC_BC_OFFSET,
    PROFILE_ALLOWED_BROM_OPS,
    PROFILES,
    REPO_ROOT,
    TRUSTOS_ORIG_OPCODE,
    TRUSTOS_PATCH_OPCODE,
    allowed_brom_ops_for_slots,
    bsp_sync_pairs,
    build_slot_bcab_block,
    build_trial_bcab,
    decompress_lz4_legacy,
    derive_expected_rollback_bcab,
    dhtb_data_size,
    encode_lz4_legacy_stored,
    encode_newc_cpio,
    is_link_or_reparse,
    opposite_slot,
    parse_avb_footer,
    parse_boot_control,
    parse_dhtb_header,
    parse_newc_cpio,
    parse_simghdr,
    read_json,
    read_verified_asset_bytes,
    repack_boot_v4_with_avb,
    repack_vendor_boot_v4,
    sha256_bytes,
    sha256_file,
    write_json,
    xz_compress_crc32,
)
from inspect_backup import inspect_backup_dir

MAGISK_ENV_SOURCES = {
    "magisk": ("lib/arm64-v8a/libmagisk.so", "0755"),
    "magisk32": ("lib/armeabi-v7a/libmagisk.so", "0755"),
    "busybox": ("lib/arm64-v8a/libbusybox.so", "0755"),
    "magiskboot": ("lib/arm64-v8a/libmagiskboot.so", "0755"),
    "magiskinit": ("lib/arm64-v8a/libmagiskinit.so", "0755"),
    "magiskpolicy": ("lib/arm64-v8a/libmagiskpolicy.so", "0755"),
    "init-ld": ("lib/arm64-v8a/libinit-ld.so", "0755"),
    "stub.apk": ("assets/stub.apk", "0644"),
    "util_functions.sh": ("assets/util_functions.sh", "0755"),
    "boot_patch.sh": ("assets/boot_patch.sh", "0755"),
}


def validate_adb_pubkey(pub_path: Path) -> tuple[str, str]:
    """Validate RSA-2048 ADB public key line and return (line, sha256)."""
    line = pub_path.read_text(encoding="utf-8").strip()
    if "\n" in line or not line:
        raise ValueError(f"Expected single-line ADB public key: {pub_path}")
    decoded = base64.b64decode(line.split()[0], validate=True)
    if len(decoded) != 524 or struct.unpack_from("<I", decoded)[0] != 64:
        raise ValueError("Invalid RSA-2048 ADB public key binary structure")
    return line, sha256_bytes(decoded)


def derive_own_trustos_noavb(
    sml_bytes: bytes,
    tos_bytes: bytes,
    patch_code_offset: int,
    *,
    pad_to_size: int | None = None,
) -> bytes:
    """Wrap this device's patched trustos code with its own trimmed signed sml header/trailer."""
    sml_trim = sml_bytes[: dhtb_data_size(sml_bytes)]
    tos_trim = tos_bytes[: dhtb_data_size(tos_bytes)]
    sml_dhtb = parse_dhtb_header(sml_trim)
    parse_simghdr(sml_trim, trailer_offset=sml_dhtb["trailer_offset"])
    tos_dhtb = parse_dhtb_header(tos_trim)
    tos_simg = parse_simghdr(tos_trim, trailer_offset=tos_dhtb["trailer_offset"])

    already_sml_wrapped = tos_simg["pay_off"] > 0x200 and tos_simg["data_sz"] < tos_dhtb["payload_sz"]
    tos_pay_sz = (tos_simg["pay_off"] - 0x200) if already_sml_wrapped else tos_dhtb["payload_sz"]
    tos_code = bytearray(tos_trim[0x200 : 0x200 + tos_pay_sz])
    orig_insn = bytes(tos_code[patch_code_offset : patch_code_offset + 4])
    if orig_insn not in (TRUSTOS_ORIG_OPCODE, TRUSTOS_PATCH_OPCODE):
        raise ValueError(f"Unexpected instruction at 0x{patch_code_offset:x}")
    tos_code[patch_code_offset : patch_code_offset + 4] = TRUSTOS_PATCH_OPCODE

    hdr = bytearray(sml_trim[:0x200])
    old_img_sz = struct.unpack_from("<I", hdr, 0x30)[0]
    struct.pack_into("<I", hdr, 0x30, old_img_sz + tos_pay_sz)

    sml_rest = bytearray(sml_trim[0x200:])
    tr_rel = sml_dhtb["trailer_offset"] - 0x200
    for field_off in (0x18, 0x28):
        val = struct.unpack_from("<Q", sml_rest, tr_rel + field_off)[0]
        struct.pack_into("<Q", sml_rest, tr_rel + field_off, val + tos_pay_sz)

    wrapped = bytes(hdr) + bytes(tos_code) + bytes(sml_rest)
    if pad_to_size is not None:
        if len(wrapped) > pad_to_size:
            raise ValueError(f"Derived trustos ({len(wrapped)} B) exceeds partition capacity ({pad_to_size} B)")
        wrapped = wrapped.ljust(pad_to_size, b"\x00")
    return wrapped


def _render_template(path: Path, replacements: dict[str, str]) -> bytes:
    text = read_verified_asset_bytes(path).decode("utf-8")
    for k, v in replacements.items():
        text = text.replace(k, v)
    return text.replace("\r\n", "\n").encode("utf-8")


def retarget_openwrt_initramfs_for_slots(
    ramdisk_lz4: bytes,
    *,
    android_slot: str,
    openwrt_slot: str,
    stock_android_bcab: bytes | None = None,
) -> bytes:
    """Enforce safe initramfs rescue diagnostics for ALL layouts and retarget slot metadata for OpenWrt on slot _a."""
    if android_slot not in ("a", "b") or openwrt_slot != opposite_slot(android_slot):
        raise ValueError(f"Invalid slot pair for initramfs retargeting: android={android_slot!r}, openwrt={openwrt_slot!r}")

    raw_cpio = decompress_lz4_legacy(ramdisk_lz4)
    entries = parse_newc_cpio(raw_cpio)
    by_name = {e["name"]: dict(e) for e in entries}

    if "init" not in by_name:
        raise ValueError("Upstream OpenWrt initramfs missing /init; cannot verify rescue() invariant")
    init_txt = by_name["init"]["data"].decode("utf-8", errors="strict").replace("\r\n", "\n")
    resolve_misc_line = '    [ -b "$misc" ] || misc=$(readlink -f /dev/block/by-name/misc 2>/dev/null || true)\n'
    rescue_anchor = "    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n"
    rescue_marker = "MU300-PERSIST-BEGIN (initramfs-rescue"

    def _scan_shell_line_ex(
        line: str, *, in_sq: bool = False, in_dq: bool = False, in_bt: bool = False
    ) -> tuple[str, str, bool, bool, bool, bool]:
        """Scan one physical line returning (comment_stripped, unquoted_text, in_sq, in_dq, in_bt, backslash_cont)."""
        out: list[str] = []
        unq: list[str] = []
        esc = False
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if esc:
                esc = False
                out.append(ch)
                if not in_dq and not in_sq and not in_bt:
                    unq.append(" ")
                i += 1
                continue
            if in_sq:
                out.append(ch)
                if ch == "'":
                    in_sq = False
                    unq.append("''")
                i += 1
                continue
            if in_bt:
                if ch == "\\":
                    if i + 1 == n:
                        return "".join(out), "".join(unq), in_sq, in_dq, in_bt, True
                    esc = True
                    out.append(ch)
                    i += 1
                    continue
                out.append(ch)
                if ch == "`":
                    in_bt = False
                    if not in_dq:
                        unq.append("``")
                i += 1
                continue
            if in_dq:
                if ch == "\\":
                    if i + 1 == n:
                        return "".join(out), "".join(unq), in_sq, in_dq, in_bt, True
                    esc = True
                    out.append(ch)
                    i += 1
                    continue
                if ch == "`":
                    in_bt = True
                    out.append(ch)
                    i += 1
                    continue
                out.append(ch)
                if ch == '"':
                    in_dq = False
                    unq.append('""')
                i += 1
                continue
            if ch == "\\":
                if i + 1 == n:
                    return "".join(out), "".join(unq), in_sq, in_dq, in_bt, True
                esc = True
                out.append(ch)
                i += 1
                continue
            if ch == "#" and (not out or out[-1] in " \t;&|(){}"):
                break
            if ch == "'":
                in_sq = True
                out.append(ch)
                i += 1
                continue
            if ch == '"':
                in_dq = True
                out.append(ch)
                i += 1
                continue
            if ch == "`":
                in_bt = True
                out.append(ch)
                i += 1
                continue
            out.append(ch)
            unq.append(ch)
            i += 1
        return "".join(out), "".join(unq), in_sq, in_dq, in_bt, False

    def _scan_shell_line(line: str, *, in_sq: bool = False, in_dq: bool = False) -> tuple[str, bool, bool, bool]:
        cleaned, _, nsq, ndq, _nbt, cont = _scan_shell_line_ex(line, in_sq=in_sq, in_dq=in_dq)
        return cleaned, nsq, ndq, cont

    def _strip_shell_quotes_only(line: str) -> str:
        out: list[str] = []
        in_sq = False
        in_dq = False
        esc = False
        for ch in line:
            if esc:
                esc = False
                if not in_dq and not in_sq:
                    out.append(" ")
                continue
            if in_sq:
                if ch == "'":
                    in_sq = False
                    out.append("''")
                continue
            if in_dq:
                if ch == "\\":
                    esc = True
                elif ch == '"':
                    in_dq = False
                    out.append('""')
                continue
            if ch == "\\":
                esc = True
                continue
            if ch == "'":
                in_sq = True
                continue
            if ch == '"':
                in_dq = True
                continue
            out.append(ch)
        return "".join(out)

    def _extract_shell_commands(no_comment: str) -> list[tuple[str, str]]:
        """Extract [(cmd_word, following_sep)] across simple commands, pipelines, and command substitutions."""
        cmds: list[tuple[str, str]] = []
        in_sq = False
        in_dq = False
        esc = False
        i = 0
        n = len(no_comment)

        def _collect_nested_sub(start_idx: int) -> tuple[str, int]:
            # Extract inside $(...) starting at char after '$(' handling quotes and parens
            depth = 1
            j = start_idx
            nsq = False
            ndq = False
            nesc = False
            buf: list[str] = []
            while j < n and depth > 0:
                c = no_comment[j]
                if nesc:
                    nesc = False
                    buf.append(c)
                    j += 1
                    continue
                if nsq:
                    if c == "'":
                        nsq = False
                    buf.append(c)
                    j += 1
                    continue
                if ndq:
                    if c == "\\":
                        nesc = True
                    elif c == '"':
                        ndq = False
                    buf.append(c)
                    j += 1
                    continue
                if c == "\\":
                    nesc = True
                    buf.append(c)
                elif c == "'":
                    nsq = True
                    buf.append(c)
                elif c == '"':
                    ndq = True
                    buf.append(c)
                elif c == "(":
                    depth += 1
                    buf.append(c)
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        j += 1
                        break
                    buf.append(c)
                else:
                    buf.append(c)
                j += 1
            return "".join(buf), j

        def _emit_segment(seg_tokens: list[tuple[str, bool]], sep: str) -> None:
            idx = 0
            wrappers = {"!", "command", "builtin", "exec", "eval", "time", "nohup", "then", "do", "else"}
            while idx < len(seg_tokens):
                w, is_redir = seg_tokens[idx]
                if is_redir:
                    idx += 2
                    continue
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", w):
                    idx += 1
                    continue
                cmds.append((w, sep))
                if w in wrappers:
                    idx += 1
                    continue
                break

        cur_tokens: list[tuple[str, bool]] = []
        cur_tok: list[str] = []
        has_tok = False
        tok_has_quote = False

        def _flush_tok(*, is_redir: bool = False) -> None:
            nonlocal has_tok, tok_has_quote
            if has_tok:
                cur_tokens.append(("".join(cur_tok), is_redir))
                cur_tok.clear()
                has_tok = False
                tok_has_quote = False

        while i < n:
            ch = no_comment[i]
            if esc:
                esc = False
                cur_tok.append(ch)
                has_tok = True
                i += 1
                continue
            if in_sq:
                if ch == "'":
                    in_sq = False
                else:
                    cur_tok.append(ch)
                has_tok = True
                tok_has_quote = True
                i += 1
                continue
            if in_dq:
                if ch == "\\":
                    esc = True
                    i += 1
                    continue
                if ch == '"':
                    in_dq = False
                    has_tok = True
                    tok_has_quote = True
                    i += 1
                    continue
                if ch == "$" and i + 1 < n and no_comment[i + 1] == "(":
                    sub_src, next_i = _collect_nested_sub(i + 2)
                    cmds.extend(_extract_shell_commands(sub_src))
                    cur_tok.append("$()")
                    has_tok = True
                    i = next_i
                    continue
                if ch == "`":
                    j = no_comment.find("`", i + 1)
                    if j != -1:
                        cmds.extend(_extract_shell_commands(no_comment[i + 1 : j]))
                        cur_tok.append("``")
                        has_tok = True
                        i = j + 1
                        continue
                cur_tok.append(ch)
                has_tok = True
                tok_has_quote = True
                i += 1
                continue

            if ch == "\\":
                esc = True
                has_tok = True
                tok_has_quote = True
                i += 1
                continue
            if ch == "'":
                in_sq = True
                has_tok = True
                tok_has_quote = True
                i += 1
                continue
            if ch == '"':
                in_dq = True
                has_tok = True
                tok_has_quote = True
                i += 1
                continue
            if ch == "$" and i + 1 < n and no_comment[i + 1] == "(":
                sub_src, next_i = _collect_nested_sub(i + 2)
                cmds.extend(_extract_shell_commands(sub_src))
                cur_tok.append("$()")
                has_tok = True
                i = next_i
                continue
            if ch == "`":
                j = no_comment.find("`", i + 1)
                if j != -1:
                    cmds.extend(_extract_shell_commands(no_comment[i + 1 : j]))
                    cur_tok.append("``")
                    has_tok = True
                    i = j + 1
                    continue
            if ch in ("<", ">"):
                if has_tok and not tok_has_quote and "".join(cur_tok).isdigit():
                    cur_tok.clear()
                    has_tok = False
                else:
                    _flush_tok()
                three = no_comment[i : i + 3]
                two = no_comment[i : i + 2]
                if three == "<<-":
                    op, step = three, 3
                elif two in ("<<", ">>", "<&", ">&", "<>", ">|"):
                    op, step = two, 2
                else:
                    op, step = ch, 1
                cur_tokens.append((op, True))
                i += step
                continue
            if ch in (" ", "\t", "\n", "\r"):
                _flush_tok()
                i += 1
                continue
            two = no_comment[i : i + 2]
            if two in ("&&", "||", ";;"):
                _flush_tok()
                _emit_segment(cur_tokens, two)
                cur_tokens.clear()
                i += 2
                continue
            if ch in (";", "|", "&", "(", ")", "{", "}"):
                _flush_tok()
                _emit_segment(cur_tokens, ch)
                cur_tokens.clear()
                i += 1
                continue
            cur_tok.append(ch)
            has_tok = True
            i += 1
        _flush_tok()
        _emit_segment(cur_tokens, "")
        return cmds

    def _collect_line_heredocs(no_comment: str) -> list[tuple[str, bool]]:
        """Collect unquoted `<<` / `<<-` here-document delimiters triggered by a command line."""
        out: list[tuple[str, bool]] = []
        in_sq = False
        in_dq = False
        esc = False
        i = 0
        n = len(no_comment)
        while i < n:
            ch = no_comment[i]
            if esc:
                esc = False
                i += 1
                continue
            if in_sq:
                if ch == "'":
                    in_sq = False
                i += 1
                continue
            if in_dq:
                if ch == "\\":
                    esc = True
                elif ch == '"':
                    in_dq = False
                i += 1
                continue
            if ch == "\\":
                esc = True
                i += 1
                continue
            if ch == "'":
                in_sq = True
                i += 1
                continue
            if ch == '"':
                in_dq = True
                i += 1
                continue
            if ch == "<" and i + 1 < n and no_comment[i + 1] == "<":
                j = i + 2
                if j < n and no_comment[j] == "<":
                    i += 3
                    continue
                strip_tabs = False
                if j < n and no_comment[j] == "-":
                    strip_tabs = True
                    j += 1
                while j < n and no_comment[j] in (" ", "\t", "\n", "\r"):
                    j += 1
                delim_start = j
                delim: list[str] = []
                dsq = ddq = desc = False
                while j < n:
                    dc = no_comment[j]
                    if desc:
                        desc = False
                        delim.append(dc)
                    elif dsq:
                        if dc == "'":
                            dsq = False
                        else:
                            delim.append(dc)
                    elif ddq:
                        if dc == "\\":
                            desc = True
                        elif dc == '"':
                            ddq = False
                        else:
                            delim.append(dc)
                    elif dc == "\\":
                        desc = True
                    elif dc == "'":
                        dsq = True
                    elif dc == '"':
                        ddq = True
                    elif dc in (" ", "\t", "\n", "\r", ";", "&", "|", ")", "}", "<", ">"):
                        break
                    else:
                        delim.append(dc)
                    j += 1
                if dsq or ddq or desc:
                    raise RuntimeError(
                        "Initramfs rescue invariant verification failed: unterminated quote in here-document delimiter"
                    )
                if j > delim_start:
                    out.append(("".join(delim), strip_tabs))
                i = j
                continue
            i += 1
        return out

    def _has_unquoted_rescue_log_redirect(no_comment: str) -> bool:
        cmds = [w for w, _ in _extract_shell_commands(no_comment)]
        if cmds and cmds[0] == "echo" and not no_comment.lstrip().startswith("}"):
            return False
        in_sq = False
        in_dq = False
        esc = False
        i = 0
        n = len(no_comment)
        while i < n:
            ch = no_comment[i]
            if esc:
                esc = False
                i += 1
                continue
            if in_sq:
                if ch == "'":
                    in_sq = False
                i += 1
                continue
            if in_dq:
                if ch == "\\":
                    esc = True
                elif ch == '"':
                    in_dq = False
                i += 1
                continue
            if ch == "\\":
                esc = True
                i += 1
                continue
            if ch == "'":
                in_sq = True
                i += 1
                continue
            if ch == '"':
                in_dq = True
                i += 1
                continue
            if ch == ">":
                j = i + 1
                if j < n and no_comment[j] == ">":
                    j += 1
                while j < n and no_comment[j] in (" ", "\t", "\n", "\r"):
                    j += 1
                tok: list[str] = []
                tsq = tdq = tesc = False
                while j < n:
                    tc = no_comment[j]
                    if tesc:
                        tesc = False
                        tok.append(tc)
                    elif tsq:
                        if tc == "'":
                            tsq = False
                        else:
                            tok.append(tc)
                    elif tdq:
                        if tc == "\\":
                            tesc = True
                        elif tc == '"':
                            tdq = False
                        else:
                            tok.append(tc)
                    elif tc == "\\":
                        tesc = True
                    elif tc == "'":
                        tsq = True
                    elif tc == '"':
                        tdq = True
                    elif tc in (" ", "\t", "\n", "\r", ";", "&", "|", ")", "}"):
                        break
                    else:
                        tok.append(tc)
                    j += 1
                if "".join(tok) == "/run/mu300-rescue.txt":
                    return True
            i += 1
        return False

    def _ends_with_list_continuation(no_comment: str) -> bool:
        stripped = _strip_shell_quotes_only(no_comment).rstrip(" \t\r\n")
        if not stripped:
            return False
        if stripped.endswith("&&") or stripped.endswith("||"):
            return True
        if stripped.endswith("|") and not stripped.endswith(">|"):
            return True
        return False

    def _count_compound_braces(unq: str) -> tuple[int, int]:
        opens = 0
        closes = 0
        param_depth = 0
        k = 0
        m = len(unq)
        while k < m:
            ch = unq[k]
            if ch == "$" and k + 1 < m and unq[k + 1] == "{":
                param_depth += 1
                k += 2
                continue
            if ch == "}" and param_depth > 0:
                param_depth -= 1
                k += 1
                continue
            if param_depth == 0:
                prev_ch = unq[k - 1] if k > 0 else " "
                next_ch = unq[k + 1] if k + 1 < m else " "
                if ch == "{" and prev_ch in " \t;&|()" and next_ch in " \t;":
                    opens += 1
                elif ch == "}" and prev_ch in " \t;&|()" and next_ch in " \t;&|><)":
                    closes += 1
            k += 1
        return opens, closes

    def _find_closing_brace_unq_idx(unq: str, start_depth: int, start_pos: int = 0) -> int | None:
        depth = start_depth
        param_depth = 0
        k = start_pos
        m = len(unq)
        while k < m:
            ch = unq[k]
            if ch == "$" and k + 1 < m and unq[k + 1] == "{":
                param_depth += 1
                k += 2
                continue
            if ch == "}" and param_depth > 0:
                param_depth -= 1
                k += 1
                continue
            if param_depth == 0:
                prev_ch = unq[k - 1] if k > 0 else " "
                next_ch = unq[k + 1] if k + 1 < m else " "
                if ch == "{" and prev_ch in " \t;&|()" and next_ch in " \t;":
                    depth += 1
                elif ch == "}" and prev_ch in " \t;&|()" and next_ch in " \t;&|><)":
                    depth -= 1
                    if depth <= 0:
                        return k
            k += 1
        return None

    def _scan_unquoted_scope(
        unq: str,
        scope: list[str],
        case_states: list[str],
        *,
        is_cmd_pos: bool,
        start_idx: int = 0,
        stop_on_empty: bool = False,
    ) -> tuple[int, bool]:
        """Advance shell compound nesting stack across unq[start_idx:] and return (next_idx, end_cmd_pos)."""
        i = start_idx
        n = len(unq)
        while i < n:
            if stop_on_empty and not scope:
                break
            ch = unq[i]
            if ch in (" ", "\t", "\r"):
                i += 1
                continue
            if ch == "\n":
                is_cmd_pos = True
                i += 1
                continue
            if ch == "$" and i + 1 < n and unq[i + 1] == "(":
                scope.append("$(")
                is_cmd_pos = True
                i += 2
                continue
            if ch == "$" and i + 1 < n and unq[i + 1] == "{":
                scope.append("${")
                is_cmd_pos = False
                i += 2
                continue
            if scope and scope[-1] == "${":
                if ch == "}":
                    scope.pop()
                    is_cmd_pos = False
                elif ch == "{":
                    scope.append("${")
                i += 1
                continue
            two = unq[i : i + 2]
            if two == ";;":
                if scope and scope[-1] == "case" and case_states:
                    case_states[-1] = "in_pat"
                    is_cmd_pos = False
                else:
                    is_cmd_pos = True
                i += 2
                continue
            if two in ("&&", "||"):
                is_cmd_pos = True
                i += 2
                continue
            if two in (">>", ">&", ">|", "<&", "<>", "<<"):
                i += 2
                continue
            if ch in (";", "|", "&"):
                is_cmd_pos = True
                i += 1
                continue
            if ch == "(":
                if not (scope and scope[-1] == "case" and case_states and case_states[-1] == "in_pat"):
                    scope.append("(")
                    is_cmd_pos = True
                i += 1
                continue
            if ch == ")":
                if scope and scope[-1] == "case" and case_states and case_states[-1] == "in_pat":
                    case_states[-1] = "in_body"
                    is_cmd_pos = True
                elif scope and scope[-1] == "$(":
                    scope.pop()
                    is_cmd_pos = False
                elif scope and scope[-1] == "(":
                    scope.pop()
                    is_cmd_pos = True
                i += 1
                continue
            if ch == "{" and (unq[i - 1] in " \t;&|()" if i > 0 else True) and (
                unq[i + 1] in " \t;" if i + 1 < n else True
            ):
                if is_cmd_pos:
                    scope.append("{")
                    is_cmd_pos = True
                i += 1
                continue
            if ch == "}" and (unq[i - 1] in " \t;&|()" if i > 0 else True) and (
                unq[i + 1] in " \t;&|><)" if i + 1 < n else True
            ):
                if scope and scope[-1] == "{":
                    scope.pop()
                    is_cmd_pos = False
                i += 1
                continue
            j = i
            while j < n and unq[j] not in " \t\r\n;&|()$":
                j += 1
            if j == i:
                i += 1
                is_cmd_pos = False
                continue
            tok = unq[i:j]
            i = j
            if scope and scope[-1] == "case" and case_states and case_states[-1] == "want_in":
                if tok == "in":
                    case_states[-1] = "in_pat"
                is_cmd_pos = False
                continue
            if scope and scope[-1] == "case" and case_states and case_states[-1] == "in_pat":
                if tok == "esac":
                    scope.pop()
                    case_states.pop()
                    is_cmd_pos = False
                continue
            if is_cmd_pos:
                if tok == "if":
                    scope.append("if")
                    is_cmd_pos = True
                elif tok in ("then", "elif", "else", "!"):
                    is_cmd_pos = True
                elif tok == "fi":
                    if scope and scope[-1] == "if":
                        scope.pop()
                    is_cmd_pos = False
                elif tok in ("for", "while", "until"):
                    scope.append("loop")
                    is_cmd_pos = True
                elif tok == "do":
                    is_cmd_pos = True
                elif tok == "done":
                    if scope and scope[-1] == "loop":
                        scope.pop()
                    is_cmd_pos = False
                elif tok == "case":
                    scope.append("case")
                    case_states.append("want_in")
                    is_cmd_pos = False
                elif tok == "esac":
                    if scope and scope[-1] == "case":
                        scope.pop()
                        case_states.pop()
                    is_cmd_pos = False
                else:
                    is_cmd_pos = False
        return i, is_cmd_pos

    def _classify_trailing_op(after_unq: str, *, line_continues: bool) -> str:
        """Classify post-brace text as 'subshell' (`|`/`&`), 'incomplete' (unclosed `$(`/`${` or continuation), or 'terminated'."""
        i = 0
        n = len(after_unq)
        while i < n:
            ch = after_unq[i]
            if ch in (" ", "\t", "\r", "\n"):
                i += 1
                continue
            if ch == "$" and i + 1 < n and after_unq[i + 1] in ("(", "{"):
                sub_scope = [after_unq[i : i + 2]]
                sub_cases: list[str] = []
                i, _ = _scan_unquoted_scope(
                    after_unq,
                    sub_scope,
                    sub_cases,
                    is_cmd_pos=(after_unq[i + 1] == "("),
                    start_idx=i + 2,
                    stop_on_empty=True,
                )
                if sub_scope:
                    return "incomplete"
                continue
            two = after_unq[i : i + 2]
            if two in ("&&", "||", ";;"):
                return "terminated"
            if two in (">>", ">&", ">|", "<&", "<>", "<<"):
                i += 2
                continue
            if ch in (";", ")", "}"):
                return "terminated"
            if ch in ("|", "&"):
                return "subshell"
            i += 1
        return "incomplete" if line_continues else "terminated"

    def _advance_top_scope(
        unq: str,
        scope: list[str],
        case_states: list[str],
        *,
        is_cmd_pos: bool,
    ) -> bool:
        """Advance shell compound nesting stack across an unquoted line fragment and return ending command-position flag."""
        _, end_cmd_pos = _scan_unquoted_scope(unq, scope, case_states, is_cmd_pos=is_cmd_pos)
        return end_cmd_pos

    def _extract_rescue_function_spans(txt: str, *, context: str) -> list[tuple[str, int, int, str]]:
        """Whole-file lexical extractor returning [(body_text, body_start_line, body_end_line, body_mode)] for top-level rescue() definitions."""
        raw_lines = txt.splitlines()
        spans: list[tuple[str, int, int, str]] = []
        span_wrappers: list[tuple[str, str]] = []
        cur_lead_prefix = ""
        in_sq = False
        in_dq = False
        in_bt = False
        prev_bs_cont = False
        prev_list_cont = False
        top_cmd_pos = True
        top_scope: list[str] = []
        case_states: list[str] = []
        pending_heredocs: list[tuple[str, bool]] = []
        hd_buf = ""
        top_logical = ""
        in_rescue = False
        brace_depth = 0
        body_start = -1
        body_lines: list[str] = []
        pending_close_span: tuple[str, int, int, str] | None = None
        pending_after_unq = ""
        bs_unq_buf = ""

        for idx, raw_ln in enumerate(raw_lines):
            if pending_heredocs and not (in_sq or in_dq or in_bt or prev_bs_cont):
                if in_rescue:
                    body_lines.append(raw_ln)
                delim, strip_tabs = pending_heredocs[0]
                cand_ln = raw_ln.lstrip("\t") if strip_tabs else raw_ln
                if cand_ln == delim:
                    pending_heredocs.pop(0)
                continue

            was_bs_cont = prev_bs_cont
            at_clean_start = not (in_sq or in_dq or in_bt or was_bs_cont)
            cleaned, unq, next_sq, next_dq, next_bt, cur_bs_cont = _scan_shell_line_ex(
                raw_ln, in_sq=in_sq, in_dq=in_dq, in_bt=in_bt
            )
            if was_bs_cont:
                hd_buf += cleaned
                top_logical += cleaned
            elif hd_buf or next_sq or next_dq or next_bt:
                hd_buf = f"{hd_buf}\n{cleaned}" if hd_buf else cleaned
                top_logical = f"{top_logical}\n{cleaned}" if top_logical else cleaned
            else:
                hd_buf = cleaned
                top_logical = f"{top_logical}\n{cleaned}" if (top_logical and prev_list_cont) else cleaned
            in_sq, in_dq, in_bt, prev_bs_cont = next_sq, next_dq, next_bt, cur_bs_cont
            if not (in_sq or in_dq or in_bt or prev_bs_cont):
                if hd_buf.strip():
                    pending_heredocs.extend(_collect_line_heredocs(hd_buf.strip()))
                hd_buf = ""

            if pending_close_span is not None:
                pending_after_unq += unq if was_bs_cont else ("\n" + unq)
                if cur_bs_cont:
                    bs_unq_buf = (bs_unq_buf + unq) if was_bs_cont else unq
                else:
                    eff_pending_unq = (bs_unq_buf + unq) if was_bs_cont else unq
                    bs_unq_buf = ""
                    top_cmd_pos = _advance_top_scope(eff_pending_unq, top_scope, case_states, is_cmd_pos=top_cmd_pos)
                trailing_kind = _classify_trailing_op(
                    pending_after_unq,
                    line_continues=bool(in_sq or in_dq or in_bt or cur_bs_cont),
                )
                if trailing_kind != "incomplete":
                    if trailing_kind == "terminated":
                        spans.append(pending_close_span)
                        span_wrappers.append((cur_lead_prefix, ""))
                    cur_lead_prefix = ""
                    pending_close_span = None
                    if _ends_with_list_continuation(top_logical):
                        prev_list_cont = True
                        top_cmd_pos = True
                    else:
                        prev_list_cont = False
                        top_logical = ""
                        top_cmd_pos = True
                    pending_after_unq = ""
                continue

            if not in_rescue:
                matched_rescue = False
                if at_clean_start and not top_scope and not prev_list_cont:
                    m_hdr = re.match(r"^\s*rescue\s*\(\s*\)\s*\{(.*)$", unq)
                    if m_hdr:
                        matched_rescue = True
                        rest_unq = m_hdr.group(1)
                        if not rest_unq.strip():
                            in_rescue = True
                            cur_lead_prefix = ""
                            brace_depth = 1
                            body_start = idx + 1
                            body_lines = []
                        else:
                            r_opens, r_closes = _count_compound_braces(rest_unq)
                            next_depth = 1 + r_opens - r_closes
                            m_lead = re.match(r"^\s*rescue\s*\(\s*\)\s*\{", cleaned)
                            cur_lead_prefix = m_lead.group(0) if m_lead else ""
                            raw_after = re.sub(r"^\s*rescue\s*\(\s*\)\s*\{", "", cleaned, count=1)
                            if next_depth <= 0:
                                c_idx = _find_closing_brace_unq_idx(unq, 1, m_hdr.start(1))
                                after_unq = unq[c_idx + 1 :] if c_idx is not None else ""
                                pos_rbrace = raw_after.rfind("}")
                                inner = raw_after[:pos_rbrace] if pos_rbrace != -1 else raw_after
                                cand_span = (inner + ("\n" if inner else ""), idx, idx + 1, "inline")
                                if cur_bs_cont:
                                    bs_unq_buf = after_unq
                                else:
                                    bs_unq_buf = ""
                                    top_cmd_pos = _advance_top_scope(after_unq, top_scope, case_states, is_cmd_pos=True)
                                trailing_kind = _classify_trailing_op(
                                    after_unq,
                                    line_continues=bool(cur_bs_cont or in_sq or in_dq or in_bt),
                                )
                                if trailing_kind == "incomplete":
                                    pending_close_span = cand_span
                                    pending_after_unq = after_unq
                                elif trailing_kind == "terminated":
                                    spans.append(cand_span)
                                    span_wrappers.append((cur_lead_prefix, ""))
                                cur_lead_prefix = ""
                            else:
                                in_rescue = True
                                brace_depth = next_depth
                                body_start = idx
                                body_lines = [raw_after]
                if not matched_rescue:
                    if cur_bs_cont:
                        bs_unq_buf = (bs_unq_buf + unq) if was_bs_cont else unq
                    else:
                        eff_unq = (bs_unq_buf + unq) if was_bs_cont else unq
                        bs_unq_buf = ""
                        end_pos = _advance_top_scope(
                            eff_unq,
                            top_scope,
                            case_states,
                            is_cmd_pos=(True if at_clean_start and not prev_list_cont else top_cmd_pos),
                        )
                        if in_sq or in_dq or in_bt:
                            top_cmd_pos = end_pos
                        elif _ends_with_list_continuation(top_logical):
                            prev_list_cont = True
                            top_cmd_pos = True
                        else:
                            prev_list_cont = False
                            top_logical = ""
                            top_cmd_pos = True
                elif pending_close_span is None and not in_rescue:
                    if _ends_with_list_continuation(top_logical):
                        prev_list_cont = True
                        top_cmd_pos = True
                    else:
                        prev_list_cont = False
                        top_logical = ""
                        top_cmd_pos = True
                continue

            opens, closes = _count_compound_braces(unq)
            next_depth = brace_depth + opens - closes
            if next_depth <= 0:
                c_idx = _find_closing_brace_unq_idx(unq, brace_depth, 0)
                after_unq = unq[c_idx + 1 :] if c_idx is not None else ""
                tail_suffix = ""
                if re.match(r"^\s*\}", unq):
                    cand_span = ("\n".join(body_lines) + ("\n" if body_lines else ""), body_start, idx, "block")
                else:
                    pos_rbrace = cleaned.rfind("}")
                    prefix_part = cleaned[:pos_rbrace].rstrip() if pos_rbrace != -1 else cleaned
                    ws_start = len(prefix_part) if (pos_rbrace != -1 and prefix_part) else pos_rbrace
                    tail_suffix = raw_ln[ws_start:] if pos_rbrace != -1 else ""
                    if prefix_part:
                        body_lines.append(prefix_part)
                    cand_span = ("\n".join(body_lines) + ("\n" if body_lines else ""), body_start, idx + 1, "block")
                in_rescue = False
                brace_depth = 0
                body_lines = []
                if cur_bs_cont:
                    bs_unq_buf = after_unq
                else:
                    bs_unq_buf = ""
                    top_cmd_pos = _advance_top_scope(after_unq, top_scope, case_states, is_cmd_pos=True)
                trailing_kind = _classify_trailing_op(
                    after_unq,
                    line_continues=bool(cur_bs_cont or in_sq or in_dq or in_bt),
                )
                if trailing_kind == "incomplete":
                    pending_close_span = cand_span
                    pending_after_unq = after_unq
                else:
                    if trailing_kind == "terminated":
                        spans.append(cand_span)
                        span_wrappers.append((cur_lead_prefix, tail_suffix))
                    cur_lead_prefix = ""
                    if _ends_with_list_continuation(top_logical):
                        prev_list_cont = True
                        top_cmd_pos = True
                    else:
                        prev_list_cont = False
                        top_logical = ""
                        top_cmd_pos = True
            else:
                brace_depth = next_depth
                body_lines.append(raw_ln)

        if in_bt:
            loc = "rescue()" if in_rescue else "/init"
            raise RuntimeError(f"Initramfs rescue invariant verification failed ({context}): unterminated backtick command substitution in {loc}")
        if in_sq or in_dq:
            loc = "rescue()" if in_rescue else "/init"
            raise RuntimeError(f"Initramfs rescue invariant verification failed ({context}): unterminated quote in {loc}")
        if pending_heredocs:
            loc = "rescue()" if in_rescue else "/init"
            raise RuntimeError(f"Initramfs rescue invariant verification failed ({context}): unterminated here-document in {loc}")
        if in_rescue:
            raise RuntimeError(f"Initramfs rescue invariant verification failed ({context}): unterminated rescue() function body")
        if pending_close_span is not None and _classify_trailing_op(pending_after_unq, line_continues=False) == "terminated":
            spans.append(pending_close_span)
            span_wrappers.append((cur_lead_prefix, ""))
        return spans, span_wrappers

    def _parse_rescue_exec_lines(body_txt: str, *, context: str) -> list[str]:
        pending_heredocs: list[tuple[str, bool]] = []
        exec_lines: list[str] = []
        in_sq_state = False
        in_dq_state = False
        in_bt_state = False
        prev_bs_cont = False
        prev_list_cont = False
        hd_buf = ""
        cur_logical = ""
        for raw_ln in body_txt.splitlines():
            if pending_heredocs and not (in_sq_state or in_dq_state or in_bt_state or prev_bs_cont):
                delim, strip_tabs = pending_heredocs[0]
                cand_ln = raw_ln.lstrip("\t") if strip_tabs else raw_ln
                if cand_ln == delim:
                    pending_heredocs.pop(0)
                continue
            cleaned, _unq, next_sq, next_dq, next_bt, cur_bs_cont = _scan_shell_line_ex(
                raw_ln, in_sq=in_sq_state, in_dq=in_dq_state, in_bt=in_bt_state
            )
            if prev_bs_cont:
                hd_buf += cleaned
                cur_logical += cleaned
            elif cur_logical or next_sq or next_dq or next_bt or prev_list_cont:
                hd_buf = f"{hd_buf}\n{cleaned}" if hd_buf else cleaned
                cur_logical = f"{cur_logical}\n{cleaned}" if cur_logical else cleaned
            else:
                hd_buf = cleaned
                cur_logical = cleaned
            in_sq_state, in_dq_state, in_bt_state, prev_bs_cont = next_sq, next_dq, next_bt, cur_bs_cont
            if in_sq_state or in_dq_state or in_bt_state or prev_bs_cont:
                continue
            if hd_buf.strip():
                pending_heredocs.extend(_collect_line_heredocs(hd_buf.strip()))
            hd_buf = ""
            if _ends_with_list_continuation(cur_logical):
                prev_list_cont = True
                continue
            prev_list_cont = False
            full_line = cur_logical.strip()
            cur_logical = ""
            if full_line:
                exec_lines.append(full_line)
        if in_sq_state or in_dq_state:
            raise RuntimeError(f"Initramfs rescue invariant verification failed ({context}): unterminated quote in rescue()")
        if in_bt_state:
            raise RuntimeError(f"Initramfs rescue invariant verification failed ({context}): unterminated backtick command substitution in rescue()")
        if prev_bs_cont or prev_list_cont:
            raise RuntimeError(f"Initramfs rescue invariant verification failed ({context}): unterminated command continuation in rescue()")
        if cur_logical.strip():
            full_line = cur_logical.strip()
            pending_heredocs.extend(_collect_line_heredocs(full_line))
            exec_lines.append(full_line)
        if pending_heredocs:
            raise RuntimeError(f"Initramfs rescue invariant verification failed ({context}): unterminated here-document in rescue()")
        return exec_lines

    def _verify_init_rescue_invariant(txt: str, *, context: str) -> None:
        if "seek=12288" in txt:
            raise RuntimeError(f"Initramfs rescue invariant verification failed ({context}): forbidden seek=12288 write found")
        spans, _ = _extract_rescue_function_spans(txt, context=context)
        if not spans:
            raise RuntimeError(f"Initramfs rescue invariant verification failed ({context}): missing rescue() function body")
        if len(spans) > 1:
            raise RuntimeError(f"Initramfs rescue invariant verification failed ({context}): multiple rescue() definitions found")
        exec_lines = _parse_rescue_exec_lines(spans[0][0], context=context)
        r_tok = resolve_misc_line.strip()
        a_tok = rescue_anchor.strip()
        i_r = next((i for i, s in enumerate(exec_lines) if s == r_tok), None)
        i_a = next((i for i, s in enumerate(exec_lines) if s == a_tok), None)
        i_m = next((i for i, s in enumerate(exec_lines) if s.startswith('echo "MU300-PERSIST-BEGIN (initramfs-rescue')), None)
        i_log = next((i for i, s in enumerate(exec_lines) if _has_unquoted_rescue_log_redirect(s)), None)
        if i_r is None or i_a is None or i_m is None or i_log is None:
            raise RuntimeError(f"Initramfs rescue invariant verification failed ({context}): missing required rescue statements")
        if not (i_r < i_a < i_m < i_log):
            raise RuntimeError(f"Initramfs rescue invariant verification failed ({context}): invalid statement ordering")
        forbidden_cmds = {
            "return",
            "exit",
            "exec",
            "reboot",
            "poweroff",
            "halt",
            "if",
            "elif",
            "else",
            "fi",
            "case",
            "while",
            "until",
            "for",
            "break",
            "continue",
            "eval",
        }
        for s in exec_lines[: i_log + 1]:
            cmd_pairs = _extract_shell_commands(s)
            for w, sep in cmd_pairs:
                if w in forbidden_cmds:
                    raise RuntimeError(
                        f"Initramfs rescue invariant verification failed ({context}): forbidden early exit or conditional control flow before rescue log: {s!r}"
                    )
                if (w == "false" and sep == "&&") or (w == "true" and sep == "||"):
                    raise RuntimeError(
                        f"Initramfs rescue invariant verification failed ({context}): forbidden unreachable guard or helper override in rescue(): {s!r}"
                    )
            u = _strip_shell_quotes_only(s)
            if re.search(r"[A-Za-z0-9_]+\s*\(\s*\)", u):
                raise RuntimeError(
                    f"Initramfs rescue invariant verification failed ({context}): forbidden unreachable guard or helper override in rescue(): {s!r}"
                )
        for s in exec_lines:
            if any(w == "dd" for w, _ in _extract_shell_commands(s)):
                raise RuntimeError(f"Initramfs rescue invariant verification failed ({context}): forbidden dd command inside rescue()")

    if rescue_marker not in init_txt:
        try:
            pre_spans, pre_wrappers = _extract_rescue_function_spans(init_txt, context="pre-patch")
        except RuntimeError as exc:
            raise ValueError("Upstream OpenWrt initramfs /init missing expected rescue() restore_android anchor") from exc
        if len(pre_spans) != 1:
            raise ValueError("Upstream OpenWrt initramfs /init missing expected rescue() restore_android anchor")
        pre_body, body_s_ln, body_e_ln, body_mode = pre_spans[0]
        lead_hdr, tail_sfx = pre_wrappers[0]
        if body_mode != "block":
            raise ValueError("Upstream OpenWrt initramfs /init missing expected rescue() restore_android anchor")
        try:
            pre_exec_lines = _parse_rescue_exec_lines(pre_body, context="pre-patch")
        except RuntimeError as exc:
            raise ValueError("Upstream OpenWrt initramfs /init missing expected rescue() restore_android anchor") from exc
        if rescue_anchor.strip() not in pre_exec_lines or rescue_anchor not in pre_body:
            raise ValueError("Upstream OpenWrt initramfs /init missing expected rescue() restore_android anchor")
        diag_after_restore = "\n".join(
            (
                "    (",
                "        {",
                '            echo "MU300-PERSIST-BEGIN (initramfs-rescue reason=$*)"',
                "            cat /run/stages 2>/dev/null",
                '            echo "--- by-name"',
                "            ls -la /dev/block/by-name 2>/dev/null",
                '            echo "--- block"',
                "            ls -la /sys/class/block 2>/dev/null",
                '            echo "--- dmesg"',
                "            dmesg 2>/dev/null | tail -c 262144",
                '            echo "MU300-PERSIST-END"',
                "        } > /run/mu300-rescue.txt 2>&1 || true",
                "    ) 2>/dev/null || true",
            )
        ) + "\n"
        prefix_line = "" if resolve_misc_line.strip() in pre_exec_lines else resolve_misc_line
        body_new = pre_body.replace(rescue_anchor, prefix_line + rescue_anchor + diag_after_restore, 1)
        raw_init_lines = init_txt.splitlines()
        trailing_nl = "\n" if init_txt.endswith("\n") else ""
        spliced_lines = body_new.splitlines()
        if lead_hdr:
            if spliced_lines:
                spliced_lines[0] = lead_hdr + spliced_lines[0]
            else:
                spliced_lines = [lead_hdr]
        if tail_sfx:
            if spliced_lines:
                spliced_lines[-1] = spliced_lines[-1] + tail_sfx
            else:
                spliced_lines = [tail_sfx]
        new_lines = [*raw_init_lines[:body_s_ln], *spliced_lines, *raw_init_lines[body_e_ln:]]
        new_init_txt = "\n".join(new_lines) + trailing_nl
        _verify_init_rescue_invariant(new_init_txt, context="patched-init")
        by_name["init"]["data"] = new_init_txt.encode("utf-8")
    else:
        _verify_init_rescue_invariant(init_txt, context="pre-marked-init")
        by_name["init"]["data"] = init_txt.encode("utf-8")

    retargeting_slot_a = android_slot == "b" and openwrt_slot == "a"
    if retargeting_slot_a:
        if "etc/mu300-android-slot" not in by_name:
            raise ValueError("Upstream OpenWrt initramfs missing etc/mu300-android-slot; cannot safely retarget for slot _a")

        android_bcab: bytes | None = None
        if stock_android_bcab is not None and len(stock_android_bcab) == 32:
            try:
                parsed_stock = parse_boot_control(b"\x00" * MISC_BC_OFFSET + stock_android_bcab)
                if parsed_stock.get("suffix") == "_b" and (parsed_stock.get("slots", {}).get("b") or {}).get("successful"):
                    android_bcab = stock_android_bcab
            except Exception:
                android_bcab = None
        if android_bcab is None:
            android_bcab = build_slot_bcab_block("b", trial=False)
        # Derive slot _a trial block directly from stock Android _b BCAB so header/verity/reserved bytes stay aligned.
        linux_trial_bcab = build_trial_bcab(android_bcab, "a", tries=2)

        by_name["etc/mu300-android-slot"]["data"] = b"b\n"
        by_name["etc/misc-bc-slot-b.bin"] = {"name": "etc/misc-bc-slot-b.bin", "mode": 0o100644, "data": android_bcab}
        by_name["etc/misc-bc-slot-a-trial.bin"] = {"name": "etc/misc-bc-slot-a-trial.bin", "mode": 0o100644, "data": linux_trial_bcab}

    reordered: list[dict[str, Any]] = []
    seen: set[str] = set()
    for orig in entries:
        nm = orig["name"]
        reordered.append(by_name[nm])
        seen.add(nm)
    if retargeting_slot_a:
        for extra in ("etc/misc-bc-slot-b.bin", "etc/misc-bc-slot-a-trial.bin"):
            if extra not in seen:
                reordered.append(by_name[extra])

    rebuilt = encode_lz4_legacy_stored(encode_newc_cpio(reordered))
    # Roundtrip verify rescue invariant & critical slot entries across BOTH layouts.
    chk = {e["name"]: e["data"] for e in parse_newc_cpio(decompress_lz4_legacy(rebuilt))}
    chk_init = chk.get("init", b"").decode("utf-8", errors="strict")
    _verify_init_rescue_invariant(chk_init, context="roundtrip")
    if retargeting_slot_a:
        if chk.get("etc/mu300-android-slot") != b"b\n":
            raise RuntimeError("Initramfs retarget verification failed: etc/mu300-android-slot != 'b'")
        if parse_boot_control(b"\x00" * MISC_BC_OFFSET + chk["etc/misc-bc-slot-b.bin"])["suffix"] != "_b":
            raise RuntimeError("Initramfs retarget verification failed: etc/misc-bc-slot-b.bin suffix != '_b'")
        if parse_boot_control(b"\x00" * MISC_BC_OFFSET + chk["etc/misc-bc-slot-a-trial.bin"])["suffix"] != "_a":
            raise RuntimeError("Initramfs retarget verification failed: etc/misc-bc-slot-a-trial.bin suffix != '_a'")
    elif "etc/mu300-android-slot" in chk and chk["etc/mu300-android-slot"] != b"a\n":
        raise RuntimeError("Initramfs factory-layout verification failed: etc/mu300-android-slot mutated")
    return rebuilt


def build_magisk_init_boot_pure_python(
    *,
    stock_init_boot: bytes,
    magisk_apk_path: Path,
    adb_key_line: str,
    known_good_b_bcab: bytes | None,
    usb_mode: str,
    enable_return_b_timer: bool,
    env_dir: Path,
    rollback_token: str | None = None,
    android_slot: str = "a",
) -> tuple[bytes, dict[str, Any]]:
    """Patch stock Android init_boot (slot _a or _b) with Magisk 28103 overlay cleanly using stdlib Python + AVB0 preservation."""
    if android_slot not in ("a", "b"):
        raise ValueError(f"Invalid android_slot {android_slot!r}")
    if not re.fullmatch(r"[A-Za-z0-9_,.-]{1,64}", str(usb_mode or "")):
        raise ValueError(f"Unsafe or invalid usb_mode for boot script injection: {usb_mode!r}")
    effective_token = (
        (rollback_token if rollback_token is not None else secrets.token_hex(16))
        if enable_return_b_timer
        else ""
    )
    if effective_token and not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", str(effective_token)):
        raise ValueError(f"Unsafe or invalid rollback_token for boot script injection: {effective_token!r}")
    android_slot_suffix = f"_{android_slot}"
    page = 4096
    k_sz = struct.unpack_from("<I", stock_init_boot, 8)[0]
    r_sz = struct.unpack_from("<I", stock_init_boot, 12)[0]
    r_off = page + ((k_sz + page - 1) // page) * page
    stock_cpio_raw = decompress_lz4_legacy(stock_init_boot[r_off : r_off + r_sz])
    stock_entries = parse_newc_cpio(stock_cpio_raw)
    dedup = {e["name"]: dict(e) for e in stock_entries}
    if ".backup/init.xz" in dedup:
        stock_init_bytes = lzma.decompress(dedup[".backup/init.xz"]["data"])
    else:
        stock_init_bytes = dedup["init"]["data"]
    stock_sha1 = hashlib.sha1(stock_init_boot).hexdigest()
    if ".backup/.magisk" in dedup:
        mag_txt = dedup[".backup/.magisk"]["data"].decode("utf-8", errors="replace")
        m_sha = re.search(r"^SHA1=([0-9a-fA-F]{40})$", mag_txt, flags=re.M)
        if m_sha:
            stock_sha1 = m_sha.group(1).lower()
    strip_names: set[str] = set()
    if ".backup/.rmlist" in dedup:
        for raw_nm in dedup[".backup/.rmlist"]["data"].split(b"\x00"):
            nm = raw_nm.decode("utf-8", errors="replace").strip("/")
            if nm:
                strip_names.add(nm)
    for k in list(dedup):
        if (
            k in strip_names
            or k == ".backup"
            or k.startswith(".backup/")
            or k == "overlay.d"
            or k.startswith("overlay.d/")
        ):
            del dedup[k]

    env_dir.mkdir(parents=True, exist_ok=True)
    env_files = []
    with zipfile.ZipFile(magisk_apk_path) as apk:
        for dst_name, (arc_name, mode) in MAGISK_ENV_SOURCES.items():
            raw = apk.read(arc_name)
            (env_dir / dst_name).write_bytes(raw)
            env_files.append({"name": dst_name, "mode": mode, "bytes": len(raw), "sha256": sha256_bytes(raw)})
        magiskinit = apk.read("lib/arm64-v8a/libmagiskinit.so")
        magisk_bin = apk.read("lib/arm64-v8a/libmagisk.so")
        init_ld = apk.read("lib/arm64-v8a/libinit-ld.so")
        stub = apk.read("assets/stub.apk")
    write_json(env_dir / "manifest.json", {"magisk_version": "1e3edb88 (28103)", "files": env_files})

    scripts_dir = ASSETS_DIR / "android-scripts"
    rc_bytes = _render_template(scripts_dir / "overlay-root.rc", {})
    onboot_bytes = _render_template(
        scripts_dir / "overlay-onboot.sh.tpl",
        {"__USB_MODE__": usb_mode, "__ANDROID_SLOT_SUFFIX__": android_slot_suffix},
    )
    return_b_bytes = _render_template(
        scripts_dir / "overlay-return-b.sh.tpl",
        {
            "__ENABLE_RETURN_B_TIMER__": "1" if enable_return_b_timer else "0",
            "__ROLLBACK_TOKEN__": effective_token,
            "__ANDROID_SLOT_SUFFIX__": android_slot_suffix,
        },
    )

    new_items = [
        {"name": "overlay.d", "mode": 0o040750, "data": b""},
        {"name": "overlay.d/f50pro-root.rc", "mode": 0o100644, "data": rc_bytes},
        {"name": "overlay.d/sbin", "mode": 0o040750, "data": b""},
        {"name": "overlay.d/sbin/f50pro-adb-authorized-key.pub", "mode": 0o100644, "data": (adb_key_line + "\n").encode("utf-8")},
        {"name": "overlay.d/sbin/f50pro-root-onboot.sh", "mode": 0o100755, "data": onboot_bytes},
        {"name": "overlay.d/sbin/f50pro-test-return-b.sh", "mode": 0o100755, "data": return_b_bytes},
        {"name": "overlay.d/sbin/init-ld.xz", "mode": 0o100644, "data": xz_compress_crc32(init_ld)},
        {"name": "overlay.d/sbin/magisk.xz", "mode": 0o100644, "data": xz_compress_crc32(magisk_bin)},
        {"name": "overlay.d/sbin/stub.xz", "mode": 0o100644, "data": xz_compress_crc32(stub)},
    ]
    if known_good_b_bcab is not None:
        new_items.insert(
            4,
            {"name": "overlay.d/sbin/f50pro-known-good-b-bcab.bin", "mode": 0o100644, "data": known_good_b_bcab},
        )

    rmlist = b"\x00".join(item["name"].encode("utf-8") for item in new_items) + b"\x00"
    cfg = (
        "KEEPVERITY=true\nKEEPFORCEENCRYPT=true\nRECOVERYMODE=false\n"
        f"PREINITDEVICE=metadata\nSHA1={stock_sha1}\n"
    ).encode("utf-8")

    merged = list(dedup.values())
    for item in merged:
        if item["name"] == "init":
            item["mode"] = 0o100750
            item["data"] = magiskinit
    merged.extend(new_items)
    merged.extend([
        {"name": ".backup", "mode": 0o040000, "data": b""},
        {"name": ".backup/.magisk", "mode": 0o100000, "data": cfg},
        {"name": ".backup/.rmlist", "mode": 0o100000, "data": rmlist},
        {"name": ".backup/init.xz", "mode": 0o100750, "data": xz_compress_crc32(stock_init_bytes)},
    ])

    cpio_bytes = encode_newc_cpio(merged)
    lz4_bytes = encode_lz4_legacy_stored(cpio_bytes)
    candidate, meta = repack_boot_v4_with_avb(stock_init_boot, ramdisk=lz4_bytes)
    # Roundtrip sanity check of footer & CPIO
    parse_avb_footer(candidate)
    meta["entry_count"] = len(merged)
    meta["rollback_token"] = effective_token
    return candidate, meta


def _op(
    part: str,
    file_path: Path,
    method: str = "w",
    offset: int = 0,
    *,
    backup_dir: Path | None = None,
) -> dict[str, Any]:
    if part in FORBIDDEN_PARTITIONS:
        raise ValueError(f"Refusing to add forbidden partition to plan: {part}")
    sz = file_path.stat().st_size
    item: dict[str, Any] = {
        "op": method,
        "partition": part,
        "file": str(file_path),
        "size_bytes": sz,
        "sha256": sha256_file(file_path),
    }
    if offset:
        item["offset"] = offset
    if backup_dir is not None:
        bak_part = backup_dir / part
        if bak_part.is_file():
            bak_sz = bak_part.stat().st_size
            if method == "wof" and bak_sz >= offset + sz:
                with bak_part.open("rb") as fh:
                    fh.seek(offset)
                    item["expected_before_size_bytes"] = sz
                    item["expected_before_sha256"] = sha256_bytes(fh.read(sz))
            elif method in ("w", "w_force") and bak_sz > 0:
                before_len = min(bak_sz, sz)
                with bak_part.open("rb") as fh:
                    item["expected_before_size_bytes"] = before_len
                    item["expected_before_sha256"] = sha256_bytes(fh.read(before_len))
    return item


def verify_magisk_runtime(plan: dict[str, Any]) -> tuple[Path, dict[str, Any]]:
    """Check the exact runtime staged by the approved plan before any device writes."""
    runtime = plan.get("magisk_runtime") or {}
    manifest_path = Path(runtime.get("manifest") or "")
    if not manifest_path.is_file() or sha256_file(manifest_path) != runtime.get("sha256"):
        raise ValueError("Magisk runtime manifest is missing or differs from the approved plan; rebuild the plan")
    manifest = read_json(manifest_path)
    entries = {item["name"]: item for item in manifest["files"]}
    if set(entries) != set(MAGISK_ENV_SOURCES) or len(entries) != len(manifest["files"]):
        raise ValueError("Magisk runtime manifest has an unexpected file set")
    for name, (_, mode) in MAGISK_ENV_SOURCES.items():
        item = entries[name]
        local = manifest_path.parent / name
        if item["mode"] != mode or not local.is_file() or local.stat().st_size != item["bytes"] or sha256_file(local) != item["sha256"]:
            raise ValueError(f"Magisk runtime artifact failed verification: {name}")
    return manifest_path, entries


def build_profile(
    *,
    backup_dir: Path,
    profile_id: str,
    out_dir: Path,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    adb_pubkey_path: Path | None = None,
    usb_mode: str | None = None,
    board_id: str | None = None,
    usb_topology: dict[str, Any] | None = None,
    rollback_token: str | None = None,
    android_slot: str = "auto",
) -> dict[str, Any]:
    """Assemble offline images and strict target-bound flash_plan.json for the selected profile (symmetric A/B aware)."""
    if profile_id not in PROFILES:
        raise ValueError(f"Unknown profile {profile_id!r}; expected one of {list(PROFILES)}")
    profile = PROFILES[profile_id]
    hw = inspect_backup_dir(
        backup_dir,
        out_dir / "hardware_facts.json",
        board_id=board_id,
        usb_topology=usb_topology,
    )
    non_fresh = hw.get("non_fresh_state") or {}
    if non_fresh.get("unexpected_opposite_slot_active"):
        raise ValueError(
            "Backup misc BCAB selects opposite slot without positive OpenWrt image evidence; refusing ambiguous slot state."
        )
    if not profile["openwrt"] and non_fresh.get("openwrt_active_in_misc"):
        raise ValueError(
            "Target device is currently booted/active in OpenWrt according to backup misc BCAB; "
            "Profile '1-android-ufi' only supports Android-active devices and cannot safely overwrite or retire active OpenWrt."
        )

    detected_android_slot = str(hw["android_slot"])
    if android_slot == "auto":
        effective_android_slot = detected_android_slot
    elif android_slot in ("a", "b"):
        if android_slot != detected_android_slot:
            raise ValueError(
                f"Refusing to override android_slot={android_slot!r} against live backup misc active slot "
                f"'_{detected_android_slot}' (would risk overwriting the currently running Android OS slot)."
            )
        effective_android_slot = android_slot
    else:
        raise ValueError(f"Invalid android_slot {android_slot!r}; expected 'auto', 'a', or 'b'")
    effective_openwrt_slot = opposite_slot(effective_android_slot)

    # Never target an Android slot whose super (liblp) system/vendor logical partitions are empty (0 extents):
    # it cannot mount system/vendor and boot-loops forever (endless USB re-enumeration).
    super_slots = hw.get("super_slots") or {}
    if super_slots.get("lp_parsed") and not (super_slots.get("slots") or {}).get(effective_android_slot, {}).get("bootable"):
        s = effective_android_slot
        slot_meta = (super_slots.get("slots") or {}).get(s) or {}
        bootable_slots = list(super_slots.get("bootable_slots") or [])
        raise ValueError(
            f"Refusing build: super dynamic partition (liblp) has an empty target Android slot _{s}: "
            f"system_{s}={int(slot_meta.get('system_bytes') or 0)} B, vendor_{s}={int(slot_meta.get('vendor_bytes') or 0)} B "
            f"(super_bootable_slots={bootable_slots}). Flashing would make Android fail to mount system/vendor at boot "
            f"and reboot endlessly (USB bouncing). "
            f"拒绝构建：super 动态分区在目标安卓 _{s} 槽缺失 system_{s} / vendor_{s}（0 字节，"
            f"可用的 super 槽位：{bootable_slots or '无'}），继续刷机必然导致安卓开机挂载失败并无限重启（疯狂跳 USB）。"
        )

    stage3 = out_dir / "stage3"
    stage3.mkdir(parents=True, exist_ok=True)
    ops: list[dict[str, Any]] = []
    android_stage: dict[str, Any] | None = None

    gpt_caps: dict[str, int] = {}
    xml_path = backup_dir / "partition_list.xml"
    if xml_path.is_file():
        from brom_backup import parse_partition_xml

        gpt_caps = parse_partition_xml(xml_path)

    sml_src_part = f"sml_{effective_android_slot}"
    tos_src_part = f"trustos_{effective_android_slot}"
    tos_ow_part = f"trustos_{effective_openwrt_slot}"
    boot_src_part = f"boot_{effective_android_slot}"
    boot_ow_part = f"boot_{effective_openwrt_slot}"
    vb_src_part = f"vendor_boot_{effective_android_slot}"
    vb_ow_part = f"vendor_boot_{effective_openwrt_slot}"
    ib_src_part = f"init_boot_{effective_android_slot}"
    ib_ow_part = f"init_boot_{effective_openwrt_slot}"

    sml_src = (backup_dir / sml_src_part).read_bytes()
    tos_src = (backup_dir / tos_src_part).read_bytes()
    # Use real GPT partition capacity rather than spd_dump's potentially trimmed dump size (e.g. post-OTA).
    tos_ow_cap = gpt_caps.get(tos_ow_part) or (backup_dir / tos_ow_part).stat().st_size
    tos_and_cap = gpt_caps.get(tos_src_part) or (backup_dir / tos_src_part).stat().st_size
    if profile["openwrt"] and profile["android_root"]:
        tos_cap = min(tos_ow_cap, tos_and_cap)
    elif profile["android_root"]:
        tos_cap = tos_and_cap
    else:
        tos_cap = tos_ow_cap
    tos_noavb = derive_own_trustos_noavb(
        sml_src, tos_src, hw["trustos_active"]["patch_code_offset"], pad_to_size=tos_cap
    )
    tos_path = stage3 / "trustos_noavb.img"
    tos_path.write_bytes(tos_noavb)

    misc_live = (backup_dir / "misc").read_bytes()[MISC_BC_OFFSET : MISC_BC_OFFSET + 32]
    misc_live_info = parse_boot_control(b"\x00" * MISC_BC_OFFSET + misc_live)
    canonical_and_bcab = build_slot_bcab_block(effective_android_slot, trial=False)
    and_slot_bootable = bool(
        misc_live_info["slots"][effective_android_slot]["successful"]
        or misc_live_info["slots"][effective_android_slot]["tries_remaining"]
    )
    rollback_bcab = derive_expected_rollback_bcab(misc_live, effective_android_slot)
    trial_base = (
        misc_live
        if (misc_live_info.get("suffix") in (f"_{effective_android_slot}", f"_{effective_openwrt_slot}") and and_slot_bootable)
        else canonical_and_bcab
    )

    def _assert_pack_dir_safe(pack_dir: Path) -> None:
        if is_link_or_reparse(pack_dir):
            raise ValueError(f"Refusing symlink/reparse tool pack directory: {pack_dir}")
        vman_p = pack_dir / ".verified.manifest.json"
        if is_link_or_reparse(vman_p):
            raise ValueError(f"Refusing symlink/reparse verified manifest: {vman_p}")
        if vman_p.is_file():
            vman = json.loads(vman_p.read_text(encoding="utf-8"))
            files_map = vman.get("files") if isinstance(vman, dict) else None
            if not isinstance(files_map, dict) or not files_map:
                raise ValueError(f"Invalid verified pack manifest: {vman_p}")
            for rel_name, fmeta in files_map.items():
                fp = pack_dir / str(rel_name)
                if not fp.is_file() or is_link_or_reparse(fp):
                    raise FileNotFoundError(f"Missing verified pack asset: {fp}")
                exp_sha = str((fmeta or {}).get("sha256") or "").lower()
                if not exp_sha or sha256_file(fp) != exp_sha:
                    raise ValueError(f"Verified pack asset SHA-256 mismatch: {fp}")

    rollback_path: Path | None = None
    initramfs_retargeted = False
    opp_coproc = hw.get("slot_opposite_coprocessor_populated") or {}
    agdsp_ow_part = f"l_agdsp_{effective_openwrt_slot}"
    l_agdsp_zeroed_for_openwrt = False
    if profile["openwrt"]:
        owrt_pack = tools_dir / "openwrt-base"
        _assert_pack_dir_safe(owrt_pack)
        k_path = owrt_pack / "Image-6.12.94-u30pro-p1.wrapped"
        ram_path = owrt_pack / "initramfs-f50pro-generic.cpio.lz4"
        rootfs_path = owrt_pack / "openwrt-f50pro-25.12.6-base-rootfs.ext4"
        for req in (k_path, ram_path, rootfs_path):
            if is_link_or_reparse(req) or not req.is_file():
                raise FileNotFoundError(f"Missing or unsafe OpenWrt base asset: {req}. Run fetch_assets.py first.")

        for src_p, dst_p in bsp_sync_pairs(effective_android_slot, effective_openwrt_slot):
            sf = backup_dir / src_p
            df = backup_dir / dst_p
            if not sf.is_file() or not df.is_file():
                raise FileNotFoundError(f"Missing BSP pair {src_p} -> {dst_p} in backup")
            dst_cap = gpt_caps.get(dst_p) or df.stat().st_size
            if sf.stat().st_size == 0 or sf.stat().st_size > dst_cap:
                raise ValueError(
                    f"Source {src_p} ({sf.stat().st_size} B) exceeds target {dst_p} capacity ({dst_cap} B)"
                )
            ops.append(_op(dst_p, sf, backup_dir=backup_dir))

        ops.append(_op(tos_ow_part, tos_path, backup_dir=backup_dir))

        agdsp_bak = backup_dir / agdsp_ow_part
        if opp_coproc.get(agdsp_ow_part) is True and agdsp_bak.is_file():
            agdsp_cap = gpt_caps.get(agdsp_ow_part) or agdsp_bak.stat().st_size
            if agdsp_cap <= 0:
                raise ValueError(f"Invalid GPT capacity for {agdsp_ow_part}: {agdsp_cap}")
            agdsp_zero_path = stage3 / f"{agdsp_ow_part}.zero.img"
            chunk = b"\x00" * (1 << 20)
            rem = agdsp_cap
            with agdsp_zero_path.open("wb") as fh:
                while rem > 0:
                    take = min(rem, len(chunk))
                    fh.write(chunk if take == len(chunk) else chunk[:take])
                    rem -= take
            ops.append(_op(agdsp_ow_part, agdsp_zero_path, backup_dir=backup_dir))
            l_agdsp_zeroed_for_openwrt = True

        ram_bytes = retarget_openwrt_initramfs_for_slots(
            ram_path.read_bytes(),
            android_slot=effective_android_slot,
            openwrt_slot=effective_openwrt_slot,
            stock_android_bcab=rollback_bcab,
        )
        initramfs_retargeted = effective_openwrt_slot == "a"
        if initramfs_retargeted:
            (stage3 / "initramfs-retargeted-slot-a.cpio.lz4").write_bytes(ram_bytes)

        boot_tpl = bytearray((backup_dir / boot_src_part).read_bytes())
        if len(boot_tpl) < 4096:
            raise ValueError(f"Stock {boot_src_part} smaller than v4 header page")
        boot_tpl[44:1580] = b"loglevel=5\x00".ljust(1536, b"\x00")
        struct.pack_into("<I", boot_tpl, 1580, 0)
        boot_ow, _ = repack_boot_v4_with_avb(
            bytes(boot_tpl),
            kernel=k_path.read_bytes(),
            ramdisk=ram_bytes,
        )
        boot_ow_path = stage3 / f"{boot_ow_part}.6.12.94.img"
        boot_ow_path.write_bytes(boot_ow)
        ops.append(_op(boot_ow_part, boot_ow_path, backup_dir=backup_dir))

        vb_ow, _ = repack_vendor_boot_v4(
            (backup_dir / vb_src_part).read_bytes(),
            F50PRO_VENDOR_BOOT_EXTRA_ARGS,
            expected_dtb_sha256=hw["vendor_boot_active"]["dtb_sha256"],
            ramdisk=ram_bytes,
        )
        vb_ow_path = stage3 / f"{vb_ow_part}.6.12.94.img"
        vb_ow_path.write_bytes(vb_ow)
        ops.append(_op(vb_ow_part, vb_ow_path, backup_dir=backup_dir))

        ops.append(_op("fulldumpdb", rootfs_path, backup_dir=backup_dir))

        empty_ram = encode_lz4_legacy_stored(encode_newc_cpio([]))
        ib_tpl = bytearray((backup_dir / ib_src_part).read_bytes())
        if len(ib_tpl) < 4096:
            raise ValueError(f"Stock {ib_src_part} smaller than v4 header page")
        struct.pack_into("<I", ib_tpl, 1580, 0)
        ib_ow, _ = repack_boot_v4_with_avb(bytes(ib_tpl), ramdisk=empty_ram)
        ib_ow_path = stage3 / f"{ib_ow_part}.img"
        ib_ow_path.write_bytes(ib_ow)
        ops.append(_op(ib_ow_part, ib_ow_path, method="w_force", backup_dir=backup_dir))

        trial_ow = build_trial_bcab(trial_base, effective_openwrt_slot, tries=3)
        trial_ow_path = stage3 / f"misc_trial_{effective_openwrt_slot}.bin"
        trial_ow_path.write_bytes(trial_ow)
        rollback_path = stage3 / f"misc_rollback_{effective_android_slot}.bin"
        rollback_path.write_bytes(rollback_bcab)
        ops.append(_op("misc", trial_ow_path, method="wof", offset=MISC_BC_OFFSET, backup_dir=backup_dir))

    if profile["android_root"]:
        apk_pack = tools_dir / "android-pkgs"
        _assert_pack_dir_safe(apk_pack)
        apk_path = apk_pack / "Magisk-canary-28103.apk"
        if is_link_or_reparse(apk_path) or not apk_path.is_file():
            raise FileNotFoundError(f"Missing or unsafe {apk_path}; run fetch_assets.py first.")
        if adb_pubkey_path is None:
            adb_pubkey_path = Path.home() / ".android" / "adbkey.pub"
        key_line, key_sha = validate_adb_pubkey(adb_pubkey_path)
        chosen_usb = usb_mode or profile["default_usb_mode"] or "charging,adb"

        # Compute expected good OpenWrt BCAB block if OpenWrt is part of this profile
        known_ow_bcab: bytes | None = None
        if profile["openwrt"]:
            known_ow_bcab = build_trial_bcab(trial_base, effective_openwrt_slot, tries=6)
            known_ow_path = stage3 / f"known-good-{effective_openwrt_slot}-bcab.bin"
            known_ow_path.write_bytes(known_ow_bcab)
            if effective_openwrt_slot != "b":
                # Keep compatibility path alongside slot-named file for downstream tooling
                (stage3 / "known-good-openwrt-bcab.bin").write_bytes(known_ow_bcab)

        # Reuse existing rollback_token ONLY when retrying an unfinished deployment (same out_dir + profile +
        # backup manifest + usb_mode + adb_pubkey, AND token was NOT already disarmed on the device) so
        # interrupted runs resume idempotently without ever letting an old completion marker suppress rollback.
        effective_rollback_token = rollback_token
        sums_p_chk = backup_dir / "SHA256SUMS.txt"
        cur_sums_sha = sha256_file(sums_p_chk) if sums_p_chk.is_file() else None
        prev_plan_p = out_dir / "flash_plan.json"
        disarmed_p = out_dir / ".rollback_token_disarmed"
        disarmed_tokens = (
            {ln.strip() for ln in disarmed_p.read_text(encoding="utf-8").splitlines() if ln.strip()}
            if disarmed_p.is_file()
            else set()
        )
        prev_android_done = (out_dir / "android_provision_report.json").is_file()
        if (
            effective_rollback_token is None
            and profile["openwrt"]
            and cur_sums_sha
            and prev_plan_p.is_file()
            and not prev_android_done
        ):
            try:
                prev_plan = read_json(prev_plan_p)
                prev_stage = prev_plan.get("android_a_stage") if isinstance(prev_plan, dict) else None
                prev_tok = str(prev_stage.get("rollback_token") or "") if isinstance(prev_stage, dict) else ""
                if (
                    isinstance(prev_plan, dict)
                    and prev_plan.get("profile") == profile_id
                    and prev_plan.get("android_slot", "a") == effective_android_slot
                    and prev_plan.get("backup_sha256sums_sha256") == cur_sums_sha
                    and isinstance(prev_stage, dict)
                    and prev_stage.get("usb_mode") == chosen_usb
                    and prev_stage.get("adb_pubkey_sha256") == key_sha
                    and prev_tok
                    and prev_tok not in disarmed_tokens
                ):
                    effective_rollback_token = prev_tok
            except Exception:
                pass

        magisk_dir = stage3 / ("magisk-a" if effective_android_slot == "a" else f"magisk-{effective_android_slot}")
        cand_ib, ib_meta = build_magisk_init_boot_pure_python(
            stock_init_boot=(backup_dir / ib_src_part).read_bytes(),
            magisk_apk_path=apk_path,
            adb_key_line=key_line,
            known_good_b_bcab=known_ow_bcab,
            usb_mode=chosen_usb,
            enable_return_b_timer=bool(profile["openwrt"]),
            env_dir=magisk_dir / "magisk-env",
            rollback_token=effective_rollback_token,
            android_slot=effective_android_slot,
        )
        ib_and_path = magisk_dir / f"{ib_src_part}.magisk-28103.img"
        ib_and_path.write_bytes(cand_ib)

        if profile_id == "1-android-ufi":
            # Profile 1 touches ONLY the active stock Android slot directly via BROM spd_dump
            ops.append(_op(tos_src_part, tos_path, backup_dir=backup_dir))
            ops.append(_op(ib_src_part, ib_and_path, backup_dir=backup_dir))
        else:
            # Profile 3 boots OpenWrt first via BROM, then safely writes active Android slot from OpenWrt root
            android_stage = {
                "apply_from_openwrt": True,
                "android_slot": effective_android_slot,
                "openwrt_slot": effective_openwrt_slot,
                "trustos_part": tos_src_part,
                "init_boot_part": ib_src_part,
                "magisk_env_dir": str(magisk_dir / "magisk-env"),
                "usb_mode": chosen_usb,
                "adb_pubkey_sha256": key_sha,
                "rollback_token": ib_meta.get("rollback_token", ""),
                tos_src_part: {
                    "file": str(tos_path),
                    "size_bytes": len(tos_noavb),
                    "sha256": sha256_bytes(tos_noavb),
                    "expected_stock_first_bytes": (backup_dir / tos_src_part).stat().st_size,
                    "expected_stock_sha256": sha256_file(backup_dir / tos_src_part),
                },
                ib_src_part: {
                    "file": str(ib_and_path),
                    "size_bytes": len(cand_ib),
                    "sha256": sha256_bytes(cand_ib),
                    "expected_stock_sha256": sha256_file(backup_dir / ib_src_part),
                    "meta": ib_meta,
                },
            }

    sums_path = backup_dir / "SHA256SUMS.txt"
    touches_a = profile["android_root"] if effective_android_slot == "a" else profile["openwrt"]
    touches_b = profile["openwrt"] if effective_android_slot == "a" else profile["android_root"]
    magisk_runtime = None
    if profile["android_root"]:
        runtime_manifest = magisk_dir / "magisk-env" / "manifest.json"
        magisk_runtime = {
            "manifest": str(runtime_manifest),
            "sha256": sha256_file(runtime_manifest),
            "usb_mode": chosen_usb,
            "adb_pubkey_sha256": key_sha,
            "rollback_token": ib_meta.get("rollback_token", ""),
        }
    populated_coproc_names = sorted(k for k, v in opp_coproc.items() if v)
    other_coproc = [k for k in populated_coproc_names if k != agdsp_ow_part or not l_agdsp_zeroed_for_openwrt]
    if effective_android_slot == "a":
        slot_note = "Standard Android _a / OpenWrt _b layout."
        if l_agdsp_zeroed_for_openwrt:
            slot_note += (
                f" Post-OTA populated {agdsp_ow_part} is scheduled for full zero-wipe "
                "to prevent UEFI from pre-booting Android Audio DSP into OpenWrt."
            )
        if other_coproc and profile["openwrt"]:
            slot_note += (
                f" Remaining opposite-slot co-processor/modem partitions "
                f"({', '.join(other_coproc)}) are left untouched by safety policy."
            )
    else:
        slot_note = (
            "Symmetric post-OTA Android _b / OpenWrt _a layout (BSP B->A + retargeted initramfs); "
            "live-hardware verified on B28 (board_id=6)."
        )
        if l_agdsp_zeroed_for_openwrt:
            slot_note += (
                f" Populated {agdsp_ow_part} is scheduled for full zero-wipe "
                "to prevent UEFI from pre-booting Android Audio DSP into OpenWrt."
            )
        if other_coproc:
            slot_note += (
                f" Remaining opposite-slot co-processor/modem partitions "
                f"({', '.join(other_coproc)}) are left untouched by safety policy."
            )
    plan = {
        "plan_version": 3,
        "profile": profile_id,
        "profile_name": profile["name"],
        "android_slot": effective_android_slot,
        "openwrt_slot": effective_openwrt_slot,
        "expected_live_misc_suffix": str(hw.get("active_slot_from_misc") or f"_{effective_android_slot}"),
        "non_fresh_detected": hw.get("non_fresh_state"),
        "super_slots_summary": {
            "lp_parsed": bool(super_slots.get("lp_parsed")),
            "bootable_slots": list(super_slots.get("bootable_slots") or []),
            "slots": {
                s: {
                    "system_bytes": int((meta or {}).get("system_bytes") or 0),
                    "vendor_bytes": int((meta or {}).get("vendor_bytes") or 0),
                    "bootable": bool((meta or {}).get("bootable")),
                }
                for s, meta in sorted((super_slots.get("slots") or {}).items())
            },
        },
        "initramfs_retargeted_for_slot_a": initramfs_retargeted,
        "l_agdsp_zeroed_for_openwrt": l_agdsp_zeroed_for_openwrt,
        "slot_opposite_coprocessor_populated": opp_coproc,
        "slot_layout_verification_note": slot_note,
        "backup_dir": str(backup_dir),
        "backup_sha256sums_sha256": sha256_file(sums_path) if sums_path.is_file() else None,
        "out_dir": str(out_dir),
        "rollback_file": str(rollback_path) if rollback_path is not None else None,
        "device_identity": hw["device_identity"],
        "allowed_operations_policy": allowed_brom_ops_for_slots(
            profile_id,
            android_slot=effective_android_slot,
            openwrt_slot=effective_openwrt_slot,
        ),
        "touches_android_slot": bool(profile["android_root"]),
        "touches_openwrt_slot": bool(profile["openwrt"]),
        "touches_slot_a": bool(touches_a),
        "touches_slot_b": bool(touches_b),
        "operations": ops,
        "total_brom_write_bytes": sum(o["size_bytes"] for o in ops),
        "android_a_stage": android_stage,
        "magisk_runtime": magisk_runtime,
    }
    write_json(out_dir / "flash_plan.json", plan)
    return plan


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup-dir", type=Path, required=True)
    parser.add_argument("--profile", required=True, choices=list(PROFILES))
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    parser.add_argument("--adb-pubkey", type=Path)
    parser.add_argument("--usb-mode", help="Android USB mode override (e.g. charging,adb or rndis,serial_smd,diag,adb)")
    args = parser.parse_args()

    bdir = args.backup_dir if args.backup_dir.is_absolute() else (REPO_ROOT / args.backup_dir)
    odir = args.out_dir if args.out_dir.is_absolute() else (REPO_ROOT / args.out_dir)
    plan = build_profile(
        backup_dir=bdir,
        profile_id=args.profile,
        out_dir=odir,
        tools_dir=args.tools_dir,
        adb_pubkey_path=args.adb_pubkey,
        usb_mode=args.usb_mode,
    )
    print(f"Built profile {args.profile}: {len(plan['operations'])} BROM ops ({plan['total_brom_write_bytes'] / (1024*1024):.2f} MiB) -> {odir / 'flash_plan.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
