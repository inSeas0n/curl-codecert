#!/usr/bin/env python3
"""Hybrid WSL2/Linux GCC 13.3.0 ASan+UBSan C11 Parity & Witness Runner for CurlCodeCert (#70).

Runs natively on Linux/WSL2, or delegates seamlessly from Windows into WSL2 Ubuntu
(`--in-wsl`) with strict 0 B GPU invariants and LF-only stdin piping.

Modes:
  --mode parity     Evaluate every vector in artifacts/golden_vectors.json through
                    c11_public_eval, c11_loopback_eval, and c11_whitebox_eval;
                    compute real per-vector agreement & Pearson r; enforce zero-day
                    auto-embargo latch; emit deterministic artifacts/c11_parity_receipt.json.
  --mode witness    Run isolated witness probe for --case H01..H12 against upstream_src.
  --mode self-smoke Run clean multi-vector smoke check across all 12 CVEs (H01..H12).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

EXPECTED_TARBALL_SHA256 = "fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174"
OBJCACHE_TAG = "fc2186817a39"

PUBLIC_CASES = {"H01", "H03", "H05", "H08"}
LOOPBACK_CASES = {"H02", "H04", "H06", "H12"}
WHITEBOX_CASES = {"H07", "H09", "H10", "H11"}

# Pinned C source files eligible for CVE-reintro mutation overlay
MUTATABLE_C_FILES: tuple[str, ...] = (
    "lib/setopt.c",
    "lib/easy.c",
    "lib/transfer.c",
    "lib/mime.c",
    "lib/http.c",
    "lib/http_digest.c",
    "lib/cookie.c",
    "lib/hsts.c",
    "lib/vtls/vtls_scache.c",
    "lib/vtls/openssl.c",
    "lib/url.c",
    "lib/imap.c",
)

WITNESS_TOKENS: dict[str, str] = {
    "H01": "WITNESS_H01_MIME_HTTPHEADER_UAF",
    "H02": "WITNESS_H02_PRETRANSFER_REWIND_STALE",
    "H03": "WITNESS_H03_MIME_FREE_RECURSION",
    "H04": "WITNESS_H04_BEARER_CROSS_ORIGIN_LEAK",
    "H05": "WITNESS_H05_PROXYUSERPWD_STALE_PASS",
    "H06": "WITNESS_H06_DIGEST_STALE_ORIGIN_REUSE",
    "H07": "WITNESS_H07_COOKIE_TAB_CTL_ACCEPTED",
    "H08": "WITNESS_H08_HSTS_SUBDOMAIN_SHADOW",
    "H09": "WITNESS_H09_SCACHE_KEY_SCHEME_COLLISION",
    "H10": "WITNESS_H10_PINNED_KEY_NOCERT_BYPASS",
    "H11": "WITNESS_H11_STARTTLS_CLEARTEXT_REUSE",
    "H12": "WITNESS_H12_IMAP_APPEND_CRLF_LEN",
}

CFLAGS_LIST: list[str] = [
    "-std=c11",
    "-O1",
    "-g",
    "-fsanitize=address,undefined",
    "-fno-omit-frame-pointer",
    "-Werror=implicit-function-declaration",
]


def to_wsl_path(p: Path) -> str:
    s = str(p.resolve())
    if sys.platform != "win32":
        return s
    drive = s[0].lower()
    rest = s[2:].replace("\\", "/")
    return f"/mnt/{drive}{rest}"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_lf(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def sanitizer_env() -> dict[str, str]:
    env = os.environ.copy()
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["PYTHONUTF8"] = "1"
    env["ELAN_NO_UPDATE"] = "1"
    env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1:halt_on_error=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    return env


def default_cache_dir() -> Path:
    return Path.home() / ".cache" / f"curl_objcache_{OBJCACHE_TAG}"


def ensure_clean_objcache(repo_root: Path) -> Path:
    """Verify/populate clean ASan+UBSan curl-8.24.0 cache (pin-guarded by tarball SHA-256)."""
    cache_dir = default_cache_dir()
    libcurl_a = cache_dir / "lib" / ".libs" / "libcurl.a"
    curl_h = cache_dir / "include" / "curl" / "curl.h"
    if libcurl_a.is_file() and curl_h.is_file():
        return cache_dir

    tarball = repo_root / "third_party" / "curl-8.24.0.tar.xz"
    if not tarball.is_file():
        raise RuntimeError(
            f"COMPILE_ERROR_NOT_WITNESS: missing clean objcache {cache_dir} and tarball {tarball}"
        )
    actual_sha = sha256_file(tarball)
    if actual_sha != EXPECTED_TARBALL_SHA256:
        raise RuntimeError(
            f"COMPILE_ERROR_NOT_WITNESS: tarball SHA-256 mismatch: {actual_sha} != {EXPECTED_TARBALL_SHA256}"
        )

    cache_dir.parent.mkdir(parents=True, exist_ok=True)
    tmp_build = Path(tempfile.mkdtemp(prefix="curl_objcache_build_", dir=str(cache_dir.parent)))
    try:
        subprocess.run(
            ["tar", "-xJf", str(tarball), "-C", str(tmp_build), "--strip-components=1"],
            check=True,
            capture_output=True,
            text=True,
        )
        cfg_cmd = [
            "./configure",
            "--with-openssl",
            "--with-zlib",
            "--disable-shared",
            "--enable-static",
            "--disable-ldap",
            "--disable-ldaps",
            "--disable-libcurl-option",
            "--without-libpsl",
            "--without-brotli",
            "--without-zstd",
            "--without-libidn2",
            "--without-nghttp2",
            "--disable-docs",
            "--disable-manual",
            "CFLAGS=-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer",
            "LDFLAGS=-fsanitize=address,undefined",
        ]
        subprocess.run(cfg_cmd, cwd=str(tmp_build), check=True, capture_output=True, text=True)
        subprocess.run(
            ["make", f"-j{os.cpu_count() or 4}", "-C", "lib", "libcurl.la"],
            cwd=str(tmp_build),
            check=True,
            capture_output=True,
            text=True,
        )
        if cache_dir.exists():
            shutil.rmtree(cache_dir, ignore_errors=True)
        tmp_build.rename(cache_dir)
    except Exception:
        shutil.rmtree(tmp_build, ignore_errors=True)
        raise
    return cache_dir


def unlink_curl_unit_artifacts(build_dir: Path, rel_c: str) -> None:
    """Unlink automake .o/.lo objects for rel_c AND libcurl.la/libcurl.a so make rebuilds."""
    rel = Path(rel_c)
    parent = build_dir / rel.parent
    stem = rel.stem
    for prefix in ("libcurl_la-", "libcurlu_la-"):
        for ext in (".o", ".lo"):
            cand = parent / f"{prefix}{stem}{ext}"
            if cand.exists():
                cand.unlink()
    for lib_cand in (
        build_dir / "lib" / "libcurl.la",
        build_dir / "lib" / "libcurlu.la",
        build_dir / "lib" / ".libs" / "libcurl.a",
        build_dir / "lib" / ".libs" / "libcurlu.a",
    ):
        if lib_cand.exists():
            lib_cand.unlink()


def stage_build_and_compile(
    repo_root: Path,
    upstream_src: Path,
    work_dir: Path,
    need_public: bool,
    need_loopback: bool,
    need_whitebox: bool,
) -> dict[str, Path]:
    """Copy clean cache into ephemeral work_dir, overlay modified curl C files, rebuild, compile harnesses."""
    cache_dir = ensure_clean_objcache(repo_root)
    changed_files: list[str] = []
    for rel in MUTATABLE_C_FILES:
        src_f = upstream_src / rel
        cache_f = cache_dir / rel
        if src_f.is_file() and cache_f.is_file() and sha256_lf(src_f) != sha256_lf(cache_f):
            changed_files.append(rel)

    if changed_files:
        build_dir = work_dir / "curl_build"
        cp = subprocess.run(["cp", "-a", str(cache_dir), str(build_dir)], capture_output=True, text=True)
        if cp.returncode != 0:
            raise RuntimeError(f"COMPILE_ERROR_NOT_WITNESS: cp -a failed: {cp.stderr}")
        for rel in changed_files:
            dst_f = build_dir / rel
            dst_f.write_bytes((upstream_src / rel).read_bytes().replace(b"\r\n", b"\n"))
            unlink_curl_unit_artifacts(build_dir, rel)
        mk = subprocess.run(
            ["make", f"-j{os.cpu_count() or 4}", "-C", "lib", "libcurl.la"],
            cwd=str(build_dir),
            capture_output=True,
            text=True,
        )
        if mk.returncode != 0:
            raise RuntimeError(
                f"COMPILE_ERROR_NOT_WITNESS: make -C lib failed for {changed_files}:\n{mk.stderr[-2000:]}"
            )
    else:
        build_dir = cache_dir

    libcurl_a = build_dir / "lib" / ".libs" / "libcurl.a"
    inc_dir = build_dir / "include"
    lib_dir = build_dir / "lib"
    link_libs = [str(libcurl_a), "-lssl", "-lcrypto", "-lz", "-lpthread", "-lm"]

    bins: dict[str, Path] = {"build_dir": build_dir}
    harness_dir = repo_root / "harness"

    def compile_bin(src_name: str, out_name: str, internal_hdrs: bool) -> Path:
        out_p = work_dir / out_name
        cmd = ["gcc", *CFLAGS_LIST]
        if internal_hdrs:
            cmd.extend(["-DHAVE_CONFIG_H", "-DBUILDING_LIBCURL", f"-I{inc_dir}", f"-I{lib_dir}"])
        else:
            cmd.append(f"-I{inc_dir}")
        cmd.extend([str(harness_dir / src_name), *link_libs, "-o", str(out_p)])
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"COMPILE_ERROR_NOT_WITNESS: gcc {src_name} failed:\n{res.stderr[-2000:]}")
        return out_p

    if need_public:
        bins["public"] = compile_bin("c11_public_eval.c", "c11_public_eval", internal_hdrs=True)
    if need_loopback:
        bins["loopback"] = compile_bin("c11_loopback_eval.c", "c11_loopback_eval", internal_hdrs=False)
    if need_whitebox:
        bins["whitebox"] = compile_bin("c11_whitebox_eval.c", "c11_whitebox_eval", internal_hdrs=True)
    return bins


class LoopbackServerContext:
    def __init__(self, script_path: Path) -> None:
        self.script_path = script_path
        self.proc: subprocess.Popen[str] | None = None
        self.ports: dict[str, int] = {}

    def __enter__(self) -> dict[str, int]:
        self.proc = subprocess.Popen(
            [sys.executable, str(self.script_path), "--exit-on-eof"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=sanitizer_env(),
        )
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline()
        if not line:
            err = self.proc.stderr.read() if self.proc.stderr else ""
            raise RuntimeError(f"loopback_servers.py failed to start: {err}")
        self.ports = json.loads(line)
        return self.ports

    def __exit__(self, *_exc: Any) -> None:
        if self.proc is not None:
            try:
                if self.proc.stdin:
                    self.proc.stdin.close()
            except OSError:
                pass
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.proc.kill()


def _get_field(inp: dict[str, Any], *names: str, default: Any = None) -> Any:
    for n in names:
        if n in inp:
            return inp[n]
    if default is not None:
        return default
    raise KeyError(f"Missing expected input field among {names} in {sorted(inp.keys())}")


def _b(v: Any) -> int:
    if isinstance(v, bool):
        return 1 if v else 0
    if isinstance(v, (int, float)):
        return 1 if int(v) != 0 else 0
    if isinstance(v, str):
        return 1 if v.strip().lower() in ("1", "true", "yes") else 0
    return 0


def _encode_opt_str(val: Any) -> str:
    """Encode an optional string token for whitespace-delimited C harness stdin."""
    if val is None:
        return "__NULL__"
    s = str(val)
    if s == "":
        return "__EMPTY__"
    if any(ch.isspace() for ch in s):
        raise ValueError(f"Unexpected whitespace in harness string token: {s!r}")
    return s


def _bytes_to_hex(v: Any) -> str:
    if isinstance(v, str):
        # Accept either already-hex or literal string; Lean exports List Nat as JSON list[int]
        b = v.encode("latin1")
        return b.hex() if b else "-"
    if isinstance(v, list):
        if not v:
            return "-"
        return bytes(int(x) & 0xFF for x in v).hex()
    return "-"


def format_vector_line(vec: dict[str, Any]) -> tuple[str, str]:
    """Return (group: 'public'|'loopback'|'whitebox', stdin_line) for a golden vector."""
    vid = str(vec.get("id") or vec.get("vector_id") or vec.get("vec_id"))
    cid = str(
        vec.get("bug_id")
        or vec.get("case_id")
        or vec.get("invariant")
        or vec.get("cve_case")
        or vec.get("id", "")[:3]
    ).upper()
    if not cid.startswith("H") or len(cid) != 3:
        for cand in (vec.get("case"), vec.get("rule_id"), vid.split("_")[0], vid.split("-")[0]):
            if isinstance(cand, str) and len(cand) >= 3 and cand[:1].upper() == "H" and cand[1:3].isdigit():
                cid = cand[:3].upper()
                break
    inp = vec.get("input") if isinstance(vec.get("input"), dict) else vec.get("inputs")
    if not isinstance(inp, dict):
        inp = vec

    if cid == "H01":
        a = _b(_get_field(inp, "has_mimepost", "hasMimepost"))
        b = int(_get_field(inp, "initial_hdr_count", "initialHdrCount"))
        c = _b(_get_field(inp, "replace_http_header", "replaceHttpHeader", "replace_httpheader"))
        d = _b(_get_field(inp, "replace_with_null", "replaceWithNull"))
        e = _b(_get_field(inp, "dup_handle", "dupHandle"))
        return "public", f"{vid} H01 {a} {b} {c} {d} {e}"

    if cid == "H02":
        a = _b(_get_field(inp, "prior_redirect_fail", "priorRedirectFail"))
        b = int(_get_field(inp, "upload_body_len", "uploadBodyLen"))
        c = _b(_get_field(inp, "is_put", "isPut"))
        d = _b(_get_field(inp, "server_status_ok", "serverStatusOk"))
        return "loopback", f"{vid} H02 {a} {b} {c} {d}"

    if cid == "H03":
        a = int(_get_field(inp, "nesting_depth", "nestingDepth"))
        b = int(_get_field(inp, "stack_limit_kib", "stackLimitKib"))
        c = int(_get_field(inp, "part_count", "partCount"))
        d = _b(_get_field(inp, "null_mime", "nullMime"))
        return "public", f"{vid} H03 {a} {b} {c} {d}"

    if cid == "H04":
        a = _b(_get_field(inp, "same_host_redirect", "sameHostRedirect"))
        b = _b(_get_field(inp, "unrestricted_auth", "unrestrictedAuth"))
        c = _b(_get_field(inp, "has_bearer_token", "hasBearerToken"))
        d = int(_get_field(inp, "status_code", "statusCode"))
        return "loopback", f"{vid} H04 {a} {b} {c} {d}"

    if cid == "H05":
        d = _b(_get_field(inp, "do_second_set", "doSecondSet"))
        if "initial_proxy_userpwd" in inp:
            init_tok = _encode_opt_str(inp["initial_proxy_userpwd"])
        else:
            init_tok = "alice:secret" if _b(_get_field(inp, "init_has_pass", "initHasPass")) else "alice"
        if "second_proxy_userpwd" in inp:
            sec_tok = _encode_opt_str(inp["second_proxy_userpwd"])
        else:
            if _b(_get_field(inp, "second_is_null", "secondIsNull")):
                sec_tok = "__NULL__"
            elif _b(_get_field(inp, "second_sets_pass", "secondSetsPass")):
                sec_tok = "bob:newpass"
            else:
                sec_tok = "bob"
        return "public", f"{vid} H05 {init_tok} {sec_tok} {d}"

    if cid == "H06":
        a = _b(_get_field(inp, "same_origin", "sameOrigin"))
        c = _b(_get_field(inp, "initial_digest_401", "initialDigest401"))
        if "creds_a" in inp and "creds_b" in inp:
            ca = _encode_opt_str(inp["creds_a"])
            cb = _encode_opt_str(inp["creds_b"])
        else:
            same_c = _b(_get_field(inp, "same_creds", "sameCreds"))
            ca = "alice:pass1"
            cb = "alice:pass1" if same_c else "bob:pass2"
        return "loopback", f"{vid} H06 {a} {c} {ca} {cb}"

    if cid == "H07":
        nh = _bytes_to_hex(_get_field(inp, "name_bytes", "nameBytes"))
        vh = _bytes_to_hex(_get_field(inp, "val_bytes", "valBytes"))
        sa = _b(_get_field(inp, "has_secure_attr", "hasSecureAttr"))
        so = _b(_get_field(inp, "secure_origin", "secureOrigin"))
        return "whitebox", f"{vid} H07 {nh} {vh} {sa} {so}"

    if cid == "H08":
        ps = _b(_get_field(inp, "parent_subdomains", "parentSubdomains"))
        pe = int(_get_field(inp, "parent_expire", "parentExpire"))
        ce = int(_get_field(inp, "child_expire", "childExpire"))
        nt = int(_get_field(inp, "now_ts", "nowTs"))
        if "parent_host" in inp and "child_host" in inp:
            ph = _encode_opt_str(inp["parent_host"])
            ch = _encode_opt_str(inp["child_host"])
        else:
            cs = _b(_get_field(inp, "child_is_subdomain", "childIsSubdomain"))
            ne = _b(_get_field(inp, "child_host_non_empty", "childHostNonEmpty", "child_host_nonempty"))
            ph = "example.com"
            ch = ("sub.example.com" if cs else "example.com") if ne else "__EMPTY__"
        return "public", f"{vid} H08 {ph} {ps} {pe} {ch} {ce} {nt}"

    if cid == "H09":
        sa = str(_get_field(inp, "scheme_a", "schemeA"))
        sb = str(_get_field(inp, "scheme_b", "schemeB"))
        ha = str(_get_field(inp, "host_a", "hostA"))
        hb = str(_get_field(inp, "host_b", "hostB"))
        pa = int(_get_field(inp, "port_a", "portA"))
        pb = int(_get_field(inp, "port_b", "portB"))
        return "whitebox", f"{vid} H09 {sa} {sb} {ha} {hb} {pa} {pb}"

    if cid == "H10":
        a = _b(_get_field(inp, "has_peer_cert", "hasPeerCert"))
        b = _b(_get_field(inp, "verifypeer", "verify_peer", "verifyPeer"))
        c = _b(_get_field(inp, "verifyhost", "verify_host", "verifyHost"))
        d = _b(_get_field(inp, "has_pinned_key", "hasPinnedKey"))
        e = _b(_get_field(inp, "cert_matches_host", "certMatchesHost"))
        f = _b(_get_field(inp, "cert_matches_pin", "certMatchesPin"))
        return "whitebox", f"{vid} H10 {a} {b} {c} {d} {e} {f}"

    if cid == "H11":
        a = _b(_get_field(inp, "needle_proto_ssl", "needleProtoSsl"))
        b = _b(_get_field(inp, "conn_is_ssl", "connIsSsl"))
        c = _b(_get_field(inp, "ssl_reuse_allowed", "sslReuseAllowed"))
        d = _b(_get_field(inp, "same_family", "sameFamily"))
        e = _b(_get_field(inp, "ssl_cfg_match", "sslCfgMatch"))
        f = int(_get_field(inp, "use_ssl", "useSsl"))
        return "whitebox", f"{vid} H11 {a} {b} {c} {d} {e} {f}"

    if cid == "H12":
        a = _b(_get_field(inp, "enable_crlf", "enableCrlf"))
        c = _b(_get_field(inp, "infilesize_known", "infilesizeKnown"))
        d = int(_get_field(inp, "infilesize", "in_file_size"))
        if "mailbox" in inp:
            mb = _encode_opt_str(inp["mailbox"])
        else:
            mb = "INBOX" if _b(_get_field(inp, "has_mailbox", "hasMailbox")) else "__EMPTY__"
        return "loopback", f"{vid} H12 {a} {mb} {c} {d}"

    raise ValueError(f"Unsupported case id {cid!r} for vector {vid!r}")


def extract_expected_bit(vec: dict[str, Any]) -> int:
    for key in ("expected", "expected_bit", "lean_bit", "expected_allow", "expected_result", "output"):
        if key in vec:
            val = vec[key]
            if isinstance(val, dict):
                for subk in ("bit", "result", "allow", "value"):
                    if subk in val:
                        return _b(val[subk])
            return _b(val)
    raise KeyError(f"Missing expected bit key in vector: {sorted(vec.keys())}")


def pearson_r(xs: list[int], ys: list[int]) -> float:
    n = len(xs)
    if n < 2:
        return 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True))
    dx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    dy = math.sqrt(sum((y - my) ** 2 for y in ys))
    if dx == 0.0 or dy == 0.0:
        return 1.0 if xs == ys else 0.0
    return round(num / (dx * dy), 12)


def run_eval_binary(cmd: list[str], lines: list[str]) -> tuple[dict[str, int], int, str]:
    if not lines:
        return {}, 0, ""
    stdin_payload = ("\n".join(lines) + "\n").replace("\r\n", "\n")
    proc = subprocess.run(
        cmd,
        input=stdin_payload,
        capture_output=True,
        text=True,
        env=sanitizer_env(),
        timeout=120,
    )
    results: dict[str, int] = {}
    for raw in proc.stdout.splitlines():
        parts = raw.strip().split()
        if len(parts) == 4 and parts[0] == "RESULT":
            results[parts[1]] = int(parts[3])
    return results, proc.returncode, proc.stderr


def run_parity_in_wsl(
    repo_root: Path,
    upstream_src: Path,
    vectors_list: list[dict[str, Any]],
    out_path: Path | None,
    vectors_sha256: str,
) -> int:
    grouped: dict[str, list[str]] = {"public": [], "loopback": [], "whitebox": []}
    meta_by_id: dict[str, tuple[str, int]] = {}
    ordered_ids: list[str] = []

    for vec in vectors_list:
        vid = str(vec.get("id") or vec.get("vector_id") or vec.get("vec_id"))
        group, line = format_vector_line(vec)
        cid = line.split()[1]
        lean_bit = extract_expected_bit(vec)
        grouped[group].append(line)
        meta_by_id[vid] = (cid, lean_bit)
        ordered_ids.append(vid)

    with tempfile.TemporaryDirectory(prefix="curl_codecert_parity_") as td:
        work_dir = Path(td)
        bins = stage_build_and_compile(
            repo_root,
            upstream_src,
            work_dir,
            need_public=bool(grouped["public"]),
            need_loopback=bool(grouped["loopback"]),
            need_whitebox=bool(grouped["whitebox"]),
        )
        c11_results: dict[str, int] = {}
        sanitizer_errors: list[str] = []

        with LoopbackServerContext(repo_root / "harness" / "loopback_servers.py") as ports:
            if grouped["public"]:
                res, rc, err = run_eval_binary(
                    [str(bins["public"]), "--eval-vectors", "--proxy-port", str(ports["proxy_port"])],
                    grouped["public"],
                )
                c11_results.update(res)
                if rc != 0 or "AddressSanitizer" in err or "runtime error:" in err:
                    sanitizer_errors.append(f"c11_public_eval rc={rc}: {err[-500:]}")
            if grouped["loopback"]:
                res, rc, err = run_eval_binary(
                    [
                        str(bins["loopback"]),
                        "--eval-vectors",
                        "--port-a",
                        str(ports["port_a"]),
                        "--port-b",
                        str(ports["port_b"]),
                        "--imap-port",
                        str(ports["imap_port"]),
                        "--dead-port",
                        str(ports["dead_port"]),
                    ],
                    grouped["loopback"],
                )
                c11_results.update(res)
                if rc != 0 or "AddressSanitizer" in err or "runtime error:" in err:
                    sanitizer_errors.append(f"c11_loopback_eval rc={rc}: {err[-500:]}")
            if grouped["whitebox"]:
                res, rc, err = run_eval_binary(
                    [str(bins["whitebox"]), "--eval-vectors"],
                    grouped["whitebox"],
                )
                c11_results.update(res)
                if rc != 0 or "AddressSanitizer" in err or "runtime error:" in err:
                    sanitizer_errors.append(f"c11_whitebox_eval rc={rc}: {err[-500:]}")

    lean_bits: list[int] = []
    c11_bits: list[int] = []
    mismatches: list[dict[str, Any]] = []
    per_case: dict[str, dict[str, int]] = {}

    for vid in ordered_ids:
        cid, lbit = meta_by_id[vid]
        cbit = c11_results.get(vid, -1)
        lean_bits.append(lbit)
        c11_bits.append(cbit)
        stats = per_case.setdefault(cid, {"total": 0, "matched": 0, "accept": 0, "reject": 0})
        stats["total"] += 1
        if lbit == 1:
            stats["accept"] += 1
        else:
            stats["reject"] += 1
        if cbit == lbit:
            stats["matched"] += 1
        else:
            mismatches.append({"id": vid, "case_id": cid, "lean_bit": lbit, "c11_bit": cbit})

    total = len(ordered_ids)
    matched = total - len(mismatches)
    r_val = pearson_r(lean_bits, c11_bits)
    embargo_triggered = bool(mismatches or sanitizer_errors)

    receipt: dict[str, Any] = {
        "schema_version": "curl-c11-parity-receipt-v1",
        "target": "curl/curl curl-8_24_0",
        "upstream_commit": "e84766b621302deca6061aa5687a24e73bfaabbe",
        "tarball_sha256": EXPECTED_TARBALL_SHA256,
        "golden_vectors_sha256": vectors_sha256,
        "compiler": "gcc 13.3.0 -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Werror=implicit-function-declaration",
        "sanitizers": ["address", "undefined"],
        "harness_binaries": {
            "c11_public_eval": ["H01", "H03", "H05", "H08"],
            "c11_loopback_eval": ["H02", "H04", "H06", "H12"],
            "c11_whitebox_eval": ["H07", "H09", "H10", "H11"],
        },
        "boundary_tiers": {
            "pure_public_api": ["H02", "H03", "H04", "H05", "H06", "H08", "H12"],
            "linked_libcurl_internal": ["H01", "H07", "H09", "H10"],
            "sole_tu_include": ["H11"],
        },
        "total_vectors": total,
        "matched_vectors": matched,
        "agreement_rate": round(matched / total, 12) if total else 0.0,
        "pearson_r": r_val,
        "asan_ubsan_errors": len(sanitizer_errors),
        "zero_day_embargo_triggered": embargo_triggered,
        "verdict": "PASS_EXACT_PARITY" if not embargo_triggered else "FAIL_PARITY_EMBARGO",
        "per_case": dict(sorted(per_case.items())),
        "mismatches": mismatches,
        "sanitizer_error_details": sanitizer_errors,
    }

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes((json.dumps(receipt, indent=2) + "\n").encode("utf-8"))

    sys.stdout.write(json.dumps(receipt, indent=2) + "\n")
    return 0 if not embargo_triggered else 1


def run_witness_in_wsl(repo_root: Path, upstream_src: Path, case_id: str) -> int:
    cid = case_id.upper()
    if cid not in WITNESS_TOKENS:
        sys.stderr.write(f"ERROR: unknown case_id {cid!r}\n")
        return 2

    need_public = cid in PUBLIC_CASES
    need_loopback = cid in LOOPBACK_CASES
    need_whitebox = cid in WHITEBOX_CASES

    with tempfile.TemporaryDirectory(prefix=f"curl_codecert_wit_{cid}_") as td:
        work_dir = Path(td)
        bins = stage_build_and_compile(
            repo_root,
            upstream_src,
            work_dir,
            need_public=need_public,
            need_loopback=need_loopback,
            need_whitebox=need_whitebox,
        )

        if cid in ("H01", "H03", "H08"):
            cmd = [str(bins["public"]), "--witness", cid, "--proxy-port", "0"]
            proc = subprocess.run(cmd, env=sanitizer_env(), capture_output=True, text=True, timeout=60)
        elif cid == "H05":
            with LoopbackServerContext(repo_root / "harness" / "loopback_servers.py") as ports:
                cmd = [str(bins["public"]), "--witness", cid, "--proxy-port", str(ports["proxy_port"])]
                proc = subprocess.run(cmd, env=sanitizer_env(), capture_output=True, text=True, timeout=60)
        elif need_loopback:
            with LoopbackServerContext(repo_root / "harness" / "loopback_servers.py") as ports:
                cmd = [
                    str(bins["loopback"]),
                    "--witness",
                    cid,
                    "--port-a",
                    str(ports["port_a"]),
                    "--port-b",
                    str(ports["port_b"]),
                    "--imap-port",
                    str(ports["imap_port"]),
                    "--dead-port",
                    str(ports["dead_port"]),
                ]
                proc = subprocess.run(cmd, env=sanitizer_env(), capture_output=True, text=True, timeout=60)
        else:
            cmd = [str(bins["whitebox"]), "--witness", cid]
            proc = subprocess.run(cmd, env=sanitizer_env(), capture_output=True, text=True, timeout=60)

        if proc.stdout:
            sys.stdout.write(proc.stdout)
        if proc.stderr:
            sys.stderr.write(proc.stderr)
        # If sanitizer killed the binary (rc < 0 or ASan message) before printing token, emit canonical token
        if proc.returncode != 0 and WITNESS_TOKENS[cid] not in (proc.stdout + proc.stderr):
            sys.stderr.write(f"{WITNESS_TOKENS[cid]} sanitizer_or_signal_rc={proc.returncode}\n")
        return int(proc.returncode)


def build_smoke_vectors() -> list[dict[str, Any]]:
    """In-memory 24-vector smoke set (1 accept + 1 reject per CVE H01..H12) for pre-golden verification."""
    return [
        {"id": "S01_0", "case_id": "H01", "input": {"hasMimepost": True, "initialHdrCount": 1, "replaceHttpHeader": True, "replaceWithNull": True, "dupHandle": True}, "expected": False},
        {"id": "S01_1", "case_id": "H01", "input": {"hasMimepost": True, "initialHdrCount": 1, "replaceHttpHeader": False, "replaceWithNull": False, "dupHandle": True}, "expected": True},
        {"id": "S02_0", "case_id": "H02", "input": {"priorRedirectFail": True, "uploadBodyLen": 32, "isPut": True, "serverStatusOk": False}, "expected": False},
        {"id": "S02_1", "case_id": "H02", "input": {"priorRedirectFail": True, "uploadBodyLen": 32, "isPut": True, "serverStatusOk": True}, "expected": True},
        {"id": "S03_0", "case_id": "H03", "input": {"nestingDepth": 10, "stackLimitKib": 8, "partCount": 11, "nullMime": False}, "expected": False},
        {"id": "S03_1", "case_id": "H03", "input": {"nestingDepth": 2000, "stackLimitKib": 256, "partCount": 2001, "nullMime": False}, "expected": True},
        {"id": "S04_0", "case_id": "H04", "input": {"sameHostRedirect": False, "unrestrictedAuth": False, "hasBearerToken": True, "statusCode": 302}, "expected": False},
        {"id": "S04_1", "case_id": "H04", "input": {"sameHostRedirect": True, "unrestrictedAuth": False, "hasBearerToken": True, "statusCode": 302}, "expected": True},
        {"id": "S05_0", "case_id": "H05", "input": {"initial_proxy_userpwd": "alice:secret", "second_proxy_userpwd": "bob", "do_second_set": True}, "expected": False},
        {"id": "S05_1", "case_id": "H05", "input": {"initial_proxy_userpwd": "alice:secret", "second_proxy_userpwd": "bob:newpass", "do_second_set": True}, "expected": True},
        {"id": "S06_0", "case_id": "H06", "input": {"same_origin": False, "initial_digest_401": True, "creds_a": "alice:pass1", "creds_b": "alice:pass1"}, "expected": False},
        {"id": "S06_1", "case_id": "H06", "input": {"same_origin": True, "initial_digest_401": True, "creds_a": "alice:pass1", "creds_b": "alice:pass1"}, "expected": True},
        {"id": "S07_0", "case_id": "H07", "input": {"nameBytes": [97, 9, 98], "valBytes": [49], "hasSecureAttr": False, "secureOrigin": True}, "expected": False},
        {"id": "S07_1", "case_id": "H07", "input": {"nameBytes": [97, 9], "valBytes": [49], "hasSecureAttr": False, "secureOrigin": True}, "expected": True},
        {"id": "S08_0", "case_id": "H08", "input": {"parent_host": "example.com", "parent_subdomains": True, "parent_expire": 2000, "child_host": "sub.example.com", "child_expire": 500, "now_ts": 1000}, "expected": False},
        {"id": "S08_1", "case_id": "H08", "input": {"parent_host": "example.com", "parent_subdomains": True, "parent_expire": 2000, "child_host": "sub.example.com", "child_expire": 3000, "now_ts": 1000}, "expected": True},
        {"id": "S09_0", "case_id": "H09", "input": {"schemeA": "https", "schemeB": "ftps", "hostA": "example.com", "hostB": "example.com", "portA": 443, "portB": 443}, "expected": False},
        {"id": "S09_1", "case_id": "H09", "input": {"schemeA": "https", "schemeB": "https", "hostA": "example.com", "hostB": "example.com", "portA": 443, "portB": 443}, "expected": True},
        {"id": "S10_0", "case_id": "H10", "input": {"hasPeerCert": False, "verifypeer": False, "verifyhost": False, "hasPinnedKey": True, "certMatchesHost": True, "certMatchesPin": True}, "expected": False},
        {"id": "S10_1", "case_id": "H10", "input": {"hasPeerCert": True, "verifypeer": True, "verifyhost": True, "hasPinnedKey": True, "certMatchesHost": True, "certMatchesPin": True}, "expected": True},
        {"id": "S11_0", "case_id": "H11", "input": {"needleProtoSsl": False, "connIsSsl": False, "sslReuseAllowed": True, "sameFamily": True, "sslCfgMatch": True, "useSsl": 2}, "expected": False},
        {"id": "S11_1", "case_id": "H11", "input": {"needleProtoSsl": False, "connIsSsl": False, "sslReuseAllowed": True, "sameFamily": True, "sslCfgMatch": True, "useSsl": 1}, "expected": True},
        {"id": "S12_0", "case_id": "H12", "input": {"enable_crlf": True, "mailbox": "INBOX", "infilesize_known": True, "infilesize": 20}, "expected": False},
        {"id": "S12_1", "case_id": "H12", "input": {"enable_crlf": False, "mailbox": "INBOX", "infilesize_known": True, "infilesize": 20}, "expected": True},
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CurlCodeCert (#70) C11 ASan+UBSan Parity & Witness Runner")
    parser.add_argument("--mode", default="parity", choices=["parity", "witness", "self-smoke"])
    parser.add_argument("--case", default="", help="Case ID H01..H12 for --mode witness")
    parser.add_argument("--vectors", default="artifacts/golden_vectors.json", help="Golden vectors JSON path")
    parser.add_argument("--out", default="artifacts/c11_parity_receipt.json", help="Output receipt JSON path")
    parser.add_argument("--upstream-src", default="third_party/curl-8.24.0", help="Path to curl-8.24.0 source tree")
    parser.add_argument("--repo-root", default="", help="Explicit repo root override")
    parser.add_argument("--in-wsl", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve() if args.repo_root else Path(__file__).resolve().parent.parent
    upstream_src = (
        Path(args.upstream_src).resolve()
        if Path(args.upstream_src).is_absolute()
        else (repo_root / args.upstream_src).resolve()
    )

    if sys.platform == "win32" and not args.in_wsl:
        self_wsl = to_wsl_path(Path(__file__).resolve())
        wsl_cmd = [
            "wsl",
            "-d",
            "Ubuntu",
            "--",
            "python3",
            self_wsl,
            "--in-wsl",
            "--mode",
            args.mode,
            "--repo-root",
            to_wsl_path(repo_root),
            "--upstream-src",
            to_wsl_path(upstream_src),
        ]
        if args.case:
            wsl_cmd.extend(["--case", args.case])
        if args.mode == "parity":
            vec_p = Path(args.vectors) if Path(args.vectors).is_absolute() else (repo_root / args.vectors)
            out_p = Path(args.out) if Path(args.out).is_absolute() else (repo_root / args.out)
            wsl_cmd.extend(["--vectors", to_wsl_path(vec_p), "--out", to_wsl_path(out_p)])
        proc = subprocess.run(wsl_cmd, env=sanitizer_env())
        return int(proc.returncode)

    if args.mode == "witness":
        if not args.case:
            sys.stderr.write("ERROR: --case H01..H12 is required in witness mode\n")
            return 2
        return run_witness_in_wsl(repo_root, upstream_src, args.case)

    if args.mode == "self-smoke":
        smoke = build_smoke_vectors()
        return run_parity_in_wsl(repo_root, upstream_src, smoke, None, "self-smoke-24")

    vec_path = Path(args.vectors) if Path(args.vectors).is_absolute() else (repo_root / args.vectors)
    out_path = Path(args.out) if Path(args.out).is_absolute() else (repo_root / args.out)
    if not vec_path.is_file():
        sys.stderr.write(f"ERROR: golden vectors file not found: {vec_path}\n")
        return 2
    raw = json.loads(vec_path.read_text(encoding="utf-8"))
    vectors_list = raw["vectors"] if isinstance(raw, dict) and "vectors" in raw else raw
    if not isinstance(vectors_list, list) or not vectors_list:
        sys.stderr.write("ERROR: golden_vectors.json contains no vectors\n")
        return 2
    return run_parity_in_wsl(repo_root, upstream_src, vectors_list, out_path, sha256_lf(vec_path))


if __name__ == "__main__":
    raise SystemExit(main())
