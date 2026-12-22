#!/usr/bin/env python3
"""Read-only live audit of pinned openssl/openssl openssl-4.1.1 (W6 defensive auto-embargo check).

Default `--write ""` prints JSON to stdout without modifying tracked files.
Verifies:
  1. `third_party/openssl` HEAD commit matches `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39` (`openssl-4.1.1`)
  2. All 18 files in `artifacts/upstream_pin.json` match exact LF-normalized SHA-256 and byte counts
  3. All 12 `patches/H01..H12.diff` apply cleanly via `git apply --check` (confirming all 12 fixes are present)
  4. All 12 patched security guards are present in the pinned upstream source (`0` unpatched defects in scoped paths)
  5. `artifacts/c11_parity_receipt.json` (when present) shows `0` mismatches, `0` ASan/UBSan errors, and
     `zero_day_embargo_triggered == false`
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

EXPECTED_COMMIT = "e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39"
EXPECTED_TAG = "openssl-4.1.1"

GUARD_ANCHORS: list[tuple[str, str, str, str]] = [
    ("H01", "CVE-2026-120667", "crypto/asn1/tasn_utl.c", "inlen > INT_MAX"),
    ("H02", "CVE-2026-120666", "providers/implementations/ciphers/cipher_aes_siv_hw.c", "PROV_R_UPDATE_CALL_OUT_OF_ORDER"),
    ("H03", "CVE-2026-95692", "providers/implementations/ciphers/cipher_aes_gcm_siv.c", "PROV_R_INVALID_IV_LENGTH"),
    ("H04", "CVE-2026-107496", "crypto/ec/ec_key.c", "EC_R_INVALID_GROUP_ORDER"),
    ("H05", "CVE-2026-107493", "crypto/pem/pem_info.c", "preserve_cnt"),
    ("H06", "CVE-2026-84786", "crypto/x509/x509_vfy.c", "ctx->num_untrusted > 0 ? ctx->num_untrusted - 1 : 0"),
    ("H07", "CVE-2026-35190", "ssl/statem/extensions_srvr.c", "number_of_groups_in_tuple > srvr_groups_remaining"),
    ("H08", "CVE-2026-120665", "ssl/statem/statem_clnt.c", "after_hrr && s->ext.ech.success != hrr_accepted"),
    ("H09", "CVE-2026-95691", "ssl/quic/quic_rstream.c", "qrs->fs.range_locked"),
    ("H10", "CVE-2026-88822", "crypto/bio/bss_dgram.c", "BIO_ADDR xaddr = { 0 }"),
    ("H11", "CVE-2026-107494", "ssl/quic/quic_channel.c", "new_remote_seq_num == ch->cur_remote_seq_num"),
    ("H12", "CVE-2026-124709", "ssl/quic/quic_stream_map.c", "qsm_recv_part_is_terminal(qs)"),
]


def base_env() -> dict[str, str]:
    env = os.environ.copy()
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["PYTHONUTF8"] = "1"
    env["ELAN_NO_UPDATE"] = "1"
    return env


def sha256_lf(path: Path) -> tuple[str, int]:
    norm = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(norm).hexdigest(), len(norm)


def run_audit(repo_root: Path) -> dict[str, Any]:
    up_dir = repo_root / "third_party" / "openssl"
    pin_path = repo_root / "artifacts" / "upstream_pin.json"
    pin = json.loads(pin_path.read_text(encoding="utf-8"))
    defects: list[str] = []
    checks: list[dict[str, Any]] = []

    head_sha = ""
    if up_dir.is_dir():
        p = subprocess.run(
            ["git", "-C", str(up_dir), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            env=base_env(),
            check=False,
        )
        head_sha = p.stdout.strip()
        if p.returncode != 0 or head_sha != EXPECTED_COMMIT:
            defects.append(f"upstream HEAD mismatch: got {head_sha!r}, expected {EXPECTED_COMMIT}")
    else:
        defects.append("third_party/openssl directory missing")

    pinned_verified = 0
    for rel, meta in sorted(pin.get("files", {}).items()):
        fp = up_dir / rel
        if not fp.is_file():
            defects.append(f"missing pinned upstream file: {rel}")
            continue
        got_sha, got_len = sha256_lf(fp)
        if got_sha != meta.get("sha256_lf") or got_len != int(meta.get("bytes_lf", -1)):
            defects.append(f"pinned upstream digest drift: {rel}")
        else:
            pinned_verified += 1

    fixes_present = 0
    for case_id, cve, rel_file, anchor in GUARD_ANCHORS:
        patch_p = repo_root / "patches" / f"{case_id}.diff"
        src_p = up_dir / rel_file
        anchor_ok = src_p.is_file() and anchor in src_p.read_text(encoding="utf-8", errors="replace")
        apply_ok = False
        if up_dir.is_dir() and patch_p.is_file():
            chk = subprocess.run(
                ["git", "-C", str(up_dir), "apply", "--check", str(patch_p.resolve())],
                capture_output=True,
                text=True,
                env=base_env(),
                check=False,
            )
            apply_ok = chk.returncode == 0
        ok = anchor_ok and apply_ok
        if ok:
            fixes_present += 1
        else:
            defects.append(f"{case_id} ({cve}) fix check failed: anchor_ok={anchor_ok}, apply_ok={apply_ok}")
        checks.append(
            {
                "case_id": case_id,
                "advisory_id": cve,
                "target_file": rel_file,
                "guard_anchor_present": anchor_ok,
                "revert_diff_applies_cleanly": apply_ok,
                "status": "PATCHED_UPSTREAM" if ok else "UNPATCHED_OR_DRIFT",
            }
        )

    parity_path = repo_root / "artifacts" / "c11_parity_receipt.json"
    parity_clean = True
    if parity_path.is_file():
        parity = json.loads(parity_path.read_text(encoding="utf-8"))
        if (
            parity.get("verdict") != "PASS_EXACT_PARITY"
            or parity.get("zero_day_embargo_triggered") is not False
            or int(parity.get("asan_ubsan_errors", 1)) != 0
            or parity.get("mismatches")
        ):
            parity_clean = False
            defects.append("c11_parity_receipt reports mismatch or sanitizer error (W6 embargo)")

    embargo = bool(defects) or not parity_clean
    return {
        "schema_version": "openssl-live-audit-v1",
        "project": "OpenSSLCodeCert",
        "upstream_repo": "https://github.com/openssl/openssl",
        "upstream_tag": EXPECTED_TAG,
        "upstream_commit": EXPECTED_COMMIT,
        "head_verified": head_sha == EXPECTED_COMMIT,
        "pinned_files_verified": pinned_verified,
        "pinned_files_total": len(pin.get("files", {})),
        "fixes_verified_present": fixes_present,
        "fixes_total": len(GUARD_ANCHORS),
        "parity_receipt_clean": parity_clean,
        "unpatched_defects_found": len(defects),
        "auto_embargo_latched": embargo,
        "status": "CLEAR_PUBLIC_PATCHED_UPSTREAM" if not embargo else "EMBARGO_AUTO_LATCHED",
        "disclosure_policy": "https://openssl-library.org/policies/secpolicy.html",
        "disclosure_contact": "openssl-security@openssl.org",
        "defects": defects,
        "cases": checks,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Live W6 audit of pinned openssl-4.1.1")
    ap.add_argument("--repo", default=".", help="Repository root")
    ap.add_argument("--write", default="", help="Optional output path (default: stdout only)")
    ap.add_argument("--pretty", action="store_true", help="Pretty-print JSON")
    args = ap.parse_args(argv)

    repo_root = Path(args.repo).resolve()
    report = run_audit(repo_root)
    text = json.dumps(report, indent=2 if args.pretty or args.write else None) + "\n"
    if args.write:
        out_p = Path(args.write) if Path(args.write).is_absolute() else (repo_root / args.write)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(text)
    return 0 if not report["auto_embargo_latched"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
