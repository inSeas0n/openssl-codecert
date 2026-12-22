VERDICT: PASS_WITH_MINOR_NOTES

Independent, read-only blind Deep Review of `<repo>` (`#72 OpenSSLCodeCert`, `openssl/openssl` tag `openssl-4.1.1`, commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`, Pure-Init Lean `4.37.0`, vendored `ConstellationCore v1.2.0`) evaluated strictly from live files on disk against `OpenSSLCodeCert_T2_Spec.md`.

*(Read-only review scope: no files modified and no mutating build/test commands executed; all invariants checked directly against Lean sources, C11 harnesses, Python tooling, `patches/H01..H12.diff`, `third_party/openssl` source lines, metadata, and on-disk receipts.)*

## Findings

### P0
None.

### P1
None.

### P2
1. **Spec §4 artifact & working-tree delta (`SHA256SUMS.txt`, `artifacts/paranoid_audit_receipt.json`, uncommitted tree):**
   - Evidence: `OpenSSLCodeCert_T2_Spec.md:66` lists `artifacts/paranoid_audit_receipt.json` and 2-pass `SHA256SUMS.txt`; neither exists yet at checkpoint (`verify_all.py:668-670` checks `SHA256SUMS.txt` when present).
   - Minimal fix: Emit `artifacts/paranoid_audit_receipt.json` and 2-pass `SHA256SUMS.txt` in Phase 3B prior to sealing the local commit.

2. **`H01` Tier-1 negative-length restore requirement exceeds actual C guard (`lean/OpenSSLCodeCert/Spec/SecuritySpec.lean:16-21`, `crypto/asn1/tasn_utl.c:196-215`):**
   - Evidence: `Asn1EncLenSafe` requires `isRestore = true -> neg = true -> fn inlen true true modified = false`, while upstream `ossl_asn1_enc_restore()` relies on `enc->len >= 0` maintained by `ossl_asn1_enc_save()` / init.
   - Minimal fix: Document `enc->len >= 0` as an explicit precondition in `docs/TRUSTED_BASE.md` (not a live defect in OpenSSL callers).

3. **`H10` ignored parameter and `num == 0` omission (`harness/c11_slot3_quic_bio.c:350-386`, `lean/OpenSSLCodeCert/Spec/SecuritySpec.lean:96-100`, `crypto/bio/bss_dgram.c:761-765`):**
   - Evidence: `eval_h10` casts `(void)xaddr_zeroed;` (verified dynamically via `witness_h10` on reverted `H10.diff`), and `dgram_ctrl` treats `num == 0` as full `BIO_ADDR_sockaddr_size(p)`.
   - Minimal fix: Document `xaddr_zeroed` as a static/revert-verified precondition and `num > 0` truncation scope explicitly in `docs/TRUSTED_BASE.md`.

4. **`H09` `h09Eval` discards `sframeTrimOverlap` result (`lean/OpenSSLCodeCert/Spec/Slot3QuicBio.lean:34-38`):**
   - Evidence: `let _ := sframeTrimOverlap ...` ignores the trimmed interval (proved separately by `sframeTrimOverlap_disjoint` in `Proofs/Slot3QuicBio.lean:26-35` and asserted in C).
   - Minimal fix: Deferred (non-blocking; separate proof and C assertion remain intact).

5. **`H05` `mkH05` bypasses `pemStackFinalCnt` (`lean/OpenSSLCodeCert/Spec/Slot2TlsX509.lean:92-104`):**
   - Evidence: `mkH05` sets `expectedBit := bitOf ok` directly while `eval_h05` verifies `sk_X509_INFO_num` and `g_tagged_freed` in C.
   - Minimal fix: Deferred (non-blocking; runtime check is full).

6. **`scripts/trust_audit.py` minor lexer/scanner defense-in-depth gaps (`scripts/trust_audit.py:41-45, 137-191, 230-245`):**
   - Evidence: Bare `tokenize` call checks exact `(os, system)`/`(os, popen)`/`(pickle, loads)` pairs without alias resolution; `LEAN_HOLE_RE` omits `axiom`/`unsafe`/`partial`/`implemented_by`/`extern` (0 occurrences confirmed manually and enforced by 5/5 kernel replay); `strip_c_comments` skips `\\\n` continuation inside `//`.
   - Minimal fix: Deferred (non-blocking; 5/5 kernel replay enforces axiom/hole soundness).

7. **Dead code & minor OOM-path ordering in `harness/c11_slot2_tls_x509.c` (`lines 348-355, 602-631, 637-641, 670-676`):**
   - Evidence: `if (!with_key)` branch and 7 locals in `get_echconfiglist_bytes` unused; harmless `EVP_PKEY_free(NULL)` before assignment in `eval_h06`.
   - Minimal fix: Deferred (non-blocking).

8. **Minor AI-model provenance note in public metadata (`formalization.yaml:95`, `CITATION.cff:43`, `.zenodo.json:14`, `codemeta.json:43`, `llms.txt:3`, `README.md:72`, `docs/REPORT.md:225`):**
   - Evidence: Stage 1–2 ran on `Gemini Helium (XHigh)` and Stage 3 verification ran on `Gemini 4 Neon (XHigh)`; public metadata credited only `Gemini 4 Neon xHigh`.
   - Minimal fix: Credit both models accurately across metadata files (keeping `llms.txt <= 2,560 B` and all 7 citations byte-identical).

9. **Minor `H01` save-path buffer design note (`harness/c11_slot1_crypto.c:154-165`):**
   - Evidence: `dummy[1]` passed on rejected `inlen_mag > 65536` / `<= 0` save vectors; safe on patched `openssl-4.1.1`, and `witness_h01` uses `ossl_asn1_enc_restore(..., out = NULL)`.
   - Minimal fix: No functional change required.

## Blockers
None.

## Verified Invariants
- **Tier-1 Anti-Tautology & Budget:** `lean/OpenSSLCodeCert/Spec/SecuritySpec.lean` has 0 imports, 0 Tier-2 calls, 82 stripped code LOC (`1.2202% <= 5.00%` of 6,720 project-owned LOC; `0.8775%` of 9,345 full-repo LOC including 2,625 LOC vendored canon).
- **Tier-2 Models, Proofs & Axiom Pins:** Pure-`Init` Lean `4.37.0` (`-DwarningAsError=true -Dwarn.sorry=true`), 0 `sorry`/`sorryAx`/`admit`/`native_decide`/`axiom`/`unsafe`/`partial`/`implemented_by`/`extern` in project-owned `.lean` files; 103 audited project public theorems (`82 []`, `21 [propext]`); 28 `example`s and 34 `#guard_msgs` pins (`25 []`, `9 [propext]`).
- **`BugInjection/Historical/H01..H12`:** 12/12 non-vacuous 0-`sorry` constructive disproofs aligned with `patches/H01..H12.diff` (`BugInjection/All.lean` bundles `allTwelveHistoricalBugsDisproved`).
- **Negative Controls:** 12/12 lowercase `lean/neg/neg_01..12_*.lean` (0 uppercase `Neg*`) genuinely refuted by `decide`.
- **Vendored Canon:** `lean/Vendor/ConstellationCoreSingle.lean` verbatim `v1.2.0` (`146,088` B, LF-only, SHA-256 `73ce6f76c2aa3388f3e88e86c69326afa222774b70e73c58a69a6f279854d42d`), excluded from Tier-1 denominator (`anti_goodhart_vendor_excluded = true`).
- **C11 ASan+UBSan Harnesses & Parity:** Zero inline security re-implementations (`eval_h12` reads `qs->ready_for_gc` directly); `__NULL__`/`__EMPTY__` match; `boundary_tiers` matches 1-to-1 across receipts and docs; `166/166`, `r = 1.0`, `0` sanitizer errors, `zero_day_embargo_triggered = false`.
- **CVE-Reintro Isolation:** `TemporaryDirectory()` isolation, proper `.o`/`.a`/`.inc`/`.d` invalidation, fail-closed `FAIL_SILENT_PASS_MIRAGE`, `third_party/openssl` clean at `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`, `12/12 PASS_BUG_CAUGHT`, `live_repo_unchanged = true`.
- **TCB Lexer & Hygiene:** C11 string/char literal comment stripping, Lean primed-ident handling, Python `tokenize` without self-exemption, 3-way `patch_sha256` parity, 0 volatile timestamps, 0 BOMs/CRLF, 0 workstation-path leaks, 0 `third_party/` Markdown links, 0 Harbor-seed overlap/leaks.
- **Metadata, Citations & CI:** `formalization.yaml` v0.4 (`declaration:`, Hayden `arXiv:2611.21749` only in `related_formalizations[]`), byte-identical `comparator.json`/`comparator/openssl-codecert.json` (`5/5` kernels), verbatim `SECURITY.md` OpenSSL contacts, `llms.txt <= 2,560 B`, `.github/workflows/ci.yml` (`leanprover/elan`, `set -euo pipefail`), `live_audit_report.json` `CLEAR_PUBLIC_PATCHED_UPSTREAM` (`auto_embargo_latched = false`), `citation_audit_summary.json` `7/7 CORRECT`.

## Residual Risks & Modeling Boundaries
- **`H11` (`ssl/quic/quic_channel.c:3343-3344, 3425-3426, 3513-3517`):** `ch->cur_retire_prior_to` advances inside `free_frame_rtcid()` and monotonically bounds `new_retire_prior_to` on reachable inputs.
- **`H10` (`crypto/bio/bss_dgram.c:761-765`):** `dgram_ctrl` checks `if (num == 0 || num > ret) num = ret;` without a local `num < 0` guard (caller-enforced contract; outside `CVE-2026-88822`).
- **Non-refinement & zero-asm boundary:** Differential parity and CVE-reintro empirically ground Tier-2 models against zero-asm `clang 18.1.3` (`no-asm`, `-fno-sanitize=function`), not an automated C11-to-Lean refinement proof or assembly/side-channel/concurrency proof.
- **Unreplayed dynamic checks:** Static read-only review verified code and saved receipts without re-running `lake build`, `pytest`, or WSL2 binaries.
