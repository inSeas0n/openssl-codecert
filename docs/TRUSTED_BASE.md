# Trusted Computing Base & Human-Audit Boundary (`docs/TRUSTED_BASE.md`)

`OpenSSLCodeCert` partitions human-audited security specifications, line-anchored executable models,
machine-checked Pure-`Init` Lean `4.37.0` proofs, safe host verification harnesses, and vendored
shared proof libraries under a strict **post-freeze Anti-Goodhart Dual-TCB accounting contract**
computed directly from [`artifacts/trust_boundary_report.json`](../artifacts/trust_boundary_report.json)
after freezing all `.lean`, `.c`, `.h`, and `.py` source files.

## 1. Anti-Goodhart Dual-TCB Partition (`63` Frozen Code Files)

To prevent TCB denominator inflation ("Goodharting") via vendored shared libraries,
[`scripts/trust_audit.py`](../scripts/trust_audit.py) enforces **`anti_goodhart_vendor_excluded = true`**:
the verbatim vendored `ConstellationCore v1.2.0` canon (`2,625` stripped code LOC) is **strictly
excluded** from both the numerator and denominator of the project-owned Tier-1 audit budget
(`<= 5.00%`). Both the strict 4-strata project-owned partition and the 5-strata full-repository
sum are reported transparently below.

### 1.1 Strict 4-Strata Project-Owned Partition (`6,720` LOC across `62` Project Files)

| Stratum | Scope & Files | Code LOC | Share of Project LOC | Human Audit Role |
| :--- | :--- | :---: | :---: | :--- |
| **Stratum 1 — Tier-1 Security Spec** | [`lean/OpenSSLCodeCert/Spec/SecuritySpec.lean`](../lean/OpenSSLCodeCert/Spec/SecuritySpec.lean) (`1` file, `H01`–`H12` + `AllTwelveOpenSSLInvariantsHold`) | **82** | **1.2202%** (`<= 5.00%`) | Direct line-by-line human review (`4.4711%` of `1,834` project Lean LOC; `0` imports, `0` forbidden holes) |
| **Stratum 2 — Tier-2 Executable Models** | `lean/OpenSSLCodeCert/Spec/{Slot1Crypto,Slot2TlsX509,Slot3QuicBio,VectorSchema}.lean` (`4` files) | **512** | **7.6190%** | Line-anchored semantic correspondence vs. pinned `openssl-4.1.1` + `166/166` live ASan+UBSan golden-vector parity |
| **Stratum 3 — Disjoint Lean Proofs** | `Proofs/*.lean` (`4` files, `393` LOC), `BugInjection/{All,Historical/H01..H12/*}.lean` (`37` files, `474` LOC), `{OpenSSLCodeCert,Challenge,VerifyAxioms,EmitGoldenVectors}.lean` (`4` files, `373` LOC) (`45` files) | **1,240** | **18.4524%** | Machine-checked by **5/5** independent Lean `4.37.0` kernels (`103` project public theorems: `82 []`, `21 [propext]`; `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`) |
| **Stratum 4 — Safe Host Code** | `4` C11 harness files (`2,176` LOC) + `8` Python runner/audit/verifier/test files (`2,710` LOC) (`12` files) | **4,886** | **72.7083%** | Live WSL2 `clang 18.1.3` ASan+UBSan parity (`166/166`), isolated `TemporaryDirectory()` CVE-reintro (`12/12`), deterministic replay & `8/8` hard-negative self-tests |
| **Project-Owned Disjoint Sum** | **`82 + 512 + 1,240 + 4,886 = 6,720` LOC (`62` project files)** | **6,720** | **100.0000%** | **Combined Tier-1 + Tier-2 manual audit surface: `594 / 6,720 = 8.8393%`** (`partition_sum_exact = true`) |

### 1.2 Full 5-Strata Repository Total (`9,345` LOC across `63` Code Files)

| Stratum | Scope & Files | Code LOC | Share of Full Repo | Audit Role |
| :--- | :--- | :---: | :---: | :--- |
| **Strata 1–4 — Project-Owned Code** | All `62` project-owned `.lean`, `.c`, `.h`, and `.py` files | **6,720** | **71.9101%** | Tier-1 (`82`), Tier-2 (`512`), Disjoint Proofs (`1,240`), Safe Host (`4,886`) |
| **Stratum 5 — Vendored Canon (Excluded from Tier-1 Denominator)** | [`lean/Vendor/ConstellationCoreSingle.lean`](../lean/Vendor/ConstellationCoreSingle.lean) (`ConstellationCore v1.2.0`, verbatim unmodified, `146,088 B`, `3,143` raw lines, `130` public canon theorems) | **2,625** | **28.0899%** | SHA-256 pinned in [`artifacts/constellation_core_pin.json`](../artifacts/constellation_core_pin.json) (`73ce6f76...4d42d`, commit `4da048e4...b6bd`); machine-checked under the same `5/5` Lean `4.37.0` kernels |
| **5-Strata Full-Repo Sum** | **`6,720 + 2,625 = 9,345` LOC (`63` frozen code files)** | **9,345** | **100.0000%** | **Full-repo Tier-1 ratio: `82 / 9,345 = 0.8775%`** (informational only; gate enforced on `1.2202%`) |

- **Security Scans (`artifacts/trust_boundary_report.json`):** `lean_holes_found = {}` (`0` occurrences of `sorry`, `sorryAx`, `admit`, `native_decide` across all `51` positive `.lean` modules), `c_dangerous_calls_found = {}` (`0` occurrences of `system`, `popen`, `execve`, `execl`, `execlp`, `execvp`), and `python_forbidden_calls_found = {}` (`0` occurrences of `eval`, `exec`, `__import__`, `os.system`, `os.popen`, `pickle.loads` via zero-exemption stdlib `tokenize`).
- **Hard-Negative Self-Test (`8/8` Passed):** `anti_goodhart_vendor_excluded`, `reject_c_comment_string_literal_mask`, `reject_lean_sorry_after_quote_char_literal`, `reject_lean_hole_after_primed_ident`, `reject_lean_hole_after_string_literal`, `reject_python_eval_after_string_literal`, `reject_silent_pass_mirage`, and `reject_corrupt_patch_apply`.

### 1.3 Exact Reconciliation vs. `rc trust-audit boundary`

Both [`scripts/trust_audit.py`](../scripts/trust_audit.py) (`artifacts/trust_boundary_report.json`) and
`rc trust-audit boundary . --exclude-dir third_party --exclude-dir neg --pretty`
([`artifacts/rc_trust_boundary_receipt.json`](../artifacts/rc_trust_boundary_receipt.json)) scan the
exact same **`63`** code files (`51` positive `.lean` + `4` C11 `.c`/`.h` + `8` Python `.py`),
reporting `0` `sorry`, `0` critical Lean holes, and `beta_audit = 0.0` (`PASS_BOUNDARY_WITHIN_BUDGET`):

| Metric | `scripts/trust_audit.py` | `rc trust-audit boundary` | Exact Delta & Explanation |
| :--- | :---: | :---: | :--- |
| **Files Scanned** | `63` | `63` | `0` (identical file set; `third_party/` and `lean/neg/` excluded) |
| **Lean Code LOC (`51` files)** | `4,459` (`82 + 512 + 1,240 + 2,625`) | `4,459` (`machine_verified_loc`) | **`0` LOC delta** (exact Lean comment-stripping parity) |
| **Safe Host LOC (`12` files)** | `4,886` (`2,176` C11 + `2,710` Python) | `4,810` (`safe_host_loc`) | **`+76` LOC** — `rc` strips Python triple-quoted docstrings (`"""..."""`), whereas `scripts/trust_audit.py` strips `#` comments only and audits all non-comment/non-string Python tokens via `tokenize` |
| **Full-Repo Code LOC** | `9,345` | `9,269` (`total_loc`) | **`+76` LOC** (100% attributable to Python docstrings above) |

## 2. Line-Anchored Tier-2 Model & Safe Host Breakdown

### 2.1 Tier-2 Executable Models (`512` LOC across `4` Files)

| Tier-2 Model File | Code LOC | Pinned `openssl-4.1.1` Source Anchor | Covered CVEs |
| :--- | :---: | :--- | :--- |
| [`lean/OpenSSLCodeCert/Spec/Slot1Crypto.lean`](../lean/OpenSSLCodeCert/Spec/Slot1Crypto.lean) | **140** | `crypto/asn1/tasn_utl.c`, `providers/implementations/ciphers/cipher_aes_siv_hw.c`, `cipher_aes_gcm_siv.{c,inc.in}`, `crypto/ec/ec_key.c` | `H01`, `H02`, `H03`, `H04` |
| [`lean/OpenSSLCodeCert/Spec/Slot2TlsX509.lean`](../lean/OpenSSLCodeCert/Spec/Slot2TlsX509.lean) | **162** | `crypto/pem/pem_info.c`, `crypto/x509/x509_vfy.c`, `ssl/statem/extensions_srvr.c`, `ssl/t1_lib.c`, `ssl/statem/statem_clnt.c` | `H05`, `H06`, `H07`, `H08` |
| [`lean/OpenSSLCodeCert/Spec/Slot3QuicBio.lean`](../lean/OpenSSLCodeCert/Spec/Slot3QuicBio.lean) | **143** | `include/internal/quic_strm_reas.h`, `ssl/quic/quic_{rstream,strm_reas}.c`, `crypto/bio/bss_dgram.c`, `include/internal/quic_channel.h`, `ssl/quic/quic_channel{.c,_local.h}`, `ssl/quic/quic_stream_map.c` | `H09`, `H10`, `H11`, `H12` |
| [`lean/OpenSSLCodeCert/Spec/VectorSchema.lean`](../lean/OpenSSLCodeCert/Spec/VectorSchema.lean) | **67** | Shared Lean golden-vector JSON schema & deterministic serializer | `H01`–`H12` |
| **Tier-2 Subtotal** | **512** | **18 SHA-256-Locked Upstream Files (`artifacts/upstream_pin.json`)** | **`166 / 166` Parity (`r = 1.0`)** |

### 2.2 Safe Host Surface Breakdown (`4,886` LOC across `12` Files)

| File | Language | Code LOC | Verification Role |
| :--- | :---: | :---: | :--- |
| [`harness/c11_common.h`](../harness/c11_common.h) | C11 | **39** | Shared stdin sentinel (`__NULL__`/`__EMPTY__`), hex decoder, and `RESULT` formatter |
| [`harness/c11_slot1_crypto.c`](../harness/c11_slot1_crypto.c) | C11 | **508** | Live ASan+UBSan Slot 1 evaluator & witnesses (`H01`–`H04`) |
| [`harness/c11_slot2_tls_x509.c`](../harness/c11_slot2_tls_x509.c) | C11 | **1,031** | Live ASan+UBSan Slot 2 evaluator, ECH+HRR BIO-pair handshakes & witnesses (`H05`–`H08`) |
| [`harness/c11_slot3_quic_bio.c`](../harness/c11_slot3_quic_bio.c) | C11 | **598** | Live ASan+UBSan Slot 3 QUIC/BIO evaluator & witnesses (`H09`–`H12`) |
| [`harness/c11_parity_runner.py`](../harness/c11_parity_runner.py) | Python | **420** | WSL2 `clang 18.1.3` ASan+UBSan cache builder, `166/166` parity scorer & W6 latch |
| [`scripts/audit_live_openssl.py`](../scripts/audit_live_openssl.py) | Python | **157** | Read-only W6 live audit verifying `openssl-4.1.1` pin, 12/12 fixes & 0 unpatched defects |
| [`scripts/build_comparator.py`](../scripts/build_comparator.py) | Python | **100** | Deterministic Palomar `comparator.json` & `comparator/openssl-codecert.json` builder |
| [`scripts/emit_exports.py`](../scripts/emit_exports.py) | Python | **315** | Emits `cve_reintro_spec.json`, `hf_bug_injection_export.json` & checks Harbor seeds |
| [`scripts/run_cve_reintro.py`](../scripts/run_cve_reintro.py) | Python | **216** | Isolated `TemporaryDirectory()` `12/12` CVE-reintroduction callback & standalone runner |
| [`scripts/trust_audit.py`](../scripts/trust_audit.py) | Python | **410** | Anti-Goodhart Dual-TCB scanner, literal-aware Lean/C11/Python lexers & `8/8` self-test |
| [`scripts/verify_all.py`](../scripts/verify_all.py) | Python | **688** | Deterministic single-entry `--strict` verifier (`artifacts/verify_all_report.json`) |
| [`tests/test_openssl_codecert.py`](../tests/test_openssl_codecert.py) | Python | **404** | Fail-closed `pytest` suite locking pins, Lean axioms, parity, CVE-reintro, TCB & hygiene |

## 3. Explicit White-Box Instrumentation Boundary (`5 + 6 + 1 = 12` CVEs)

All C11 harnesses link directly against zero-asm ASan+UBSan-compiled `libssl.a` and `libcrypto.a`
built from unmodified `openssl-4.1.1` (`no-shared no-asm no-docs no-tests -O1 -g -fsanitize=address,undefined -fno-sanitize=function -Werror=implicit-function-declaration`).
The `boundary_tiers` classification below matches [`artifacts/c11_parity_receipt.json`](../artifacts/c11_parity_receipt.json) 1-to-1:

| Boundary Tier (`c11_parity_receipt.json`) | Count | CVEs | Harness Binary | Exact Mechanism & Upstream Interface |
| :--- | :---: | :--- | :--- | :--- |
| **`pure_public_api`** | **5 / 12** | `H02`, `H03`, `H04`, `H05`, `H10` | `c11_slot1_crypto` (`H02`, `H03`, `H04`), `c11_slot2_tls_x509` (`H05`), `c11_slot3_quic_bio` (`H10`) | Strictly public OpenSSL headers & APIs: `EVP_CIPHER_fetch("AES-*-SIV")` + `EVP_*Update`/`Final_ex` (`H02`), `EVP_CIPHER_fetch("AES-*-GCM-SIV")` + `EVP_CIPHER_CTX_set_params` (`H03`), `EC_GROUP_set_generator` + `EC_KEY_generate_key` with `SIGALRM` hang guard (`H04`), `PEM_X509_INFO_read_bio_ex` (`H05`), and `BIO_new_dgram` + `BIO_ctrl(BIO_CTRL_DGRAM_DETECT_PEER_ADDR)` / `BIO_dgram_detect_peer_addr` over loopback UDP IPv4/IPv6 sockets (`H10`). |
| **`linked_openssl_internal`** | **6 / 12** | `H01`, `H07`, `H08`, `H09`, `H11`, `H12` | `c11_slot1_crypto` (`H01`), `c11_slot2_tls_x509` (`H07`, `H08`), `c11_slot3_quic_bio` (`H09`, `H11`, `H12`) | Directly links compiled `libcrypto.a`/`libssl.a` internal symbols with zero `.c` inclusion: `ossl_asn1_enc_{save,restore}` (`H01`), `tls1_get_supported_groups` + `tls1_get_group_tuples` + `tls_parse_ctos_key_share` (`H07`), `tls_process_server_hello` + full end-to-end public TLS 1.3 ECH+HRR `BIO_new_bio_pair` handshakes (`H08`), `ossl_quic_rstream_*` (`H09`), `ossl_quic_channel_on_new_conn_id` + `ossl_quic_cfq_*` (`H11`), and `ossl_quic_stream_map_{init,alloc,update_state,gc}` reading `qs->ready_for_gc` directly (`H12`). |
| **`sole_tu_include`** | **1 / 12** | `H06` | `c11_slot2_tls_x509` (`H06`) | Includes unmodified `crypto/x509/x509_vfy.c` solely to call file-`static` `check_dane_pkeys(ctx)` without editing upstream source. |

## 4. Modeling Boundaries & Explicit Assumptions

1. **Lean `4.37.0` Kernel & Palomar Replay:** All `103` project public theorems (`82 []`, `21 [propext]`)
   and `130` vendored canon theorems compile in Pure-`Init` Lean `4.37.0` (`0` Mathlib, `0 sorryAx`,
   `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`), and all `34` headline pins in
   `lean/Challenge.lean` replay across `5/5` independent kernels (`con-leche`, `con-ron`,
   `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`).
2. **Compiler, Zero-Asm Build & Runtime TCB:** We trust WSL2 `clang 18.1.3`, the ASan/UBSan runtime
   (`-fno-sanitize=function` for indirect OpenSSL provider dispatch tables), and the x86_64 LP64
   Linux libc/socket runtime. Building with `no-asm` instruments 100% of C11 guard code under
   ASan/UBSan; platform-specific assembly fast paths (AES-NI, AVX-512, ARMv8 crypto) are outside
   the verified scope.
3. **Model-to-C11 Correspondence Boundary:** Executable differential parity (`166/166`, `r = 1.0`)
   and `12/12` isolated `TemporaryDirectory()` CVE-reintroduction kills ground the Tier-2 Lean models
   empirically against live `openssl-4.1.1`, but do not constitute an automatic syntactic C11-to-Lean
   refinement proof.
4. **Scoped Invariants, Per-CVE Preconditions & Explicit Exclusions:** Each proof covers the exact
   patched guard invariant for its CVE (`H01`–`H12`) on single-threaded deterministic executions:
   - **`H01` (`crypto/asn1/tasn_utl.c`):** Upstream `ossl_asn1_enc_restore()` relies on the
     `enc->len >= 0` invariant maintained by `ossl_asn1_enc_save()` and structure initialization.
   - **`H10` (`crypto/bio/bss_dgram.c`):** `xaddr_zeroed` is a static/revert-verified precondition
     exercised dynamically by `witness_h10` on reverted `patches/H10.diff`; `dgram_ctrl` treats
     `num == 0` as full `BIO_ADDR_sockaddr_size(p)` and `num > 0` as the caller-capped truncation
     scope (`num >= 0` caller-enforced).
   - **`H11` (`ssl/quic/quic_channel.c`):** `ch->cur_retire_prior_to` advances inside
     `free_frame_rtcid()` and monotonically bounds `new_retire_prior_to` on reachable inputs.
   - **`H12` (`ssl/quic/quic_stream_map.c`):** Golden vectors scope receive-part drainage strictly
     to streams with an active receive part (`recv_state in {1..6}`).
   - Constant-time microarchitectural side channels, FIPS module boundary compliance, multi-threaded
     shared `SSL_CTX` data races, and unmodeled provider/engine plugins are outside the verified scope.
