# OpenSSLCodeCert: Pure-Init Lean 4.37.0 & C11 ASan/UBSan Real-Code Formal Verification Suite for `openssl/openssl` (`openssl-4.1.1`)

**Author:** Jordan D. Endres (Independent Researcher, Madison, WI · ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X) · [`jordanendres.com`](https://jordanendres.com))  
**Date:** `2026-12-22` · **Version:** `1.0.0` · **Target:** `openssl/openssl` tag `openssl-4.1.1` (annotated tag `084cfcafe95b030d95397788996ddcd5a2130e80` -> commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`, released `2026-12-01`, `Apache-2.0`)  
**Audit Status:** **`CLEAR_PUBLIC_PATCHED_UPSTREAM`** (`auto_embargo_latched = false`, `zero_day_embargo_triggered = false`; `166/166` live ASan+UBSan parity, `12/12` isolated TempDir CVE-reintroduction kills; see [`SECURITY.md`](../SECURITY.md))

---

## Abstract

We present **OpenSSLCodeCert**, a Pure-`Init` Lean `4.37.0` [1] real-code formal verification,
`BugInjection/` non-vacuity disproof, and live C11 AddressSanitizer [2] + UndefinedBehaviorSanitizer
differential verification campaign targeting **`openssl/openssl`** pinned read-only at official
release tag **`openssl-4.1.1`** (commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`, `18`
LF-normalized SHA-256-locked runtime files in `artifacts/upstream_pin.json`). Spanning three
strictly disjoint verification slots—Core Cryptography & ASN.1 (`H01`–`H04`), TLS 1.3 & X.509/PEM/DANE
(`H05`–`H08`), and QUIC Transport & Datagram BIO (`H09`–`H12`)—the campaign formalizes twelve
already-patched 2026 C11 advisories atop verbatim vendored **`ConstellationCore v1.2.0`**
(`ByteSec`, `Protocol`, and `CertComb`).

Across `51` positive Pure-`Init` Lean `4.37.0` modules under `lean/` (`50` project-owned + `1`
verbatim vendored `ConstellationCoreSingle.lean`, `161/161` Lake jobs, `0` Mathlib, `0 sorry`,
`0 native_decide`), `lean/VerifyAxioms.lean` audits **103** project-owned public theorems (**82**
zero-axiom `[]`, **21** `[propext]`, `0` `Classical.choice`, `0` `Quot.sound`) alongside **130**
vendored canon theorems (**233** public theorems total). In `lean/Challenge.lean`, **28** anonymous
`example` mirrors and **34** `#guard_msgs` axiom pins (`25 []`, `9 [propext]`) replay cleanly across
**5/5** independent Lean `4.37.0` kernels (`con-leche`, `con-ron`, `lean-kernel-challenge`,
`leanchecker-paranoid`, `nanoda_bin`), while **12/12** lowercase negative controls
(`lean/neg/neg_01_*.lean`..`neg_12_*.lean`) are refuted by the kernel (`rc = 1`). Driving unmodified
`openssl-4.1.1` compiled zero-asm under WSL2 `clang 18.1.3` (`-std=c11 -O1 -g -fsanitize=address,undefined`)
achieves **166/166** exact differential parity (`agreement_rate = 1.0`, `pearson_r = 1.0`, `85`
accept / `81` reject, `0` sanitizer errors), **12/12 `PASS_BUG_CAUGHT`** in isolated
`TemporaryDirectory()` CVE-reintroduction runs (`live_repo_unchanged = true`), and an Anti-Goodhart
Dual-TCB Tier-1 boundary of **1.2202%** (`82 / 6,720` project-owned code LOC `<= 5.00%`, strictly
excluding `2,625` LOC of vendored canon; `9,345` full-repo LOC, full-repo ratio `0.8775%`).

---

## 1. Motivation & Protocol Scope

OpenSSL is the flagship C11 implementation of cryptographic primitives, X.509/PEM/DANE certificate
processing, TLS 1.3 handshakes, and QUIC transport streams. Its manual-memory C11 codebase spans
ASN.1 length caching, misuse-resistant AEAD modes such as AES-SIV [3] and AES-GCM-SIV [4], elliptic
curve key generation, DANE TLSA chain validation [5], TLS 1.3 key-share and Encrypted Client Hello
(ECH) state machines [6], and QUIC stream reassembly, connection-ID retirement, and garbage
collection [7]. Small missing bounds checks, out-of-order AEAD state transitions, stack rollback
errors, uninitialized socket buffers, or missing terminal-state checks directly produce integer
truncation, heap over-reads, infinite loops, use-after-free bugs, or unbounded memory growth.

Dynamic sanitizers such as AddressSanitizer [2] catch concrete memory errors on exercised paths,
whereas interactive theorem provers such as Lean 4 [1] verify universal state-machine and bounds
properties over all inputs. **OpenSSLCodeCert** combines both on pinned `openssl-4.1.1`
(`e6d19b7`) without modifying upstream C11 code:

1. **Two-Tier Pure-`Init` Lean `4.37.0` Proof Tower:** Separates an `82`-LOC human-auditable Tier-1
   specification (`SecuritySpec.lean`, `0` imports) from `512` LOC of line-anchored Tier-2 executable
   models and `1,240` LOC of disjoint soundness proofs and `BugInjection/` non-vacuity disproofs.
2. **Executable Differential Parity (`166` Golden Vectors):** Evaluates all three disjoint slot
   models inside Lean `4.37.0` into `artifacts/golden_vectors.json` and drives unmodified
   `openssl-4.1.1` static libraries (`libssl.a`/`libcrypto.a`) under WSL2 `clang 18.1.3` ASan+UBSan.
3. **Isolated `TemporaryDirectory()` CVE-Reintroduction (`12/12`):** Reverts each 2026 fix one
   surgical `.diff` at a time inside disposable directories, rebuilds the affected OpenSSL object
   units, and verifies every reversion fails non-zero with its canonical `WITNESS_*` token while
   preserving `live_repo_unchanged = true`.

---

## 2. Complete `H01`–`H12` Coverage Matrix (`openssl-4.1.1`)

| ID | Advisory | Slot & Standard | Upstream C11 Target (`openssl-4.1.1`) | Harness Boundary | Tier-1 Predicate & Canonical `WITNESS_*` Token (`12/12` Caught) |
| :---: | :--- | :--- | :--- | :---: | :--- |
| `H01` | `CVE-2026-120667` | Slot 1 · ASN.1 DER | `crypto/asn1/tasn_utl.c` (`ossl_asn1_enc_{save,restore}` `> INT_MAX` guard) | `linked_openssl_internal` | `Asn1EncLenSafe` · `WITNESS_H01_ASN1_ENC_LEN_INT_MAX` |
| `H02` | `CVE-2026-120666` | Slot 1 · AES-SIV [3] | `providers/implementations/ciphers/cipher_aes_siv_hw.c` (reject AAD after payload) | `pure_public_api` | `AesSivAadOrderSafe` · `WITNESS_H02_AES_SIV_AAD_AFTER_PAYLOAD` |
| `H03` | `CVE-2026-95692` | Slot 1 · AES-GCM-SIV [4] | `providers/implementations/ciphers/cipher_aes_gcm_siv.{c,inc.in}` (`IVLEN == 12`) | `pure_public_api` | `AesGcmSivIvLenSafe` · `WITNESS_H03_AES_GCM_SIV_INVALID_IVLEN` |
| `H04` | `CVE-2026-107496` | Slot 1 · EC Keygen | `crypto/ec/ec_key.c` (`ec_generate_key` rejects group order `<= 1`) | `pure_public_api` | `EcKeyGroupOrderSafe` · `WITNESS_H04_EC_KEY_INVALID_GROUP_ORDER` |
| `H05` | `CVE-2026-107493` | Slot 2 · PEM Stack | `crypto/pem/pem_info.c` (`PEM_X509_INFO_read_bio_ex` `preserve_cnt` rollback) | `pure_public_api` | `PemCallerStackSafe` · `WITNESS_H05_PEM_CALLER_STACK_CORRUPT` |
| `H06` | `CVE-2026-84786` | Slot 2 · DANE TLSA [5] | `crypto/x509/x509_vfy.c` (`check_dane_pkeys` index clamp & NULL guard) | `sole_tu_include` | `DanePkeysIndexSafe` · `WITNESS_H06_DANE_PKEYS_NEG_INDEX_NPE` |
| `H07` | `CVE-2026-35190` | Slot 2 · TLS 1.3 [6] | `ssl/statem/extensions_srvr.c`, `ssl/t1_lib.c` (`suiteb_curves[]` tuple bounds) | `linked_openssl_internal` | `SuiteBKeyShareTupleSafe` · `WITNESS_H07_SUITEB_KEYSHARE_OOB_READ` |
| `H08` | `CVE-2026-120665` | Slot 2 · TLS 1.3 ECH [6] | `ssl/statem/statem_clnt.c` (ECH+HRR accept consistency & single fallback lock) | `linked_openssl_internal` | `EchHrrFallbackSafe` · `WITNESS_H08_ECH_HRR_FALLBACK_MISMATCH` |
| `H09` | `CVE-2026-95691` | Slot 3 · QUIC [7] | `include/internal/quic_strm_reas.h`, `ssl/quic/quic_{rstream,strm_reas}.c` (`range_locked`) | `linked_openssl_internal` | `QuicRstreamLockSafe` · `WITNESS_H09_QUIC_RSTREAM_RELOC_UAF` |
| `H10` | `CVE-2026-88822` | Slot 3 · Datagram BIO | `crypto/bio/bss_dgram.c` (`BIO_ADDR xaddr = { 0 }` & `sizeof(xaddr)`) | `pure_public_api` | `DgramDetectPeerAddrSafe` · `WITNESS_H10_BIO_DGRAM_UNINIT_PEER_ADDR` |
| `H11` | `CVE-2026-107494` | Slot 3 · QUIC [7] | `include/internal/quic_channel.h`, `ssl/quic/quic_channel{.c,_local.h}` (retire backlog) | `linked_openssl_internal` | `QuicRetireConnIdSafe` · `WITNESS_H11_QUIC_RETIRE_CONN_ID_BACKLOG` |
| `H12` | `CVE-2026-124709` | Slot 3 · QUIC [7] | `ssl/quic/quic_stream_map.c` (`qsm_recv_part_is_terminal` GC drainage) | `linked_openssl_internal` | `QuicStreamGcTerminalSafe` · `WITNESS_H12_QUIC_STREAM_MAP_TERMINAL_LEAK` |

---

## 3. Pure-`Init` Lean `4.37.0` Architecture & Exact Per-Module Axiom Audit

All `51` positive Lean modules under `lean/` (`50` project-owned + `1` verbatim vendored
`lean/Vendor/ConstellationCoreSingle.lean`, `161/161` Lake jobs) build under `leanprover/lean4:v4.37.0` [1]
with `moreLeanArgs = ["-DwarningAsError=true", "-Dwarn.sorry=true"]`, `0` Mathlib dependencies,
`0 sorry`, and `0 native_decide`.

### 3.1 Consuming `ConstellationCore v1.2.0`

`lean/Vendor/ConstellationCoreSingle.lean` (`v1.2.0`, commit `4da048e4b9aade30df9ade5b5c3bcfc59030b6bd`,
`146,088 B`, `3,143` raw lines / `2,625` stripped code LOC, SHA-256
`73ce6f76c2aa3388f3e88e86c69326afa222774b70e73c58a69a6f279854d42d`) is vendored verbatim and
consumed across three pillars:

- **`ConstellationCore.ByteSec` (`sliceInBounds`):** Models LP64 `INT_MAX` cached ASN.1 length
  windows (`H01`) and `BIO_CTRL_DGRAM_DETECT_PEER_ADDR` `BIO_ADDR` buffer bounds (`H10`).
- **`ConstellationCore.Protocol` (`TransSys`, `Reachable`, `inv_holds_all_reachable`):** Proves
  inductive caller-stack preservation across every rollback step in `PEM_X509_INFO_read_bio_ex` (`H05`).
- **`ConstellationCore.CertComb` (`checkAll`, `checkAll_sound`, `checkAllDistinctPairs`):**
  Certifies the 12-entry accept/reject boundary matrix (`twelveCveBoundaryChecks_all_pass`) and
  pairwise disjoint CVE case identifiers (`twelveCveIds_distinct`) in `Proofs/Compositional.lean`.

### 3.2 Exact Per-Module Axiom Table (`lean/VerifyAxioms.lean`)

Every project-owned public theorem is pinned via `#guard_msgs (whitespace := lax) in #print axioms`
in `lean/VerifyAxioms.lean` and locked verbatim against this table in `tests/test_openssl_codecert.py`:

| Module / Namespace | Public Theorems | Exact Axiom Footprint (`0 Classical.choice`, `0 Quot.sound`, `0 sorryAx`) |
| :--- | :---: | :--- |
| `OpenSSLCodeCert.Proofs.Slot1Crypto` | `5` | `3` `[]`, `2` `[propext]` |
| `OpenSSLCodeCert.Proofs.Slot2TlsX509` | `12` | `4` `[]`, `8` `[propext]` |
| `OpenSSLCodeCert.Proofs.Slot3QuicBio` | `6` | `4` `[]`, `2` `[propext]` |
| `OpenSSLCodeCert.Proofs.Compositional` | `8` | `4` `[]`, `4` `[propext]` |
| `OpenSSLCodeCert.BugInjection.Historical.*` (`H01`–`H12`) | `71` | `66` `[]`, `5` `[propext]` |
| `OpenSSLCodeCert.BugInjection` (`All.lean`) | `1` | `1` `[]`, `0` `[propext]` (`allTwelveHistoricalBugsDisproved`) |
| **Project-Owned Public Total (`VerifyAxioms.lean`)** | **103** | **82** `[]` · **21** `[propext]` · **0** other (`+2` private helper lemmas) |
| Vendored `ConstellationCoreSingle.lean` (`v1.2.0`) | `130` | Pure-`Init` shared canon (`+34` private canon lemmas) |
| **Repository Public Theorem Total** | **233** | `0` Mathlib, `0 sorry`, `0 native_decide` (`269` incl. private) |
| Palomar `lean/Challenge.lean` (`comparator.json`) | `28` `example`s · `34` pins | `25` `[]`, `9` `[propext]`; **5/5** kernels `KERNEL_PARANOID` (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`) |
| Lowercase Negative Controls (`lean/neg/neg_01..12_*.lean`) | **12 / 12** rejected (`rc = 1`) | Genuine kernel `decide` refutations (`0` syntax/import errors, `0` uppercase `Neg*`) |

---

## 4. Live C11 ASan+UBSan Differential Parity, Blind Audit Hardening & CVE-Reintroduction

### 4.1 `166/166` Bit-Exact Parity Against Compiled `openssl-4.1.1`

`lean/EmitGoldenVectors.lean` evaluates all three disjoint slot models directly inside Lean `4.37.0`
and emits `166` deterministic golden vectors (`58` Slot 1 + `58` Slot 2 + `50` Slot 3; `85` accept /
`81` reject; `>= 12`/CVE) to `artifacts/golden_vectors.json` (SHA-256
`3b25e6e34b69f4ec7b0f64041294aa5215d930377003bad0abb5ab6aa19b758b`). `harness/c11_parity_runner.py`
links unmodified zero-asm `openssl-4.1.1` static libraries (`libssl.a`, `libcrypto.a`) compiled under
WSL2 `clang 18.1.3` (`-std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize=function -fno-omit-frame-pointer -Werror=implicit-function-declaration`):

- **Agreement:** **`166 / 166`** (`agreement_rate = 1.0`, `pearson_r = 1.0`, `0` mismatches).
- **Runtime Sanitizers & W6 Latch:** **`0`** ASan [2] errors, **`0`** UBSan errors,
  **`zero_day_embargo_triggered = false`**, **`auto_embargo_latched = false`**, verdict
  **`PASS_EXACT_PARITY`**.
- **Blind Verification Hardening (`eval_h12`):** During Stage 3 centralized blind verification,
  audit of `harness/c11_slot3_quic_bio.c` removed an inline `qs->acked_stop_sending ||` disjunction
  in `eval_h12` and scoped the `H12` vector suite strictly to streams with an active receive part
  (`recv_state` in `1..6` across unidirectional and closed-send bidirectional streams), ensuring
  `eval_h12` reads `qs->ready_for_gc` directly from OpenSSL's `ossl_quic_stream_map_update_state()`
  with zero inline guard logic.

### 4.2 Isolated `TemporaryDirectory()` `12/12` CVE-Reintroduction & Disjoint Harbor Seeds

Running `rc trust-audit cve-reintro . --spec artifacts/cve_reintro_spec.json --pretty` reverts each
surgical patch (`patches/H01.diff`..`patches/H12.diff`, including generated `cipher_aes_gcm_siv.inc`
for `H03` and QUIC header rebuilds for `H09`/`H11`) inside an ephemeral `TemporaryDirectory()`,
relinks the corresponding ASan+UBSan slot binary, and confirms **`12 / 12` `PASS_BUG_CAUGHT`**
(`silent_pass_mirages = 0`, `compile_errors = 0`, **`live_repo_unchanged = true`**;
`artifacts/rc_cve_reintro_receipt.json`).

In addition, `scripts/emit_exports.py` emits:
- **`artifacts/hf_bug_injection_export.json`:** `12` schema-homogeneous v1.3 C11 bug-injection rows
  (`H01`–`H12`, `language = "c"`, `license = "MIT"`, `embargo_status = "clear_public_patched_upstream"`,
  3-way LF `patch_sha256` parity).
- **`artifacts/codecert_bench_seeds.json`:** `4` strictly disjoint Harbor benchmark seeds (`0` CVE
  overlap with `H01`–`H12`, all `8` `target_symbols` live-grep verified present at `openssl-4.1.1`
  HEAD):
  - **`S1` (`CVE-2026-123780`, `ssl/statem/statem_srvr.c`):** Bound ECH inner transcript across repeated ClientHellos (`tls_process_client_hello`, `tls_early_post_process_client_hello`).
  - **`S2` (`CVE-2026-35191`, `ssl/quic/quic_{port,rx_depack}.c`):** Avoid double-counting datagram length on unvalidated QUIC connections (`port_rx_pre`, `ossl_quic_handle_frames`).
  - **`S3` (`CVE-2026-88823`, `providers/implementations/ciphers/cipher_aes_gcm_siv{,_hw}.c`):** AES-GCM-SIV zero-length update and stale AAD state clear (`ossl_aes_gcm_siv_cipher`, `aes_gcm_siv_aad`, `aes_gcm_siv_cipher`).
  - **`S4` (`CVE-2026-121482`, `crypto/x509/x509_vfy.c`):** Bound `crl_crldp_check` quadratic CPU amplification during X.509 CRLDP verification.

---

## 5. Anti-Goodhart Dual-TCB Summary & Limitations

Post-freeze Dual-TCB auditing (`scripts/trust_audit.py --repo . --self-test --write artifacts/trust_boundary_report.json`,
`63` code files; full breakdown and `+76`-LOC `rc trust-audit boundary` reconciliation in
[`docs/TRUSTED_BASE.md`](TRUSTED_BASE.md)) establishes:

- **Stratum 1 — Tier-1 Security Spec (`SecuritySpec.lean`):** **`82`** LOC (**`1.2202%`** of `6,720`
  project-owned LOC `<= 5.00%`; `0` Lean holes, `0` dangerous C calls, `0` forbidden Python calls).
- **Stratum 2 — Tier-2 Executable Models (`4` files):** **`512`** LOC (`7.6190%`; combined Tier-1 +
  Tier-2 manual audit surface = `594 / 6,720 = 8.8393%`).
- **Stratum 3 — Disjoint Lean Proofs (`45` files):** **`1,240`** LOC (`18.4524%`).
- **Stratum 4 — Safe Host Code (`4` C11 `2,176` LOC + `8` Python `2,710` LOC):** **`4,886`** LOC (`72.7083%`).
- **4-Strata Project-Owned Sum:** `82 + 512 + 1,240 + 4,886 = 6,720` LOC (`100.0000%`,
  `anti_goodhart_vendor_excluded = true`).
- **5-Strata Full-Repo Sum (+ Stratum 5 Vendored Canon `2,625` LOC):** **`9,345`** LOC (full-repo
  Tier-1 ratio `0.8775%`, informational only), plus `8/8` hard-negative self-test checks passing.

**Limitations:** (1) Lean proofs verify source-level models rather than machine code emitted by
`clang 18.1.3`; compiler codegen, ASan/UBSan runtime, and Linux libc remain in the execution TCB.
(2) `166/166` differential parity and `12/12` TempDir CVE-reintroduction kills empirically ground
the Tier-2 models against `openssl-4.1.1` but are not an automatic C11-to-Lean syntactic refinement
proof. (3) One invariant (`H06`, `check_dane_pkeys`) uses `#include "crypto/x509/x509_vfy.c"` to
invoke a file-`static` C function without modifying upstream source. (4) Assembly fast paths
(`no-asm`), constant-time side channels, FIPS boundary checks, and multi-threaded `SSL_CTX` races
are outside scope.

---

## References

[1] L. de Moura and S. Ullrich, "The Lean 4 Theorem Prover and Programming Language," in *Automated Deduction – CADE 28*, Lecture Notes in Computer Science, vol. 12699, pp. 625–635, 2021. DOI: `https://doi.org/10.1007/978-3-030-79876-5_37`

[2] K. Serebryany, D. Bruening, A. Potapenko, and D. Vyukov, "AddressSanitizer: A Fast Address Sanity Checker," in *Proceedings of the 2012 USENIX Annual Technical Conference (USENIX ATC '12)*, pp. 309–318, 2012.

[3] D. Harkins, "Synthetic Initialization Vector (SIV) Authenticated Encryption Using the Advanced Encryption Standard (AES)," IETF RFC 5297, October 2008. DOI: `https://doi.org/10.17487/RFC5297`

[4] S. Gueron, A. Langley, and Y. Lindell, "AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption," IETF RFC 8452, April 2019. DOI: `https://doi.org/10.17487/RFC8452`

[5] P. Hoffman and J. Schlyter, "The DNS-Based Authentication of Named Entities (DANE) Transport Layer Security (TLS) Protocol: TLSA," IETF RFC 6698, August 2012. DOI: `https://doi.org/10.17487/RFC6698`

[6] E. Rescorla, "The Transport Layer Security (TLS) Protocol Version 1.3," IETF RFC 8446, August 2018. DOI: `https://doi.org/10.17487/RFC8446`

[7] J. Iyengar and M. Thomson, "QUIC: A UDP-Based Multiplexed and Secure Transport," IETF RFC 9000, May 2021. DOI: `https://doi.org/10.17487/RFC9000`

---

## Attribution & Non-Affiliation Disclaimer

Independent personal research by **Jordan D. Endres** (`Independent Researcher`, Madison, WI ·
ORCID `0009-0007-1081-324X` · [`jordanendres.com`](https://jordanendres.com)) with AI assistance
from **Gemini Helium (XHigh)** (Stage 1–2 seam/peer implementation) and **Gemini 4 Neon (XHigh)**
(Stage 3 centralized verification); all Pure-`Init` Lean `4.37.0` proofs, `BugInjection/`
disproofs, `lean/neg/` kernel refutations, live C11 ASan+UBSan differential parity runs, isolated
`TemporaryDirectory()` CVE-reintroduction runs, and `5/5` independent kernel replays were
independently machine-verified. Not affiliated with, endorsed by, or sponsored by the OpenSSL
Software Foundation, Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature / Nature
Portfolio.
