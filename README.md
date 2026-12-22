<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
    <img alt="OpenSSLCodeCert v1.0.0: Pure-Init Lean 4.37.0 and C11 ASan/UBSan Real-Code Formal Verification Suite for openssl/openssl openssl-4.1.1" src="assets/hero-light.svg" width="100%">
  </picture>
</p>

<!-- fleet:constellation:start -->
> **[@inSeas0n Research Constellation](https://github.com/inSeas0n)** · [Pillar III · Formal Verification & Silicon](https://jordanendres.com/systems) · Related: [`constellation-core`](https://doi.org/10.5281/zenodo.25484247) · [`valkey-codecert`](https://doi.org/10.5281/zenodo.25482274) · [Agent Index](llms.txt) · [Security Policy](SECURITY.md)
<!-- fleet:constellation:end -->

# OpenSSLCodeCert: Pure-Init Lean 4.37.0 & C11 ASan/UBSan Real-Code Formal Verification Suite for `openssl/openssl` (`openssl-4.1.1`)

[![Lean 4.37.0](https://img.shields.io/badge/Lean-4.37.0%20Pure--Init-1A73E8)](lean/lean-toolchain)
[![Palomar 5/5](https://img.shields.io/badge/Palomar-5%2F5%20Kernels-0D7A44)](comparator.json)
[![C11 Parity](https://img.shields.io/badge/C11%20ASan%2BUBSan-166%2F166%20(r%3D1.0)-7C3AED)](artifacts/c11_parity_receipt.json)
[![CVE Reintro](https://img.shields.io/badge/TempDir%20CVE--Reintro-12%2F12%20Caught-0D7A44)](artifacts/rc_cve_reintro_receipt.json)
[![Dual TCB](https://img.shields.io/badge/Tier--1%20Dual%20TCB-1.2202%25-C5221F)](docs/TRUSTED_BASE.md)
[![License](https://img.shields.io/badge/License-MIT%20%7C%20CC0%20%7C%20CC--BY--4.0-465366)](LICENSE)

Pure-`Init` Lean `4.37.0` (`0` Mathlib, `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`)
real-code formal verification and non-vacuity disproof suite targeting **`openssl/openssl`** pinned
read-only at release tag **`openssl-4.1.1`** (`e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`, `2026-12-01`,
`Apache-2.0`). Part of the `@inSeas0n` Research Constellation alongside [`valkey-codecert`](https://doi.org/10.5281/zenodo.25482274),
consuming verbatim vendored **`ConstellationCore v1.2.0`** (`ByteSec`, `Protocol`, `CertComb`) and
bridging Lean `4.37.0` models directly to live zero-asm C11 `libssl.a`/`libcrypto.a` compiled under
WSL2 `clang 18.1.3` ASan+UBSan (`CLEAR_PUBLIC_PATCHED_UPSTREAM`, `auto_embargo_latched = false`).

## Key Verified Results

| Gate | Measured Result | Artifact / Command |
|---|---|---|
| **Lean 4.37.0 Proof Tower (`lean/`)** | **161 / 161** Lake jobs (`51` positive modules: `50` project + `1` vendored `ConstellationCore v1.2.0`), **103** project public theorems (`82 []`, `21 [propext]`, `0` choice/`Quot.sound`/`sorryAx`) + **130** canon = **233** public total | `cd lean && lake build` · [`lean/VerifyAxioms.lean`](lean/VerifyAxioms.lean) |
| **Palomar `Challenge.lean` 5-Kernel Replay** | **5 / 5 kernels** (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`), **28** anonymous `example`s, **34** `#guard_msgs` pins (`25 []`, `9 [propext]`) | [`comparator.json`](comparator.json) · [`lean/Challenge.lean`](lean/Challenge.lean) |
| **Live C11 ASan+UBSan Parity** | **166 / 166** Lean-emitted vectors (`85` accept / `81` reject, `agreement_rate = 1.0`, `pearson_r = 1.0`, `0` ASan/UBSan errors) across 3 disjoint slot binaries | [`artifacts/c11_parity_receipt.json`](artifacts/c11_parity_receipt.json) · [`harness/c11_parity_runner.py`](harness/c11_parity_runner.py) |
| **`BugInjection/` & Isolated CVE-Reintro** | **12 / 12** constructive disproofs (`0 sorry`) + **12 / 12 `PASS_BUG_CAUGHT`** in isolated `TemporaryDirectory()` (`live_repo_unchanged = true`; `5` public API, `6` linked internal, `1` TU include) | [`artifacts/rc_cve_reintro_receipt.json`](artifacts/rc_cve_reintro_receipt.json) · [`patches/`](patches/) |
| **Anti-Goodhart Dual TCB (`63` Code Files)** | **Tier-1:** `82` LOC (**`1.2202%`** `<= 5.00%` of `6,720` project LOC) · **Tier-2:** `512` LOC · **Proofs:** `1,240` LOC · **Safe Host:** `4,886` LOC · **Vendor (`2,625` LOC):** excluded (`9,345` full-repo, `0.8775%`) | [`docs/TRUSTED_BASE.md`](docs/TRUSTED_BASE.md) · [`artifacts/trust_boundary_report.json`](artifacts/trust_boundary_report.json) |
| **Negative Controls & Disjoint Exports** | **12 / 12** lowercase `lean/neg/neg_*.lean` kernel refutations (`rc = 1`); **8 / 8** hard-negative `trust_audit` self-tests; **18** pinned upstream files; **12** v1.3 HF rows + **4** disjoint Harbor seeds (`S1`–`S4`, `0` overlap) | [`scripts/verify_all.py`](scripts/verify_all.py) · [`docs/REPORT.md`](docs/REPORT.md) |

## `12 / 12` Certified Advisory Matrix (`openssl-4.1.1`)

| ID | Advisory | Upstream C11 Target | Harness Boundary | Canonical `WITNESS_*` Token (`12/12` Caught) |
| :---: | :--- | :--- | :---: | :--- |
| `H01` | `CVE-2026-120667` | `crypto/asn1/tasn_utl.c` | `linked_openssl_internal` | `WITNESS_H01_ASN1_ENC_LEN_INT_MAX` |
| `H02` | `CVE-2026-120666` | `providers/implementations/ciphers/cipher_aes_siv_hw.c` | `pure_public_api` | `WITNESS_H02_AES_SIV_AAD_AFTER_PAYLOAD` |
| `H03` | `CVE-2026-95692` | `providers/implementations/ciphers/cipher_aes_gcm_siv.{c,inc.in}` | `pure_public_api` | `WITNESS_H03_AES_GCM_SIV_INVALID_IVLEN` |
| `H04` | `CVE-2026-107496` | `crypto/ec/ec_key.c` | `pure_public_api` | `WITNESS_H04_EC_KEY_INVALID_GROUP_ORDER` |
| `H05` | `CVE-2026-107493` | `crypto/pem/pem_info.c` | `pure_public_api` | `WITNESS_H05_PEM_CALLER_STACK_CORRUPT` |
| `H06` | `CVE-2026-84786` | `crypto/x509/x509_vfy.c` | `sole_tu_include` | `WITNESS_H06_DANE_PKEYS_NEG_INDEX_NPE` |
| `H07` | `CVE-2026-35190` | `ssl/statem/extensions_srvr.c`, `ssl/t1_lib.c` | `linked_openssl_internal` | `WITNESS_H07_SUITEB_KEYSHARE_OOB_READ` |
| `H08` | `CVE-2026-120665` | `ssl/statem/statem_clnt.c` | `linked_openssl_internal` | `WITNESS_H08_ECH_HRR_FALLBACK_MISMATCH` |
| `H09` | `CVE-2026-95691` | `include/internal/quic_strm_reas.h`, `ssl/quic/quic_{rstream,strm_reas}.c` | `linked_openssl_internal` | `WITNESS_H09_QUIC_RSTREAM_RELOC_UAF` |
| `H10` | `CVE-2026-88822` | `crypto/bio/bss_dgram.c` | `pure_public_api` | `WITNESS_H10_BIO_DGRAM_UNINIT_PEER_ADDR` |
| `H11` | `CVE-2026-107494` | `include/internal/quic_channel.h`, `ssl/quic/quic_channel{.c,_local.h}` | `linked_openssl_internal` | `WITNESS_H11_QUIC_RETIRE_CONN_ID_BACKLOG` |
| `H12` | `CVE-2026-124709` | `ssl/quic/quic_stream_map.c` | `linked_openssl_internal` | `WITNESS_H12_QUIC_STREAM_MAP_TERMINAL_LEAK` |

## Quick Local Verification (`0 B` GPU)

```powershell
# Run from the repository root (`openssl-codecert/`)
$env:CUDA_VISIBLE_DEVICES = '-1'; $env:HIPPO_TELEMETRY = '0'; $env:CONNECTOME_DISABLE_LEDGER = '1'; $env:ELAN_NO_UPDATE = '1'; $env:PYTHONUTF8 = '1'
Push-Location lean; lake build; Pop-Location
python scripts/trust_audit.py --repo . --self-test --pretty
python scripts/verify_all.py --strict
uv run --no-project --with pytest pytest tests/ -v -p no:cacheprovider
```

## Attribution, Licensing & Non-Affiliation

- **Author:** Jordan D. Endres (`Independent Researcher`, Madison, WI · ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X) · [`jordanendres.com`](https://jordanendres.com))
- **AI Verification Assistance:** Developed with AI assistance from **Gemini Helium (XHigh)** (Stage 1–2 seam/peer implementation) and **Gemini 4 Neon (XHigh)** (Stage 3 centralized verification); all Lean `4.37.0` proofs, disproofs, negative controls, C11 ASan+UBSan parity checks, isolated TempDir CVE-reintroduction runs, and `5/5` kernel replays were independently machine-verified.
- **Licenses:** Code: [`MIT`](LICENSE) · Data & receipts: [`CC0-1.0`](LICENSE-DATA-CC0) · Documentation: [`CC-BY-4.0`](LICENSE-DOCS-CC-BY-4.0). Upstream `openssl/openssl` remains under `Apache-2.0`.
- **Affiliation Disclaimer:** Independent personal research by Jordan D. Endres; not affiliated with, endorsed by, or sponsored by the OpenSSL Software Foundation, Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature / Nature Portfolio.
