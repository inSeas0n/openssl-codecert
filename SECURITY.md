# Security Policy & Coordinated Disclosure (`OpenSSLCodeCert`)

## Scope of Verification

`OpenSSLCodeCert` formally verifies **already-patched historical advisories** in the pinned upstream
release **`openssl/openssl` tag `openssl-4.1.1`** (commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`,
released `2026-12-01`, `Apache-2.0`) across `12` core C11 advisories (`H01`–`H12`) and `4` disjoint
benchmark seeds (`S1`–`S4`).

- No zero-day exploits, weaponized payloads, or unpatched denial-of-service scripts are shipped in
  this repository.
- All historical bug-reintroduction diffs under `patches/` revert already-patched 2026 CVEs
  exclusively inside ephemeral `TemporaryDirectory()` copies during local audit verification
  (`live_repo_unchanged == true`).

## Upstream OpenSSL Vulnerability Disclosure Policy

If any verification run or downstream user ever encounters a previously undisclosed security defect
in `openssl/openssl`:

1. **Follow the OpenSSL Security Policy verbatim:**
   - Official security policy: <https://openssl-library.org/policies/secpolicy.html>
   - Private security reporting contact: `openssl-security@openssl.org`
2. **Submit only human-verified, minimal root-cause reports:** Never submit unverified scanner
   output, crash payloads, or automated speculation.
3. **Defensive Auto-Embargo Policy (W6):** If local live audit (`scripts/audit_live_openssl.py`) or
   parity verification (`harness/c11_parity_runner.py`) against clean `openssl-4.1.1` detects any
   unexpected sanitizer error or invariant breach (`auto_embargo_latched == true` or
   `zero_day_embargo_triggered == true`), this project immediately halts public export (`hf_n == 0`,
   `remotes == 0`, zero `git push`) and retains only a benign static witness and minimal remediation
   diff locally pending coordinated upstream disclosure.

## Reporting Issues in `OpenSSLCodeCert` Itself

For bugs, soundness issues, or TCB discrepancies in `OpenSSLCodeCert`'s Lean 4 proofs, C11
harnesses, or audit scripts, contact **Jordan D. Endres** (`jdendres93@gmail.com`).

---

*Independent personal research by Jordan D. Endres (`Independent Researcher`, Madison, WI; ORCID
`0009-0007-1081-324X`). Not affiliated with, endorsed by, or sponsored by the OpenSSL Software
Foundation, Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature / Nature Portfolio.*
