/-
  H06 (CVE-2026-84786) Formal Disproof of Pre-Patch Behavior
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.BugInjection.Historical.H06.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H06

open OpenSSLCodeCert.Spec

theorem disproof_buggy_not_safe : ¬ DanePkeysIndexSafe buggyDanePkeysCheck := by
  intro hsafe
  have h := (hsafe 0 1 true).2.2.1 rfl Nat.zero_lt_one rfl
  exact absurd h (by decide)

end OpenSSLCodeCert.BugInjection.Historical.H06
