/-
  H05 (CVE-2026-107493) Formal Disproof of Pre-Patch Behavior
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.BugInjection.Historical.H05.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H05

open OpenSSLCodeCert.Spec

theorem disproof_buggy_not_safe : ¬ PemCallerStackSafe buggyPemStackFinalCnt := by
  intro hsafe
  have h := (hsafe true 1 0 false).2.1 rfl rfl
  exact absurd h (by decide)

end OpenSSLCodeCert.BugInjection.Historical.H05
