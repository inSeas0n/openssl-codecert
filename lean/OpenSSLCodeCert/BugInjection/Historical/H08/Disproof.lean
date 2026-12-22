/-
  H08 (CVE-2026-120665) Formal Disproof of Pre-Patch Behavior
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.BugInjection.Historical.H08.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H08

open OpenSSLCodeCert.Spec

theorem disproof_buggy_not_safe : ¬ EchHrrFallbackSafe buggyEchHrrDecision := by
  intro hsafe
  have h := (hsafe true false true).1 rfl (by decide)
  exact absurd h (by decide)

end OpenSSLCodeCert.BugInjection.Historical.H08
