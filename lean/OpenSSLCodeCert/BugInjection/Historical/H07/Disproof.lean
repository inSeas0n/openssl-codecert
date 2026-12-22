/-
  H07 (CVE-2026-35190) Formal Disproof of Pre-Patch Behavior
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.BugInjection.Historical.H07.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H07

open OpenSSLCodeCert.Spec

theorem disproof_buggy_not_safe : ¬ SuiteBKeyShareTupleSafe buggySuiteBKeyShareWalk := by
  intro hsafe
  have h := (hsafe 2 [2, 2]).1 (by decide)
  exact absurd h (by decide)

end OpenSSLCodeCert.BugInjection.Historical.H07
