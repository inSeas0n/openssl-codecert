/-
  OpenSSLCodeCert.BugInjection.Historical.H03.Disproof — Reverted H03 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, <= {propext}).
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.BugInjection.Historical.H03.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H03

open OpenSSLCodeCert.Spec

theorem buggy_not_safe : ¬ AesGcmSivIvLenSafe buggyAesGcmSivIvLen := by
  intro hSafe
  have hReject := (hSafe true witnessIvLen).1 rfl witness_ivlen_ne_12
  rw [buggy_accepts_ivlen_8] at hReject
  exact Bool.noConfusion hReject

end OpenSSLCodeCert.BugInjection.Historical.H03
