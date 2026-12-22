/-
  OpenSSLCodeCert.BugInjection.Historical.H01.Disproof — Reverted H01 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, <= {propext}).
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.BugInjection.Historical.H01.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H01

open OpenSSLCodeCert.Spec

theorem buggy_not_safe : ¬ Asn1EncLenSafe buggyAsn1EncLen := by
  intro hSafe
  have hReject := (hSafe witnessRestoreLen false true false).2.2.1 rfl
    (Or.inr (Or.inr witness_restore_gt_int_max))
  rw [buggy_accepts_oversized_restore] at hReject
  exact Bool.noConfusion hReject

end OpenSSLCodeCert.BugInjection.Historical.H01
