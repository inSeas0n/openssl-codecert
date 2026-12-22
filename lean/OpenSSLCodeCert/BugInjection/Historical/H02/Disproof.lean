/-
  OpenSSLCodeCert.BugInjection.Historical.H02.Disproof — Reverted H02 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, <= {propext}).
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.BugInjection.Historical.H02.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H02

open OpenSSLCodeCert.Spec

theorem buggy_not_safe : ¬ AesSivAadOrderSafe buggyAesSivAadOrder := by
  intro hSafe
  have hReject := (hSafe true false true).1 rfl rfl rfl
  rw [buggy_accepts_aad_after_payload] at hReject
  exact Bool.noConfusion hReject

end OpenSSLCodeCert.BugInjection.Historical.H02
