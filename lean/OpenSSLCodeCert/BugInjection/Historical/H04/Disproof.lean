/-
  OpenSSLCodeCert.BugInjection.Historical.H04.Disproof — Reverted H04 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, <= {propext}).
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.BugInjection.Historical.H04.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H04

open OpenSSLCodeCert.Spec

theorem buggy_not_safe : ¬ EcKeyGroupOrderSafe buggyEcKeyGroupOrder := by
  intro hSafe
  have hReject := (hSafe false witnessOrder).1 (Or.inr witness_order_le_one)
  rw [buggy_accepts_order_one] at hReject
  exact Bool.noConfusion hReject

end OpenSSLCodeCert.BugInjection.Historical.H04
