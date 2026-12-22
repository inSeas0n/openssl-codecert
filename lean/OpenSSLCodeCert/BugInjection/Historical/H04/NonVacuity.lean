/-
  OpenSSLCodeCert.BugInjection.Historical.H04.NonVacuity — Clean Model Non-Vacuity (CVE-2026-107496)
  Pure-Init Lean 4.37.0 (0 sorry, <= {propext}).
-/
import OpenSSLCodeCert.Proofs.Slot1Crypto

namespace OpenSSLCodeCert.BugInjection.Historical.H04

open OpenSSLCodeCert.Spec
open OpenSSLCodeCert.Spec.Slot1Crypto
open OpenSSLCodeCert.Proofs.Slot1Crypto

theorem clean_accepts_order_2 : ecKeyGroupOrderCheck false 2 = true := by
  decide

theorem clean_accepts_order_257 : ecKeyGroupOrderCheck false 257 = true := by
  decide

theorem clean_rejects_order_0 : ecKeyGroupOrderCheck false 0 = false := by
  decide

theorem clean_rejects_order_1 : ecKeyGroupOrderCheck false 1 = false := by
  decide

theorem clean_rejects_neg_order : ecKeyGroupOrderCheck true 7 = false := rfl

theorem spec_satisfiable : ∃ fn, EcKeyGroupOrderSafe fn :=
  ⟨ecKeyGroupOrderCheck, ecKeyGroupOrder_safe⟩

end OpenSSLCodeCert.BugInjection.Historical.H04
