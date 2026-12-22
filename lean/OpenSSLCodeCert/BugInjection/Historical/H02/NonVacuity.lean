/-
  OpenSSLCodeCert.BugInjection.Historical.H02.NonVacuity — Clean Model Non-Vacuity (CVE-2026-120666)
  Pure-Init Lean 4.37.0 (0 sorry, <= {propext}).
-/
import OpenSSLCodeCert.Proofs.Slot1Crypto

namespace OpenSSLCodeCert.BugInjection.Historical.H02

open OpenSSLCodeCert.Spec
open OpenSSLCodeCert.Spec.Slot1Crypto
open OpenSSLCodeCert.Proofs.Slot1Crypto

theorem clean_accepts_aad_before_payload : aesSivAadOrderCheck true false false = true := rfl

theorem clean_accepts_payload : aesSivAadOrderCheck true true false = true := rfl

theorem clean_accepts_final : aesSivAadOrderCheck false false true = true := rfl

theorem clean_rejects_post_payload_aad : aesSivAadOrderCheck true false true = false := rfl

theorem spec_satisfiable : ∃ fn, AesSivAadOrderSafe fn :=
  ⟨aesSivAadOrderCheck, aesSivAadOrder_safe⟩

end OpenSSLCodeCert.BugInjection.Historical.H02
