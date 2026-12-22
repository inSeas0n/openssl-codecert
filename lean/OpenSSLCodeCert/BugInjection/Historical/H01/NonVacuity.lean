/-
  OpenSSLCodeCert.BugInjection.Historical.H01.NonVacuity — Clean Model Non-Vacuity (CVE-2026-120667)
  Pure-Init Lean 4.37.0 (0 sorry, <= {propext}).
-/
import OpenSSLCodeCert.Proofs.Slot1Crypto

namespace OpenSSLCodeCert.BugInjection.Historical.H01

open OpenSSLCodeCert.Spec
open OpenSSLCodeCert.Spec.Slot1Crypto
open OpenSSLCodeCert.Proofs.Slot1Crypto

theorem clean_accepts_save_64 : asn1EncLenCheck 64 false false false = true := by
  decide

theorem clean_accepts_restore_int_max : asn1EncLenCheck intMax false true false = true := by
  decide

theorem clean_rejects_save_zero : asn1EncLenCheck 0 false false false = false := by
  decide

theorem clean_rejects_save_int_max_plus_1 : asn1EncLenCheck 2147483648 false false false = false := by
  decide

theorem spec_satisfiable : ∃ fn, Asn1EncLenSafe fn :=
  ⟨asn1EncLenCheck, asn1EncLen_safe⟩

end OpenSSLCodeCert.BugInjection.Historical.H01
