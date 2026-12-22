/-
  OpenSSLCodeCert.BugInjection.Historical.H03.NonVacuity — Clean Model Non-Vacuity (CVE-2026-95692)
  Pure-Init Lean 4.37.0 (0 sorry, <= {propext}).
-/
import OpenSSLCodeCert.Proofs.Slot1Crypto

namespace OpenSSLCodeCert.BugInjection.Historical.H03

open OpenSSLCodeCert.Spec
open OpenSSLCodeCert.Spec.Slot1Crypto
open OpenSSLCodeCert.Proofs.Slot1Crypto

theorem clean_accepts_ivlen_12 : aesGcmSivIvLenCheck true 12 = true := rfl

theorem clean_accepts_noparam : aesGcmSivIvLenCheck false 0 = true := rfl

theorem nonvac_rejects_ivlen_8 : aesGcmSivIvLenCheck true 8 = false := by
  decide

theorem clean_rejects_ivlen_16 : aesGcmSivIvLenCheck true 16 = false := by
  decide

theorem spec_satisfiable : ∃ fn, AesGcmSivIvLenSafe fn :=
  ⟨aesGcmSivIvLenCheck, aesGcmSivIvLen_safe⟩

end OpenSSLCodeCert.BugInjection.Historical.H03
