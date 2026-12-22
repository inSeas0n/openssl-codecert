/-
  H05 (CVE-2026-107493) Non-Vacuity Proof
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.Spec.Slot2TlsX509
import OpenSSLCodeCert.Proofs.Slot2TlsX509
import OpenSSLCodeCert.BugInjection.Historical.H05.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H05

open OpenSSLCodeCert.Spec
open OpenSSLCodeCert.Spec.Slot2TlsX509
open OpenSSLCodeCert.Proofs.Slot2TlsX509

theorem non_vacuity_exists : ∃ fn, PemCallerStackSafe fn :=
  ⟨pemStackFinalCnt, pemStackFinalCnt_safe⟩

theorem non_vacuity_distinguishes :
    pemStackFinalCnt true 1 0 false ≠ buggyPemStackFinalCnt true 1 0 false := by
  decide

end OpenSSLCodeCert.BugInjection.Historical.H05
