/-
  H08 (CVE-2026-120665) Non-Vacuity Proof
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.Spec.Slot2TlsX509
import OpenSSLCodeCert.Proofs.Slot2TlsX509
import OpenSSLCodeCert.BugInjection.Historical.H08.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H08

open OpenSSLCodeCert.Spec
open OpenSSLCodeCert.Spec.Slot2TlsX509
open OpenSSLCodeCert.Proofs.Slot2TlsX509

theorem non_vacuity_exists : ∃ fn, EchHrrFallbackSafe fn :=
  ⟨echHrrDecision, echHrrDecision_safe⟩

theorem non_vacuity_distinguishes :
    echHrrDecision true false true ≠ buggyEchHrrDecision true false true := by
  decide

end OpenSSLCodeCert.BugInjection.Historical.H08
