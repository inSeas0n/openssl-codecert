/-
  H07 (CVE-2026-35190) Non-Vacuity Proof
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.Spec.Slot2TlsX509
import OpenSSLCodeCert.Proofs.Slot2TlsX509
import OpenSSLCodeCert.BugInjection.Historical.H07.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H07

open OpenSSLCodeCert.Spec
open OpenSSLCodeCert.Spec.Slot2TlsX509
open OpenSSLCodeCert.Proofs.Slot2TlsX509

theorem non_vacuity_exists : ∃ fn, SuiteBKeyShareTupleSafe fn :=
  ⟨suiteBKeyShareWalk, suiteBKeyShareWalk_safe⟩

theorem non_vacuity_distinguishes :
    suiteBKeyShareWalk 2 [2, 2] ≠ buggySuiteBKeyShareWalk 2 [2, 2] := by
  decide

end OpenSSLCodeCert.BugInjection.Historical.H07
