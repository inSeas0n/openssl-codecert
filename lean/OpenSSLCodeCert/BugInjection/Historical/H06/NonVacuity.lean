/-
  H06 (CVE-2026-84786) Non-Vacuity Proof
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.Spec.Slot2TlsX509
import OpenSSLCodeCert.Proofs.Slot2TlsX509
import OpenSSLCodeCert.BugInjection.Historical.H06.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H06

open OpenSSLCodeCert.Spec
open OpenSSLCodeCert.Spec.Slot2TlsX509
open OpenSSLCodeCert.Proofs.Slot2TlsX509

theorem non_vacuity_exists : ∃ fn, DanePkeysIndexSafe fn :=
  ⟨danePkeysCheck, danePkeysCheck_safe⟩

theorem non_vacuity_distinguishes :
    danePkeysCheck 0 1 true ≠ buggyDanePkeysCheck 0 1 true := by
  decide

end OpenSSLCodeCert.BugInjection.Historical.H06
