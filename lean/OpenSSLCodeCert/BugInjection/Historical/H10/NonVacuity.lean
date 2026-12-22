/-
  OpenSSLCodeCert.BugInjection.Historical.H10.NonVacuity — CVE-2026-88822
-/
import OpenSSLCodeCert.Proofs.Slot3QuicBio
import OpenSSLCodeCert.BugInjection.Historical.H10.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H10

/-- Witness non-vacuity: reverted `bss_dgram.c` accepts an uninitialized `BIO_ADDR`. -/
theorem witness_nonvacuous :
    ∃ zeroed passed sz,
      zeroed = false ∧ sz ≤ passed ∧ buggyDgramDetectPeerAddr zeroed passed sz = true :=
  ⟨witnessXaddrZeroed, witnessPassedLen, witnessBioAddrSize, rfl, Nat.le_refl 28, rfl⟩

/-- Clean Tier-1 satisfiability witness for `DgramDetectPeerAddrSafe`. -/
theorem spec_satisfiable : ∃ fn, OpenSSLCodeCert.Spec.DgramDetectPeerAddrSafe fn :=
  ⟨OpenSSLCodeCert.Spec.Slot3QuicBio.dgramDetectPeerAddrModel,
   OpenSSLCodeCert.Proofs.Slot3QuicBio.dgramDetectPeerAddr_safe⟩

end OpenSSLCodeCert.BugInjection.Historical.H10
