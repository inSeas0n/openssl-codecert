/-
  OpenSSLCodeCert.BugInjection.Historical.H11.NonVacuity — CVE-2026-107494
-/
import OpenSSLCodeCert.Proofs.Slot3QuicBio
import OpenSSLCodeCert.BugInjection.Historical.H11.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H11

/-- Witness non-vacuity: reverted channel queues `RETIRE_CONNECTION_ID` on duplicate `seq_num`. -/
theorem witness_nonvacuous :
    ∃ newSeq curSeq newRetire curRetire,
      newSeq = curSeq ∧ newRetire - curRetire ≤ 10 ∧
      buggyQuicRetireConnId newSeq curSeq newRetire curRetire = true :=
  ⟨witnessNewSeq, witnessCurSeq, witnessNewRetire, witnessCurRetire,
   rfl, by decide, rfl⟩

/-- Clean Tier-1 satisfiability witness for `QuicRetireConnIdSafe`. -/
theorem spec_satisfiable : ∃ fn, OpenSSLCodeCert.Spec.QuicRetireConnIdSafe fn :=
  ⟨OpenSSLCodeCert.Spec.Slot3QuicBio.quicRetireConnIdModel,
   OpenSSLCodeCert.Proofs.Slot3QuicBio.quicRetireConnId_safe⟩

end OpenSSLCodeCert.BugInjection.Historical.H11
