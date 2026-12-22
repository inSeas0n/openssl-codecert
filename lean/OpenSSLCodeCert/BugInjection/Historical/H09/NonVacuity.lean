/-
  OpenSSLCodeCert.BugInjection.Historical.H09.NonVacuity — CVE-2026-95691
-/
import OpenSSLCodeCert.Proofs.Slot3QuicBio
import OpenSSLCodeCert.BugInjection.Historical.H09.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H09

/-- Witness non-vacuity: reverted rstream permits `read` while `range_locked = true`. -/
theorem witness_nonvacuous :
    ∃ locked op, locked = true ∧ op = 0 ∧ buggyQuicRstreamLock locked op = true :=
  ⟨witnessLocked, witnessOp, rfl, rfl, rfl⟩

/-- Clean Tier-1 satisfiability witness for `QuicRstreamLockSafe`. -/
theorem spec_satisfiable : ∃ fn, OpenSSLCodeCert.Spec.QuicRstreamLockSafe fn :=
  ⟨OpenSSLCodeCert.Spec.Slot3QuicBio.quicRstreamLockModel,
   OpenSSLCodeCert.Proofs.Slot3QuicBio.quicRstreamLock_safe⟩

end OpenSSLCodeCert.BugInjection.Historical.H09
