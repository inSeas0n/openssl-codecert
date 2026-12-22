/-
  OpenSSLCodeCert.BugInjection.Historical.H12.NonVacuity — CVE-2026-124709
-/
import OpenSSLCodeCert.Proofs.Slot3QuicBio
import OpenSSLCodeCert.BugInjection.Historical.H12.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H12

/-- Witness non-vacuity: reverted `qsm_ready_for_gc` refuses to GC a `RESET_RECVD` stream. -/
theorem witness_nonvacuous :
    ∃ stopAcked st,
      stopAcked = false ∧ st = 5 ∧ buggyQuicStreamGcTerminal stopAcked st = false :=
  ⟨witnessStopAcked, witnessRecvState, rfl, rfl, rfl⟩

/-- Clean Tier-1 satisfiability witness for `QuicStreamGcTerminalSafe`. -/
theorem spec_satisfiable : ∃ fn, OpenSSLCodeCert.Spec.QuicStreamGcTerminalSafe fn :=
  ⟨OpenSSLCodeCert.Spec.Slot3QuicBio.quicStreamGcTerminalModel,
   OpenSSLCodeCert.Proofs.Slot3QuicBio.quicStreamGcTerminal_safe⟩

end OpenSSLCodeCert.BugInjection.Historical.H12
