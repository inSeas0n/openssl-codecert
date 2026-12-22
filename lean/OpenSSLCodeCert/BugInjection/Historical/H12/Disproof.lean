/-
  OpenSSLCodeCert.BugInjection.Historical.H12.Disproof — CVE-2026-124709
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.BugInjection.Historical.H12.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H12

/-- Disproof: reverted `quic_stream_map.c` violates `QuicStreamGcTerminalSafe`. -/
theorem buggy_violates_spec :
    ¬ OpenSSLCodeCert.Spec.QuicStreamGcTerminalSafe buggyQuicStreamGcTerminal := by
  intro h
  have hbad : buggyQuicStreamGcTerminal false 5 = true :=
    (h false 5).1 (Or.inr (Or.inr (Or.inr (Or.inl rfl))))
  exact Bool.noConfusion hbad

end OpenSSLCodeCert.BugInjection.Historical.H12
