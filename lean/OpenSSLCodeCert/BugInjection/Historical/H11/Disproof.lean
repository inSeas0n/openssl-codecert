/-
  OpenSSLCodeCert.BugInjection.Historical.H11.Disproof — CVE-2026-107494
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.BugInjection.Historical.H11.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H11

/-- Disproof: reverted `quic_channel.c` violates `QuicRetireConnIdSafe`. -/
theorem buggy_violates_spec :
    ¬ OpenSSLCodeCert.Spec.QuicRetireConnIdSafe buggyQuicRetireConnId := by
  intro h
  have hbad : buggyQuicRetireConnId 5 5 5 0 = false := (h 5 5 5 0).2.1 rfl
  exact Bool.noConfusion hbad

end OpenSSLCodeCert.BugInjection.Historical.H11
