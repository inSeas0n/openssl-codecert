/-
  OpenSSLCodeCert.BugInjection.Historical.H09.Disproof — CVE-2026-95691
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.BugInjection.Historical.H09.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H09

/-- Disproof: reverted `quic_rstream.c` violates `QuicRstreamLockSafe`. -/
theorem buggy_violates_spec :
    ¬ OpenSSLCodeCert.Spec.QuicRstreamLockSafe buggyQuicRstreamLock := by
  intro h
  have hbad : buggyQuicRstreamLock true 0 = false := (h true 0).1 rfl rfl
  exact Bool.noConfusion hbad

end OpenSSLCodeCert.BugInjection.Historical.H09
