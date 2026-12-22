/-
  OpenSSLCodeCert.BugInjection.Historical.H10.Disproof — CVE-2026-88822
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.BugInjection.Historical.H10.Witness

namespace OpenSSLCodeCert.BugInjection.Historical.H10

/-- Disproof: reverted `bss_dgram.c` violates `DgramDetectPeerAddrSafe`. -/
theorem buggy_violates_spec :
    ¬ OpenSSLCodeCert.Spec.DgramDetectPeerAddrSafe buggyDgramDetectPeerAddr := by
  intro h
  have hbad : buggyDgramDetectPeerAddr false 28 28 = false := (h false 28 28).1 rfl
  exact Bool.noConfusion hbad

end OpenSSLCodeCert.BugInjection.Historical.H10
