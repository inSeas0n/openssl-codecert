/-
  H08 (CVE-2026-120665) Bug-Injection Witness
  Pre-patch `tls_process_server_hello` failed to reject HRR-reject + SH-accept mismatches
  and ran the `public_name` fallback a second time after a rejecting HRR.
-/
import OpenSSLCodeCert.Spec.SecuritySpec

namespace OpenSSLCodeCert.BugInjection.Historical.H08

open OpenSSLCodeCert.Spec

/-- Pre-patch buggy model: accepts SH even when HRR rejected (`afterHrr = true, hrrAcc = false, shAcc = true`)
    and repeats fallback (`2`) when both HRR and SH reject (`afterHrr = true, hrrAcc = false, shAcc = false`). -/
def buggyEchHrrDecision (afterHrr hrrAcc shAcc : Bool) : Nat :=
  if shAcc then 1
  else if afterHrr && hrrAcc then 0
  else 2

theorem witness_mismatch_eval :
    buggyEchHrrDecision true false true = 1 := rfl

theorem witness_double_fallback_eval :
    buggyEchHrrDecision true false false = 2 := rfl

end OpenSSLCodeCert.BugInjection.Historical.H08
