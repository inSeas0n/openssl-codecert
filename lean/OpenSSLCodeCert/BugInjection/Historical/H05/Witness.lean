/-
  H05 (CVE-2026-107493) Bug-Injection Witness
  Pre-patch `PEM_X509_INFO_read_bio_ex` freed every item in `ret` (including caller-owned entries).
-/
import OpenSSLCodeCert.Spec.SecuritySpec

namespace OpenSSLCodeCert.BugInjection.Historical.H05

open OpenSSLCodeCert.Spec

/-- Pre-patch buggy model: on error (`ok = false`), frees all elements including caller items (`0`). -/
def buggyPemStackFinalCnt (_hasCallerStack : Bool) (preserveCnt pushedCnt : Nat) (ok : Bool) : Nat :=
  if ok then preserveCnt + pushedCnt else 0

theorem witness_eval :
    buggyPemStackFinalCnt true 1 0 false = 0 := rfl

theorem witness_expected_clean :
    (1 : Nat) ≠ buggyPemStackFinalCnt true 1 0 false := by
  decide

end OpenSSLCodeCert.BugInjection.Historical.H05
