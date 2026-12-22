/-
  H06 (CVE-2026-84786) Bug-Injection Witness
  Pre-patch `check_dane_pkeys` computed `num - 1` without clamping `num = 0` or asserting `cert != NULL`.
-/
import OpenSSLCodeCert.Spec.SecuritySpec

namespace OpenSSLCodeCert.BugInjection.Historical.H06

open OpenSSLCodeCert.Spec

/-- Pre-patch buggy model: returns `false` on `numUntrusted = 0` (indexes `sk_X509_value(chain, -1)`)
    and fails to reject `certNonNull = false` when `chainLen > 0`. -/
def buggyDanePkeysCheck (numUntrusted chainLen : Nat) (_certNonNull : Bool) : Bool :=
  decide (0 < numUntrusted ∧ numUntrusted - 1 < chainLen)

theorem witness_eval :
    buggyDanePkeysCheck 0 1 true = false := rfl

theorem witness_npe_eval :
    buggyDanePkeysCheck 1 1 false = true := rfl

end OpenSSLCodeCert.BugInjection.Historical.H06
