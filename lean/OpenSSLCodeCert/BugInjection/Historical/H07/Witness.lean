/-
  H07 (CVE-2026-35190) Bug-Injection Witness
  Pre-patch `tls_parse_ctos_key_share` lacked `number_of_groups_in_tuple > srvr_groups_remaining`,
  and `tls1_get_group_tuples` returned configured tuples instead of Suite B tuples.
-/
import OpenSSLCodeCert.Spec.SecuritySpec

namespace OpenSSLCodeCert.BugInjection.Historical.H07

open OpenSSLCodeCert.Spec

/-- Pre-patch buggy model: skips the remaining-groups guard and proceeds past `suiteb_curves[]`. -/
def buggySuiteBKeyShareWalk (_srvrGroups : Nat) (_tuples : List Nat) : Bool := true

theorem witness_eval :
    buggySuiteBKeyShareWalk 2 [2, 2] = true := rfl

theorem witness_exceeds_bounds :
    2 < listSum [2, 2] := by
  decide

end OpenSSLCodeCert.BugInjection.Historical.H07
