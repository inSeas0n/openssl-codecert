/-
  OpenSSLCodeCert.Spec.Slot2TlsX509 — Tier-2 Functional Model & Golden Vectors (Peer 2: H05–H08)
  Target: `openssl-4.1.1` (commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`), LP64 ABI.
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound, 0 native_decide).
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.Spec.VectorSchema
import Vendor.ConstellationCoreSingle

namespace OpenSSLCodeCert.Spec.Slot2TlsX509

open OpenSSLCodeCert.Spec
open OpenSSLCodeCert.Spec.VectorSchema
open ConstellationCore.Protocol

/-! ### H05 (`CVE-2026-107493`): `PEM_X509_INFO_read_bio_ex` caller-stack preservation -/

/-- Exact post-call stack item count model for `PEM_X509_INFO_read_bio_ex` (`crypto/pem/pem_info.c`).
    When `sk != NULL` (`hasCallerStack = true`), `preserve_cnt` is snapshotted at entry and any
    failure rolls back only entries pushed above `preserve_cnt` via `pop`+`free`. -/
def pemStackFinalCnt (hasCallerStack : Bool) (preserveCnt pushedCnt : Nat) (ok : Bool) : Nat :=
  let preserve := if hasCallerStack then preserveCnt else 0
  if ok then preserveCnt + pushedCnt else preserve

/-- Transition-system state for `PEM_X509_INFO_read_bio_ex` rollback modeling. -/
structure PemRollbackState where
  hasCallerStack : Bool
  preserveCnt : Nat
  currentCnt : Nat
  deriving Repr

/-- Rollback step modeling `while (sk_X509_INFO_num(ret) > preserve_cnt) X509_INFO_free(sk_X509_INFO_pop(ret))`. -/
def pemRollbackStep (s s' : PemRollbackState) : Prop :=
  s.preserveCnt < s.currentCnt ∧
  s' = { s with currentCnt := s.currentCnt - 1 }

/-- `ConstellationCore.Protocol.TransSys` instance for H05 stack rollback safety. -/
def pemRollbackSys (hasCaller : Bool) (preserve initial : Nat) : TransSys PemRollbackState where
  init s := s = ⟨hasCaller, preserve, initial⟩
  step := pemRollbackStep

/-! ### H06 (`CVE-2026-84786`): `check_dane_pkeys` DANE `2 1 0` index clamp & NULL guard -/

/-- Clamped chain index matching `ix = ctx->num_untrusted > 0 ? ctx->num_untrusted - 1 : 0`. -/
def danePkeysIndex (numUntrusted : Nat) : Nat :=
  if numUntrusted > 0 then numUntrusted - 1 else 0

/-- Exact `check_dane_pkeys` bounds + `ossl_assert(cert != NULL)` check (`crypto/x509/x509_vfy.c`). -/
def danePkeysCheck (numUntrusted chainLen : Nat) (certNonNull : Bool) : Bool :=
  let ix := danePkeysIndex numUntrusted
  decide (ix < chainLen) && certNonNull

/-- Chain length after pruning excess certificates above `ix` on DANE-TA(2) SPKI(1) Full(0) match. -/
def danePrunedChainLen (numUntrusted chainLen : Nat) : Nat :=
  let ix := danePkeysIndex numUntrusted
  if ix < chainLen then ix + 1 else chainLen

/-! ### H07 (`CVE-2026-35190`): TLS 1.3 `key_share` tuple remaining-groups guard -/

/-- Step-by-step walk mirroring `tls_parse_ctos_key_share` (`ssl/statem/extensions_srvr.c`). -/
def suiteBKeyShareWalk : Nat → List Nat → Bool
  | _, [] => true
  | remaining, t :: ts =>
      if t > remaining then false
      else suiteBKeyShareWalk (remaining - t) ts

/-- Suite B tuple list selector mirroring `tls1_get_group_tuples` (`ssl/t1_lib.c`).
    In Suite B mode, returns `[2]` for `SUITEB_128_LOS` (2 curves) and `[1]` for single-curve profiles. -/
def suiteBGroupTuples (groupsLen : Nat) : List Nat :=
  if groupsLen = 2 then [2] else [1]

/-! ### H08 (`CVE-2026-120665`): ECH + HRR fallback consistency -/

/-- Exact `tls_process_server_hello` ECH+HRR outcome (`ssl/statem/statem_clnt.c`):
    `0` = fatal `SSL_AD_ILLEGAL_PARAMETER` / `SSL_R_ECH_REQUIRED`,
    `1` = accepted (`swaperoo` / HRR accept),
    `2` = initial fallback to `outer_hostname` (`former_inner` recorded once),
    `3` = post-HRR preserved rejection (no double fallback). -/
def echHrrDecision (afterHrr hrrAcc shAcc : Bool) : Nat :=
  let hrrAccepted := afterHrr && hrrAcc
  if afterHrr && (shAcc != hrrAccepted) then 0
  else if shAcc then 1
  else if !afterHrr then 2
  else 3

/-- Boolean query predicate matching a harness check of `echHrrDecision` against `checkKind ∈ {0,1,2,3}`. -/
def echHrrMatchesQuery (afterHrr hrrAcc shAcc : Bool) (checkKind : Nat) : Bool :=
  decide (echHrrDecision afterHrr hrrAcc shAcc = checkKind)

/-! ### Golden Vector Builders (58 balanced vectors: 14 H05 + 14 H06 + 14 H07 + 16 H08) -/

private def mkH05 (id label : String) (hasCaller : Bool) (preserve pushed : Nat) (ok : Bool) : GoldenVector :=
  let inputs :=
    "{\"has_caller_stack\": " ++ boolJson hasCaller ++
    ", \"ok\": " ++ boolJson ok ++
    ", \"preserve_cnt\": " ++ toString preserve ++
    ", \"pushed_cnt\": " ++ toString pushed ++ "}"
  { id := id
    bugId := "H05"
    cve := "CVE-2026-107493"
    slot := "slot2"
    label := label
    expectedBit := bitOf ok
    inputsJson := inputs }

private def mkH06 (id label : String) (numUntrusted chainLen : Nat) (certNonNull : Bool) : GoldenVector :=
  let inputs :=
    "{\"cert_non_null\": " ++ boolJson certNonNull ++
    ", \"chain_len\": " ++ toString chainLen ++
    ", \"num_untrusted\": " ++ toString numUntrusted ++ "}"
  { id := id
    bugId := "H06"
    cve := "CVE-2026-84786"
    slot := "slot2"
    label := label
    expectedBit := bitOf (danePkeysCheck numUntrusted chainLen certNonNull)
    inputsJson := inputs }

private def mkH07 (id label : String) (srvrGroups : Nat) (tuples : List Nat) : GoldenVector :=
  let inputs :=
    "{\"srvr_groups\": " ++ toString srvrGroups ++
    ", \"tuples\": " ++ natListJson tuples ++ "}"
  { id := id
    bugId := "H07"
    cve := "CVE-2026-35190"
    slot := "slot2"
    label := label
    expectedBit := bitOf (suiteBKeyShareWalk srvrGroups tuples)
    inputsJson := inputs }

private def mkH08 (id label : String) (afterHrr hrrAcc shAcc : Bool) (checkKind : Nat) : GoldenVector :=
  let inputs :=
    "{\"after_hrr\": " ++ boolJson afterHrr ++
    ", \"check_kind\": " ++ toString checkKind ++
    ", \"hrr_acc\": " ++ boolJson hrrAcc ++
    ", \"sh_acc\": " ++ boolJson shAcc ++ "}"
  { id := id
    bugId := "H08"
    cve := "CVE-2026-120665"
    slot := "slot2"
    label := label
    expectedBit := bitOf (echHrrMatchesQuery afterHrr hrrAcc shAcc checkKind)
    inputsJson := inputs }

def h05Vectors : List GoldenVector := [
  mkH05 "H05-01" "null_stack_empty_ok"             false 0 0 true,
  mkH05 "H05-02" "null_stack_one_cert_ok"          false 0 1 true,
  mkH05 "H05-03" "null_stack_two_certs_ok"         false 0 2 true,
  mkH05 "H05-04" "caller_empty_one_cert_ok"        true  0 1 true,
  mkH05 "H05-05" "caller_one_add_two_ok"           true  1 2 true,
  mkH05 "H05-06" "caller_two_add_one_ok"           true  2 1 true,
  mkH05 "H05-07" "caller_three_add_zero_ok"        true  3 0 true,
  mkH05 "H05-08" "null_stack_malformed_err"        false 0 0 false,
  mkH05 "H05-09" "null_stack_one_then_err"         false 0 1 false,
  mkH05 "H05-10" "caller_empty_malformed_err"      true  0 0 false,
  mkH05 "H05-11" "caller_one_malformed_err"        true  1 0 false,
  mkH05 "H05-12" "caller_one_push_one_then_err"    true  1 1 false,
  mkH05 "H05-13" "caller_two_push_one_then_err"    true  2 1 false,
  mkH05 "H05-14" "caller_three_malformed_err"      true  3 0 false
]

def h06Vectors : List GoldenVector := [
  mkH06 "H06-01" "trusted_ee_num0_len1_ok"         0 1 true,
  mkH06 "H06-02" "trusted_ee_num0_len2_ok"         0 2 true,
  mkH06 "H06-03" "untrusted_num1_len1_ok"          1 1 true,
  mkH06 "H06-04" "untrusted_num1_len3_prune_ok"    1 3 true,
  mkH06 "H06-05" "untrusted_num2_len2_ok"          2 2 true,
  mkH06 "H06-06" "untrusted_num2_len3_prune_ok"    2 3 true,
  mkH06 "H06-07" "untrusted_num3_len4_prune_ok"    3 4 true,
  mkH06 "H06-08" "empty_chain_num0_rej"            0 0 true,
  mkH06 "H06-09" "empty_chain_num1_rej"            1 0 true,
  mkH06 "H06-10" "null_cert_num0_len1_rej"         0 1 false,
  mkH06 "H06-11" "null_cert_num1_len2_rej"         1 2 false,
  mkH06 "H06-12" "oob_num2_len1_rej"               2 1 true,
  mkH06 "H06-13" "oob_num3_len2_rej"               3 2 true,
  mkH06 "H06-14" "oob_and_null_num4_len3_rej"      4 3 false
]

def h07Vectors : List GoldenVector := [
  mkH07 "H07-01" "zero_groups_empty_tuples_ok"     0 [],
  mkH07 "H07-02" "suiteb_one_curve_single_ok"      1 [1],
  mkH07 "H07-03" "suiteb_two_curves_single_ok"     2 [2],
  mkH07 "H07-04" "suiteb_two_curves_split_ok"      2 [1, 1],
  mkH07 "H07-05" "three_groups_two_tuples_ok"      3 [1, 2],
  mkH07 "H07-06" "four_groups_subpartition_ok"     4 [2, 1],
  mkH07 "H07-07" "four_groups_unit_tuples_ok"      4 [1, 1, 1, 1],
  mkH07 "H07-08" "zero_groups_nonempty_rej"        0 [1],
  mkH07 "H07-09" "suiteb_one_tuple_two_rej"        1 [2],
  mkH07 "H07-10" "suiteb_one_two_unit_tuples_rej"  1 [1, 1],
  mkH07 "H07-11" "suiteb_two_tuple_three_rej"      2 [3],
  mkH07 "H07-12" "suiteb_two_sum_three_rej"        2 [1, 2],
  mkH07 "H07-13" "suiteb_two_sum_four_rej"         2 [2, 2],
  mkH07 "H07-14" "three_groups_sum_five_rej"       3 [2, 2, 1]
]

def h08Vectors : List GoldenVector := [
  mkH08 "H08-01" "init_no_hrr_acc_is_1"            false false true  1,
  mkH08 "H08-02" "init_hrrflag_acc_is_1"           false true  true  1,
  mkH08 "H08-03" "init_no_hrr_rej_fallback_2"      false false false 2,
  mkH08 "H08-04" "init_hrrflag_rej_fallback_2"     false true  false 2,
  mkH08 "H08-05" "post_hrr_both_acc_is_1"          true  true  true  1,
  mkH08 "H08-06" "post_hrr_both_rej_keep_3"        true  false false 3,
  mkH08 "H08-07" "post_hrr_acc_then_rej_fatal_0"   true  true  false 0,
  mkH08 "H08-08" "post_hrr_rej_then_acc_fatal_0"   true  false true  0,
  mkH08 "H08-09" "init_no_hrr_acc_not_0"           false false true  0,
  mkH08 "H08-10" "init_hrrflag_acc_not_2"          false true  true  2,
  mkH08 "H08-11" "init_no_hrr_rej_not_3"           false false false 3,
  mkH08 "H08-12" "init_hrrflag_rej_not_1"          false true  false 1,
  mkH08 "H08-13" "post_hrr_both_acc_not_0"         true  true  true  0,
  mkH08 "H08-14" "post_hrr_both_rej_not_2"         true  false false 2,
  mkH08 "H08-15" "post_hrr_acc_then_rej_not_2"     true  true  false 2,
  mkH08 "H08-16" "post_hrr_rej_then_acc_not_1"     true  false true  1
]

def goldenVectors : List GoldenVector :=
  h05Vectors ++ h06Vectors ++ h07Vectors ++ h08Vectors

end OpenSSLCodeCert.Spec.Slot2TlsX509
