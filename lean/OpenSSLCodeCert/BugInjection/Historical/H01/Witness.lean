/-
  OpenSSLCodeCert.BugInjection.Historical.H01.Witness — Reverted H01 (CVE-2026-120667)
  Models `crypto/asn1/tasn_utl.c` after applying `patches/H01.diff` (missing `> INT_MAX` checks).
  Pure-Init Lean 4.37.0 (0 sorry, <= {propext}).
-/
import OpenSSLCodeCert.Spec.Slot1Crypto

namespace OpenSSLCodeCert.BugInjection.Historical.H01

open OpenSSLCodeCert.Spec.Slot1Crypto

/-- Reverted `tasn_utl.c` model: omits the `#if LONG_MAX > INT_MAX` `> INT_MAX` guard. -/
def buggyAsn1EncLen (inlen : Nat) (neg isRestore modified : Bool) : Bool :=
  if isRestore then
    !(modified || neg)
  else
    !(neg || decide (inlen = 0))

/-- Oversized cached length `0x100000040` (> INT_MAX, truncates to `64` as LP64 `int`). -/
def witnessRestoreLen : Nat := 4294967360

/-- Oversized save length `INT_MAX + 1` (`2147483648`). -/
def witnessSaveLen : Nat := 2147483648

theorem witness_restore_gt_int_max : intMax < witnessRestoreLen := by
  decide

theorem witness_save_gt_int_max : intMax < witnessSaveLen := by
  decide

theorem buggy_accepts_oversized_restore :
    buggyAsn1EncLen witnessRestoreLen false true false = true := rfl

theorem clean_rejects_oversized_restore :
    asn1EncLenCheck witnessRestoreLen false true false = false := by
  decide

theorem buggy_accepts_oversized_save :
    buggyAsn1EncLen witnessSaveLen false false false = true := rfl

theorem clean_rejects_oversized_save :
    asn1EncLenCheck witnessSaveLen false false false = false := by
  decide

end OpenSSLCodeCert.BugInjection.Historical.H01
