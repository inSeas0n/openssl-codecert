/-
  OpenSSLCodeCert.BugInjection.Historical.H04.Witness — Reverted H04 (CVE-2026-107496)
  Models `crypto/ec/ec_key.c` after `patches/H04.diff` (missing `order <= 1` rejection).
  Pure-Init Lean 4.37.0 (0 sorry, <= {propext}).
-/
import OpenSSLCodeCert.Spec.Slot1Crypto

namespace OpenSSLCodeCert.BugInjection.Historical.H04

open OpenSSLCodeCert.Spec.Slot1Crypto

/-- Reverted `ec_generate_key` model: `EC_GROUP_set_generator` blocks `<= 0`,
    but `order = 1` slips into `BN_priv_rand_range_ex` and loops indefinitely. -/
def buggyEcKeyGroupOrder (orderNeg : Bool) (order : Nat) : Bool :=
  if orderNeg then false else decide (1 ≤ order)

/-- Exact degenerate order `1` causing non-termination in reverted `ec_generate_key`. -/
def witnessOrder : Nat := 1

theorem witness_order_le_one : witnessOrder ≤ 1 := by
  decide

theorem buggy_accepts_order_one :
    buggyEcKeyGroupOrder false witnessOrder = true := by
  decide

theorem clean_rejects_order_one :
    ecKeyGroupOrderCheck false witnessOrder = false := by
  decide

end OpenSSLCodeCert.BugInjection.Historical.H04
