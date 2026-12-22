/-
  neg_04_h04_ec_group_order — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts that `ecKeyGroupOrderCheck` accepts degenerate EC group order `1`.
-/
import OpenSSLCodeCert

theorem neg_04_false_ec_order_one :
    OpenSSLCodeCert.Spec.Slot1Crypto.ecKeyGroupOrderCheck false 1 = true := by
  decide
