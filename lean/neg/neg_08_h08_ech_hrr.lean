/-
  neg_08_h08_ech_hrr — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts that `echHrrDecision` accepts (`1`) a post-HRR reject-then-accept mismatch.
-/
import OpenSSLCodeCert

theorem neg_08_false_ech_mismatch :
    OpenSSLCodeCert.Spec.Slot2TlsX509.echHrrDecision true false true = 1 := by
  decide
