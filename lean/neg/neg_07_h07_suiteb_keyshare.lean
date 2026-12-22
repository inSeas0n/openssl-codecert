/-
  neg_07_h07_suiteb_keyshare — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts that `suiteBKeyShareWalk` accepts tuple sum `4` over `2` server groups.
-/
import OpenSSLCodeCert

theorem neg_07_false_suiteb_oob :
    OpenSSLCodeCert.Spec.Slot2TlsX509.suiteBKeyShareWalk 2 [2, 2] = true := by
  decide
