/-
  neg_01_h01_asn1_len — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts that `asn1EncLenCheck` accepts `INT_MAX + 1` (`2147483648`) on restore.
-/
import OpenSSLCodeCert

theorem neg_01_false_asn1_accept :
    OpenSSLCodeCert.Spec.Slot1Crypto.asn1EncLenCheck 2147483648 false true false = true := by
  decide
