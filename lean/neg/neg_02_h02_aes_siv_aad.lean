/-
  neg_02_h02_aes_siv_aad — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts that `aesSivAadOrderCheck` accepts AAD supplied after payload.
-/
import OpenSSLCodeCert

theorem neg_02_false_siv_aad :
    OpenSSLCodeCert.Spec.Slot1Crypto.aesSivAadOrderCheck true false true = true := by
  decide
