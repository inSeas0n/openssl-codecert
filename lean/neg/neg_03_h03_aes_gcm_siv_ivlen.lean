/-
  neg_03_h03_aes_gcm_siv_ivlen — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts that `aesGcmSivIvLenCheck` accepts an 8-byte IV length parameter.
-/
import OpenSSLCodeCert

theorem neg_03_false_gcm_siv_ivlen :
    OpenSSLCodeCert.Spec.Slot1Crypto.aesGcmSivIvLenCheck true 8 = true := by
  decide
