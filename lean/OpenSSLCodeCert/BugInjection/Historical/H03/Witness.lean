/-
  OpenSSLCodeCert.BugInjection.Historical.H03.Witness — Reverted H03 (CVE-2026-95692)
  Models `cipher_aes_gcm_siv.{c,inc.in}` after `patches/H03.diff` (ignores `AEAD_IVLEN`).
  Pure-Init Lean 4.37.0 (0 sorry, <= {propext}).
-/
import OpenSSLCodeCert.Spec.Slot1Crypto

namespace OpenSSLCodeCert.BugInjection.Historical.H03

open OpenSSLCodeCert.Spec.Slot1Crypto

/-- Reverted `ossl_aes_gcm_siv_set_ctx_params` model: ignores `OSSL_CIPHER_PARAM_AEAD_IVLEN`. -/
def buggyAesGcmSivIvLen (_hasParam : Bool) (_ivLen : Nat) : Bool :=
  true

/-- Short invalid nonce length triggering over-read of caller IV buffer. -/
def witnessIvLen : Nat := 8

theorem witness_ivlen_ne_12 : witnessIvLen ≠ 12 := by
  decide

theorem buggy_accepts_ivlen_8 :
    buggyAesGcmSivIvLen true witnessIvLen = true := rfl

theorem clean_rejects_ivlen_8 :
    aesGcmSivIvLenCheck true witnessIvLen = false := by
  decide

end OpenSSLCodeCert.BugInjection.Historical.H03
