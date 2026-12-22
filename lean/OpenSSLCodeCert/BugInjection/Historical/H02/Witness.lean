/-
  OpenSSLCodeCert.BugInjection.Historical.H02.Witness — Reverted H02 (CVE-2026-120666)
  Models `providers/implementations/ciphers/cipher_aes_siv_hw.c` after `patches/H02.diff`.
  Pure-Init Lean 4.37.0 (0 sorry, <= {propext}).
-/
import OpenSSLCodeCert.Spec.Slot1Crypto

namespace OpenSSLCodeCert.BugInjection.Historical.H02

open OpenSSLCodeCert.Spec.Slot1Crypto

/-- Reverted `aes_siv_cipher` model: accepts AAD (`in != NULL, out == NULL`) after payload. -/
def buggyAesSivAadOrder (_inNonNull _outNonNull _afterPayload : Bool) : Bool :=
  true

theorem buggy_accepts_aad_after_payload :
    buggyAesSivAadOrder true false true = true := rfl

theorem clean_rejects_aad_after_payload :
    aesSivAadOrderCheck true false true = false := rfl

end OpenSSLCodeCert.BugInjection.Historical.H02
