/-
  OpenSSLCodeCert.Spec.Slot1Crypto — Tier-2 Executable Models & Golden Vectors (H01–H04)
  Target: openssl/openssl tag `openssl-4.1.1` (LP64 ABI: INT_MAX = 2147483647, LONG_MAX = 2^63-1).
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import Vendor.ConstellationCoreSingle
import OpenSSLCodeCert.Spec.VectorSchema

namespace OpenSSLCodeCert.Spec.Slot1Crypto

open OpenSSLCodeCert.Spec.VectorSchema

/-- LP64 `INT_MAX` (`crypto/asn1/tasn_utl.c` length guard under `#if LONG_MAX > INT_MAX`). -/
def intMax : Nat := 2147483647

/-- Fixed nonce size in bytes for AES-GCM-SIV (`sizeof(ctx->nonce)`). -/
def aesGcmSivNonceSize : Nat := 12

/-- H01 (`CVE-2026-120667`, `crypto/asn1/tasn_utl.c`):
    Models `ossl_asn1_enc_save` (`isRestore = false`) and `ossl_asn1_enc_restore` (`isRestore = true`).
    Reuses `ConstellationCore.ByteSec.sliceInBounds 0 inlen intMax` for the `<= INT_MAX` window check. -/
def asn1EncLenCheck (inlen : Nat) (neg isRestore modified : Bool) : Bool :=
  if isRestore then
    if modified || neg then false
    else ConstellationCore.ByteSec.sliceInBounds 0 inlen intMax
  else
    if neg || decide (inlen = 0) then false
    else ConstellationCore.ByteSec.sliceInBounds 0 inlen intMax

/-- H02 (`CVE-2026-120666`, `providers/implementations/ciphers/cipher_aes_siv_hw.c`):
    Models `aes_siv_cipher`: rejects AAD (`in != NULL`, `out == NULL`) once payload finished
    (`sctx->final_ret == 0`, represented by `afterPayload = true`). -/
def aesSivAadOrderCheck (inNonNull outNonNull afterPayload : Bool) : Bool :=
  if inNonNull then
    if outNonNull then true else !afterPayload
  else
    true

/-- H03 (`CVE-2026-95692`, `providers/implementations/ciphers/cipher_aes_gcm_siv.c`, `.inc.in`):
    Models `ossl_aes_gcm_siv_set_ctx_params` handling of `OSSL_CIPHER_PARAM_AEAD_IVLEN`. -/
def aesGcmSivIvLenCheck (hasParam : Bool) (ivLen : Nat) : Bool :=
  if hasParam then
    decide (ivLen = aesGcmSivNonceSize)
  else
    true

/-- H04 (`CVE-2026-107496`, `crypto/ec/ec_key.c`):
    Models `EC_GROUP_set_generator` + `ec_generate_key` guard `BN_cmp(order, BN_value_one()) <= 0`. -/
def ecKeyGroupOrderCheck (orderNeg : Bool) (order : Nat) : Bool :=
  if orderNeg then
    false
  else
    decide (2 ≤ order)

/-! ### Golden Vector Builders (Flat Sorted-Key JSON for `harness/c11_parity_runner.py`) -/

private def mkH01 (id label : String) (inlen : Nat) (isRestore modified neg : Bool) : GoldenVector :=
  let ok := asn1EncLenCheck inlen neg isRestore modified
  { id := id
    bugId := "H01"
    cve := "CVE-2026-120667"
    slot := "slot1"
    label := label
    expectedBit := bitOf ok
    inputsJson :=
      "{\"inlen\": " ++ toString inlen ++
      ", \"is_restore\": " ++ boolJson isRestore ++
      ", \"modified\": " ++ boolJson modified ++
      ", \"neg\": " ++ boolJson neg ++ "}" }

private def mkH02 (id label : String)
    (afterPayload inNonNull : Bool) (keyBits : Nat) (modeEnc outNonNull : Bool) : GoldenVector :=
  let ok := aesSivAadOrderCheck inNonNull outNonNull afterPayload
  { id := id
    bugId := "H02"
    cve := "CVE-2026-120666"
    slot := "slot1"
    label := label
    expectedBit := bitOf ok
    inputsJson :=
      "{\"after_payload\": " ++ boolJson afterPayload ++
      ", \"in_nonnull\": " ++ boolJson inNonNull ++
      ", \"key_bits\": " ++ toString keyBits ++
      ", \"mode_enc\": " ++ boolJson modeEnc ++
      ", \"out_nonnull\": " ++ boolJson outNonNull ++ "}" }

private def mkH03 (id label : String) (hasParam : Bool) (ivLen keyBits : Nat) : GoldenVector :=
  let ok := aesGcmSivIvLenCheck hasParam ivLen
  { id := id
    bugId := "H03"
    cve := "CVE-2026-95692"
    slot := "slot1"
    label := label
    expectedBit := bitOf ok
    inputsJson :=
      "{\"has_param\": " ++ boolJson hasParam ++
      ", \"iv_len\": " ++ toString ivLen ++
      ", \"key_bits\": " ++ toString keyBits ++ "}" }

private def mkH04 (id label : String) (order : Nat) (orderNeg : Bool) : GoldenVector :=
  let ok := ecKeyGroupOrderCheck orderNeg order
  { id := id
    bugId := "H04"
    cve := "CVE-2026-107496"
    slot := "slot1"
    label := label
    expectedBit := bitOf ok
    inputsJson :=
      "{\"order\": " ++ toString order ++
      ", \"order_neg\": " ++ boolJson orderNeg ++ "}" }

/-- 58 balanced Slot 1 golden vectors (H01: 16, H02: 14, H03: 14, H04: 14; 30 accept / 28 reject). -/
def goldenVectors : List GoldenVector := [
  -- H01: ossl_asn1_enc_save / ossl_asn1_enc_restore (16 vectors: 8 accept, 8 reject)
  mkH01 "H01-01" "save_len_1_ok" 1 false false false,
  mkH01 "H01-02" "save_len_16_ok" 16 false false false,
  mkH01 "H01-03" "save_len_64_clears_modified_ok" 64 false true false,
  mkH01 "H01-04" "save_len_256_ok" 256 false false false,
  mkH01 "H01-05" "save_len_4096_clears_modified_ok" 4096 false true false,
  mkH01 "H01-06" "save_len_0_reject" 0 false false false,
  mkH01 "H01-07" "save_len_neg1_reject" 1 false false true,
  mkH01 "H01-08" "save_len_neg_int_max_reject" 2147483647 false false true,
  mkH01 "H01-09" "save_len_int_max_plus_1_reject" 2147483648 false false false,
  mkH01 "H01-10" "save_len_2pow32_reject" 4294967296 false false false,
  mkH01 "H01-11" "restore_len_0_ok" 0 true false false,
  mkH01 "H01-12" "restore_len_128_ok" 128 true false false,
  mkH01 "H01-13" "restore_len_int_max_ok" 2147483647 true false false,
  mkH01 "H01-14" "restore_modified_reject" 128 true true false,
  mkH01 "H01-15" "restore_len_int_max_plus_1_reject" 2147483648 true false false,
  mkH01 "H01-16" "restore_len_wrap32_64_reject" 4294967360 true false false,

  -- H02: aes_siv_cipher AAD order (14 vectors: 8 accept, 6 reject)
  mkH02 "H02-01" "enc128_aad_before_payload_ok" false true 128 true false,
  mkH02 "H02-02" "enc192_aad_before_payload_ok" false true 192 true false,
  mkH02 "H02-03" "enc256_aad_before_payload_ok" false true 256 true false,
  mkH02 "H02-04" "dec128_aad_before_payload_ok" false true 128 false false,
  mkH02 "H02-05" "enc128_payload_ok" false true 128 true true,
  mkH02 "H02-06" "dec256_payload_ok" false true 256 false true,
  mkH02 "H02-07" "enc128_final_after_payload_ok" true false 128 true false,
  mkH02 "H02-08" "dec256_final_after_payload_ok" true false 256 false false,
  mkH02 "H02-09" "enc128_aad_after_payload_reject" true true 128 true false,
  mkH02 "H02-10" "enc192_aad_after_payload_reject" true true 192 true false,
  mkH02 "H02-11" "enc256_aad_after_payload_reject" true true 256 true false,
  mkH02 "H02-12" "dec128_aad_after_payload_reject" true true 128 false false,
  mkH02 "H02-13" "dec192_aad_after_payload_reject" true true 192 false false,
  mkH02 "H02-14" "dec256_aad_after_payload_reject" true true 256 false false,

  -- H03: ossl_aes_gcm_siv_set_ctx_params IVLEN (14 vectors: 7 accept, 7 reject)
  mkH03 "H03-01" "param_ivlen_12_aes128_ok" true 12 128,
  mkH03 "H03-02" "param_ivlen_12_aes192_ok" true 12 192,
  mkH03 "H03-03" "param_ivlen_12_aes256_ok" true 12 256,
  mkH03 "H03-04" "noparam_0_aes128_ok" false 0 128,
  mkH03 "H03-05" "noparam_11_aes192_ok" false 11 192,
  mkH03 "H03-06" "noparam_12_aes256_ok" false 12 256,
  mkH03 "H03-07" "noparam_16_aes128_ok" false 16 128,
  mkH03 "H03-08" "param_ivlen_0_aes128_reject" true 0 128,
  mkH03 "H03-09" "param_ivlen_1_aes128_reject" true 1 128,
  mkH03 "H03-10" "param_ivlen_8_aes192_reject" true 8 192,
  mkH03 "H03-11" "param_ivlen_11_aes128_reject" true 11 128,
  mkH03 "H03-12" "param_ivlen_13_aes256_reject" true 13 256,
  mkH03 "H03-13" "param_ivlen_16_aes256_reject" true 16 256,
  mkH03 "H03-14" "param_ivlen_32_aes192_reject" true 32 192,

  -- H04: ec_generate_key group order (14 vectors: 7 accept, 7 reject)
  mkH04 "H04-01" "order_0_reject" 0 false,
  mkH04 "H04-02" "order_1_reject" 1 false,
  mkH04 "H04-03" "order_neg1_reject" 1 true,
  mkH04 "H04-04" "order_neg2_reject" 2 true,
  mkH04 "H04-05" "order_neg7_reject" 7 true,
  mkH04 "H04-06" "order_neg257_reject" 257 true,
  mkH04 "H04-07" "order_neg65537_reject" 65537 true,
  mkH04 "H04-08" "order_2_ok" 2 false,
  mkH04 "H04-09" "order_3_ok" 3 false,
  mkH04 "H04-10" "order_5_ok" 5 false,
  mkH04 "H04-11" "order_7_ok" 7 false,
  mkH04 "H04-12" "order_17_ok" 17 false,
  mkH04 "H04-13" "order_257_ok" 257 false,
  mkH04 "H04-14" "order_65537_ok" 65537 false
]

end OpenSSLCodeCert.Spec.Slot1Crypto
