/-
  OpenSSLCodeCert.Spec.SecuritySpec — Tier-1 Declarative Security Specification
  Target: openssl/openssl tag `openssl-4.1.1` (commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 imports, anti-tautology, strictly <= 5% project LOC).
-/

namespace OpenSSLCodeCert.Spec

/-- Pure structural sum of a list of natural numbers (avoids Mathlib/List.sum axioms). -/
def listSum : List Nat → Nat
  | [] => 0
  | x :: xs => x + listSum xs

/-- H01 (`CVE-2026-120667`, `crypto/asn1/tasn_utl.c`): reject cached ASN.1 encodings `<= 0`
    on save or `> INT_MAX` (`2147483647`) on save/restore (LP64 truncation / heap overflow). -/
def Asn1EncLenSafe (fn : Nat → Bool → Bool → Bool → Bool) : Prop :=
  ∀ inlen neg isRestore modified,
    (isRestore = false → (neg = true ∨ inlen = 0 ∨ 2147483647 < inlen) → fn inlen neg false modified = false) ∧
    (isRestore = false → neg = false → 0 < inlen → inlen ≤ 2147483647 → fn inlen false false modified = true) ∧
    (isRestore = true → (modified = true ∨ neg = true ∨ 2147483647 < inlen) → fn inlen neg true modified = false) ∧
    (isRestore = true → modified = false → neg = false → inlen ≤ 2147483647 → fn inlen false true false = true)

/-- H02 (`CVE-2026-120666`, `providers/implementations/ciphers/cipher_aes_siv_hw.c`):
    AES-SIV rejects AAD (`in != NULL`, `out == NULL`) supplied after payload (`final_ret == 0`). -/
def AesSivAadOrderSafe (fn : Bool → Bool → Bool → Bool) : Prop :=
  ∀ inNonNull outNonNull afterPayload,
    (inNonNull = true → outNonNull = false → afterPayload = true → fn true false true = false) ∧
    (inNonNull = true → outNonNull = false → afterPayload = false → fn true false false = true) ∧
    (inNonNull = true → outNonNull = true → fn true true afterPayload = true) ∧
    (inNonNull = false → fn false outNonNull afterPayload = true)

/-- H03 (`CVE-2026-95692`, `providers/implementations/ciphers/cipher_aes_gcm_siv.c`, `.inc.in`):
    AES-GCM-SIV accepts `OSSL_CIPHER_PARAM_AEAD_IVLEN` iff `ivLen = 12` (`sizeof(ctx->nonce)`). -/
def AesGcmSivIvLenSafe (fn : Bool → Nat → Bool) : Prop :=
  ∀ hasParam ivLen,
    (hasParam = true → ivLen ≠ 12 → fn true ivLen = false) ∧
    (hasParam = true → fn true 12 = true) ∧
    (hasParam = false → fn false ivLen = true)

/-- H04 (`CVE-2026-107496`, `crypto/ec/ec_key.c`):
    `ec_generate_key` rejects EC group orders `<= 1` (`BN_cmp(order, BN_value_one()) <= 0`). -/
def EcKeyGroupOrderSafe (fn : Bool → Nat → Bool) : Prop :=
  ∀ orderNeg order,
    ((orderNeg = true ∨ order ≤ 1) → fn orderNeg order = false) ∧
    (orderNeg = false → 2 ≤ order → fn false order = true)

/-- H05 (`CVE-2026-107493`, `crypto/pem/pem_info.c`):
    `PEM_X509_INFO_read_bio_ex` preserves all `preserveCnt` caller stack items on failure. -/
def PemCallerStackSafe (fn : Bool → Nat → Nat → Bool → Nat) : Prop :=
  ∀ hasCallerStack preserveCnt pushedCnt ok,
    (ok = true → fn hasCallerStack preserveCnt pushedCnt true = preserveCnt + pushedCnt) ∧
    (ok = false → hasCallerStack = true → fn true preserveCnt pushedCnt false = preserveCnt) ∧
    (ok = false → hasCallerStack = false → fn false preserveCnt pushedCnt false = 0)

/-- H06 (`CVE-2026-84786`, `crypto/x509/x509_vfy.c`):
    `check_dane_pkeys` clamps `ix = numUntrusted > 0 ? numUntrusted - 1 : 0` and rejects OOB/NULL. -/
def DanePkeysIndexSafe (fn : Nat → Nat → Bool → Bool) : Prop :=
  ∀ numUntrusted chainLen certNonNull,
    (chainLen = 0 → fn numUntrusted 0 certNonNull = false) ∧
    (certNonNull = false → fn numUntrusted chainLen false = false) ∧
    (numUntrusted = 0 → 0 < chainLen → certNonNull = true → fn 0 chainLen true = true) ∧
    (0 < numUntrusted → numUntrusted - 1 < chainLen → certNonNull = true → fn numUntrusted chainLen true = true) ∧
    (0 < numUntrusted → chainLen ≤ numUntrusted - 1 → fn numUntrusted chainLen certNonNull = false)

/-- H07 (`CVE-2026-35190`, `ssl/statem/extensions_srvr.c`, `ssl/t1_lib.c`):
    TLS 1.3 `key_share` tuple sizes must not exceed remaining `srvr_num_groups` (no `suiteb_curves[]` OOB). -/
def SuiteBKeyShareTupleSafe (fn : Nat → List Nat → Bool) : Prop :=
  ∀ srvrGroups tuples,
    (srvrGroups < listSum tuples → fn srvrGroups tuples = false) ∧
    (listSum tuples ≤ srvrGroups → fn srvrGroups tuples = true)

/-- H08 (`CVE-2026-120665`, `ssl/statem/statem_clnt.c`):
    After HRR, mismatched ECH accept signals fail fatally (`0`); matching accept returns `1`;
    initial fallback returns `2`; post-HRR preserved rejection returns `3`. -/
def EchHrrFallbackSafe (fn : Bool → Bool → Bool → Nat) : Prop :=
  ∀ afterHrr hrrAcc shAcc,
    (afterHrr = true → hrrAcc ≠ shAcc → fn true hrrAcc shAcc = 0) ∧
    (afterHrr = true → hrrAcc = true → shAcc = true → fn true true true = 1) ∧
    (afterHrr = true → hrrAcc = false → shAcc = false → fn true false false = 3) ∧
    (afterHrr = false → shAcc = true → fn false hrrAcc true = 1) ∧
    (afterHrr = false → shAcc = false → fn false hrrAcc false = 2)

/-- H09 (`CVE-2026-95691`, `include/internal/quic_strm_reas.h`, `ssl/quic/quic_rstream.c`, `quic_strm_reas.c`):
    While `rangeLocked = true`, `read` (`0`) and `get_record` (`1`) are denied; `release_record` (`2`) requires lock. -/
def QuicRstreamLockSafe (fn : Bool → Nat → Bool) : Prop :=
  ∀ locked op,
    (locked = true → op = 0 → fn true 0 = false) ∧
    (locked = true → op = 1 → fn true 1 = false) ∧
    (locked = false → op = 0 → fn false 0 = true) ∧
    (locked = false → op = 1 → fn false 1 = true) ∧
    (locked = false → op = 2 → fn false 2 = false) ∧
    (locked = true → op = 2 → fn true 2 = true)

/-- H10 (`CVE-2026-88822`, `crypto/bio/bss_dgram.c`):
    `BIO_CTRL_DGRAM_DETECT_PEER_ADDR` zero-initializes `xaddr` and passes `sizeof(BIO_ADDR)`. -/
def DgramDetectPeerAddrSafe (fn : Bool → Nat → Nat → Bool) : Prop :=
  ∀ xaddrZeroed passedLen bioAddrSize,
    (xaddrZeroed = false → fn false passedLen bioAddrSize = false) ∧
    (passedLen < bioAddrSize → fn xaddrZeroed passedLen bioAddrSize = false) ∧
    (xaddrZeroed = true → bioAddrSize ≤ passedLen → fn true passedLen bioAddrSize = true)

/-- H11 (`CVE-2026-107494`, `include/internal/quic_channel.h`, `ssl/quic/quic_channel.c`, `quic_channel_local.h`):
    `ossl_quic_channel_on_new_conn_id` rejects `retirePriorTo` jump `> 10` and ignores `newSeq = curSeq`. -/
def QuicRetireConnIdSafe (fn : Nat → Nat → Nat → Nat → Bool) : Prop :=
  ∀ newSeq curSeq newRetire curRetire,
    (10 < newRetire - curRetire → fn newSeq curSeq newRetire curRetire = false) ∧
    (newSeq = curSeq → fn newSeq curSeq newRetire curRetire = false) ∧
    (newRetire - curRetire ≤ 10 → newSeq ≠ curSeq → fn newSeq curSeq newRetire curRetire = true)

/-- H12 (`CVE-2026-124709`, `ssl/quic/quic_stream_map.c`):
    `qsm_ready_for_gc` treats `QUIC_RSTREAM_STATE_{DATA_RECVD(3), DATA_READ(4), RESET_RECVD(5), RESET_READ(6)}`
    as drained without waiting for `STOP_SENDING` ACK. -/
def QuicStreamGcTerminalSafe (fn : Bool → Nat → Bool) : Prop :=
  ∀ stopAcked st,
    ((stopAcked = true ∨ st = 3 ∨ st = 4 ∨ st = 5 ∨ st = 6) → fn stopAcked st = true) ∧
    (stopAcked = false → st ≠ 3 → st ≠ 4 → st ≠ 5 → st ≠ 6 → fn false st = false)

/-- Aggregate Tier-1 conjunction across all 12 `openssl-4.1.1` CVEs (`H01..H12`). -/
def AllTwelveOpenSSLInvariantsHold
    (f01 : Nat → Bool → Bool → Bool → Bool) (f02 : Bool → Bool → Bool → Bool)
    (f03 : Bool → Nat → Bool) (f04 : Bool → Nat → Bool)
    (f05 : Bool → Nat → Nat → Bool → Nat) (f06 : Nat → Nat → Bool → Bool)
    (f07 : Nat → List Nat → Bool) (f08 : Bool → Bool → Bool → Nat)
    (f09 : Bool → Nat → Bool) (f10 : Bool → Nat → Nat → Bool)
    (f11 : Nat → Nat → Nat → Nat → Bool) (f12 : Bool → Nat → Bool) : Prop :=
  Asn1EncLenSafe f01 ∧ AesSivAadOrderSafe f02 ∧ AesGcmSivIvLenSafe f03 ∧
  EcKeyGroupOrderSafe f04 ∧ PemCallerStackSafe f05 ∧ DanePkeysIndexSafe f06 ∧
  SuiteBKeyShareTupleSafe f07 ∧ EchHrrFallbackSafe f08 ∧ QuicRstreamLockSafe f09 ∧
  DgramDetectPeerAddrSafe f10 ∧ QuicRetireConnIdSafe f11 ∧ QuicStreamGcTerminalSafe f12

end OpenSSLCodeCert.Spec
