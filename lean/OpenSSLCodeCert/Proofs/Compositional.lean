/-
  OpenSSLCodeCert.Proofs.Compositional — Cross-Slot Compositional Safety & CertComb Audit
  Target: openssl/openssl tag `openssl-4.1.1` (commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound, <= {propext}).
  Consumes `ConstellationCore.CertComb` (`checkAll`, `checkAll_sound`, `checkAllDistinctPairs`).
-/
import Vendor.ConstellationCoreSingle
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.Spec.VectorSchema
import OpenSSLCodeCert.Spec.Slot1Crypto
import OpenSSLCodeCert.Spec.Slot2TlsX509
import OpenSSLCodeCert.Spec.Slot3QuicBio
import OpenSSLCodeCert.Proofs.Slot1Crypto
import OpenSSLCodeCert.Proofs.Slot2TlsX509
import OpenSSLCodeCert.Proofs.Slot3QuicBio

namespace OpenSSLCodeCert.Proofs.Compositional

open ConstellationCore.CertComb
open OpenSSLCodeCert.Spec
open OpenSSLCodeCert.Spec.VectorSchema
open OpenSSLCodeCert.Spec.Slot1Crypto
open OpenSSLCodeCert.Spec.Slot2TlsX509
open OpenSSLCodeCert.Spec.Slot3QuicBio
open OpenSSLCodeCert.Proofs.Slot1Crypto
open OpenSSLCodeCert.Proofs.Slot2TlsX509
open OpenSSLCodeCert.Proofs.Slot3QuicBio

/-- Combined Slot 2 conjunction proving all four TLS 1.3 & X.509/PEM/DANE invariants simultaneously. -/
theorem slot2_all_safe :
    PemCallerStackSafe pemStackFinalCnt ∧
    DanePkeysIndexSafe danePkeysCheck ∧
    SuiteBKeyShareTupleSafe suiteBKeyShareWalk ∧
    EchHrrFallbackSafe echHrrDecision :=
  ⟨pemStackFinalCnt_safe, danePkeysCheck_safe, suiteBKeyShareWalk_safe, echHrrDecision_safe⟩

/-- Combined Slot 3 conjunction proving all four QUIC & Datagram BIO invariants simultaneously. -/
theorem slot3_all_safe :
    QuicRstreamLockSafe quicRstreamLockModel ∧
    DgramDetectPeerAddrSafe dgramDetectPeerAddrModel ∧
    QuicRetireConnIdSafe quicRetireConnIdModel ∧
    QuicStreamGcTerminalSafe quicStreamGcTerminalModel :=
  ⟨quicRstreamLock_safe, dgramDetectPeerAddr_safe, quicRetireConnId_safe, quicStreamGcTerminal_safe⟩

/-- Master compositional theorem proving all 12 `openssl-4.1.1` Tier-1 invariants (`H01..H12`) hold. -/
theorem allTwelveOpenSSLInvariants_sound :
    AllTwelveOpenSSLInvariantsHold
      asn1EncLenCheck aesSivAadOrderCheck aesGcmSivIvLenCheck ecKeyGroupOrderCheck
      pemStackFinalCnt danePkeysCheck suiteBKeyShareWalk echHrrDecision
      quicRstreamLockModel dgramDetectPeerAddrModel quicRetireConnIdModel quicStreamGcTerminalModel :=
  ⟨asn1EncLen_safe, aesSivAadOrder_safe, aesGcmSivIvLen_safe, ecKeyGroupOrder_safe,
   pemStackFinalCnt_safe, danePkeysCheck_safe, suiteBKeyShareWalk_safe, echHrrDecision_safe,
   quicRstreamLock_safe, dgramDetectPeerAddr_safe, quicRetireConnId_safe, quicStreamGcTerminal_safe⟩

/-- Slot 1 golden vector count (`58`). -/
theorem slot1_goldenVectors_length : Slot1Crypto.goldenVectors.length = 58 := rfl

/-- Aggregate golden vector list across all 3 SMAT slots (`58 + 58 + 50 = 166`). -/
def allGoldenVectors : List GoldenVector :=
  Slot1Crypto.goldenVectors ++ Slot2TlsX509.goldenVectors ++ Slot3QuicBio.goldenVectors

/-- Exact total count of golden vectors across Slots 1–3 (`166 >= 144`), proved structurally. -/
theorem allGoldenVectors_length : allGoldenVectors.length = 166 := by
  unfold allGoldenVectors
  rw [List.length_append, List.length_append,
      slot1_goldenVectors_length, Slot2TlsX509.goldenVectors_length, Slot3QuicBio.goldenVectors_length]

/-- 12-entry boundary-check certificate pairing one canonical accept and one canonical reject
    evaluation from each of the 12 `openssl-4.1.1` Tier-2 models (`H01..H12`). -/
def twelveCveBoundaryChecks : List (Nat × Bool) := [
  (1,  asn1EncLenCheck 64 false false false && !asn1EncLenCheck 2147483648 false true false),
  (2,  aesSivAadOrderCheck true false false && !aesSivAadOrderCheck true false true),
  (3,  aesGcmSivIvLenCheck true 12 && !aesGcmSivIvLenCheck true 8),
  (4,  ecKeyGroupOrderCheck false 2 && !ecKeyGroupOrderCheck false 1),
  (5,  decide (pemStackFinalCnt true 1 1 true = 2) && decide (pemStackFinalCnt true 1 1 false = 1)),
  (6,  danePkeysCheck 0 1 true && !danePkeysCheck 0 1 false),
  (7,  suiteBKeyShareWalk 2 [2] && !suiteBKeyShareWalk 2 [2, 2]),
  (8,  decide (echHrrDecision true true true = 1) && decide (echHrrDecision true false true = 0)),
  (9,  quicRstreamLockModel false 0 && !quicRstreamLockModel true 0),
  (10, dgramDetectPeerAddrModel true 28 28 && !dgramDetectPeerAddrModel false 28 28),
  (11, quicRetireConnIdModel 1 0 1 0 && !quicRetireConnIdModel 5 5 5 0),
  (12, quicStreamGcTerminalModel false 5 && !quicStreamGcTerminalModel false 1)
]

/-- CertComb witness check: all 12 `H01..H12` boundary certificates pass. -/
theorem twelveCveBoundaryChecks_ok :
    checkAll (fun entry => entry.2) twelveCveBoundaryChecks = true := by
  decide

/-- Soundness bridge via `ConstellationCore.CertComb.checkAll_sound`: every CVE entry in
    `twelveCveBoundaryChecks` passes both its canonical accept and reject checks. -/
theorem twelveCveBoundaryChecks_all_pass :
    ∀ entry, entry ∈ twelveCveBoundaryChecks → entry.2 = true :=
  checkAll_sound (fun entry => entry.2) twelveCveBoundaryChecks twelveCveBoundaryChecks_ok

/-- CertComb pairwise-disjointness check: all 12 CVE case indices (`1..12`) are distinct. -/
theorem twelveCveIds_distinct :
    checkAllDistinctPairs (fun a b => decide (a.1 ≠ b.1)) twelveCveBoundaryChecks = true := by
  decide

end OpenSSLCodeCert.Proofs.Compositional
