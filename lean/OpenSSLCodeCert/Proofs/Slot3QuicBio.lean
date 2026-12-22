/-
  OpenSSLCodeCert.Proofs.Slot3QuicBio — Constructive Tier-1 Security Proofs (Peer 3: H09–H12)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound, <= {propext}).
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.Spec.Slot3QuicBio

namespace OpenSSLCodeCert.Proofs.Slot3QuicBio

open OpenSSLCodeCert.Spec
open OpenSSLCodeCert.Spec.Slot3QuicBio

/-- H09 (`CVE-2026-95691`): `quicRstreamLockModel` satisfies `QuicRstreamLockSafe`. -/
theorem quicRstreamLock_safe : QuicRstreamLockSafe quicRstreamLockModel := by
  intro locked op
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro _ _; rfl
  · intro _ _; rfl
  · intro _ _; rfl
  · intro _ _; rfl
  · intro _ _; rfl
  · intro _ _; rfl

/-- H09 supplementary safety: trimming an overlapping frame against `[lockStart, lockEnd)`
    always leaves `newStart = lockEnd` when `rStart < lockEnd ≤ rEnd` and `lockStart < rEnd`. -/
theorem sframeTrimOverlap_disjoint (lockStart lockEnd rStart rEnd : Nat)
    (h1 : rStart < lockEnd) (h2 : lockStart < rEnd) (h3 : lockEnd ≤ rEnd) :
    (sframeTrimOverlap true lockStart lockEnd rStart rEnd).fst = lockEnd := by
  unfold sframeTrimOverlap
  have hd1 : decide (rStart < lockEnd) = true := decide_eq_true h1
  have hd2 : decide (lockStart < rEnd) = true := decide_eq_true h2
  have hnotlt : ¬ (rEnd < lockEnd) := Nat.not_lt_of_ge h3
  rw [hd1, hd2]
  simp only [Bool.true_and, ite_true]
  exact ite_eq_right (fun h => False.elim (hnotlt h))

/-- H10 (`CVE-2026-88822`): `dgramDetectPeerAddrModel` satisfies `DgramDetectPeerAddrSafe`. -/
theorem dgramDetectPeerAddr_safe : DgramDetectPeerAddrSafe dgramDetectPeerAddrModel := by
  intro xaddrZeroed passedLen bioAddrSize
  refine ⟨?_, ?_, ?_⟩
  · intro _; rfl
  · intro hlt
    unfold dgramDetectPeerAddrModel ConstellationCore.ByteSec.sliceInBounds
    rw [Nat.zero_add]
    have hnot : ¬ (bioAddrSize ≤ passedLen) := Nat.not_le_of_gt hlt
    have hdf : decide (bioAddrSize ≤ passedLen) = false := decide_eq_false hnot
    rw [hdf]
    exact Bool.and_false xaddrZeroed
  · intro _ hle
    unfold dgramDetectPeerAddrModel ConstellationCore.ByteSec.sliceInBounds
    rw [Nat.zero_add]
    have hdt : decide (bioAddrSize ≤ passedLen) = true := decide_eq_true hle
    rw [hdt]
    rfl

/-- H11 (`CVE-2026-107494`): `quicRetireConnIdModel` satisfies `QuicRetireConnIdSafe`. -/
theorem quicRetireConnId_safe : QuicRetireConnIdSafe quicRetireConnIdModel := by
  intro newSeq curSeq newRetire curRetire
  refine ⟨?_, ?_, ?_⟩
  · intro hgt
    unfold quicRetireConnIdModel
    have hnot : ¬ (newRetire - curRetire ≤ 10) := Nat.not_le_of_gt hgt
    rw [decide_eq_false hnot]
    rfl
  · intro heq
    unfold quicRetireConnIdModel
    have hnot : ¬ (newSeq ≠ curSeq) := fun h => h heq
    rw [decide_eq_false hnot]
    exact Bool.and_false _
  · intro hle hne
    unfold quicRetireConnIdModel
    rw [decide_eq_true hle, decide_eq_true hne]
    rfl

/-- H12 (`CVE-2026-124709`): `quicStreamGcTerminalModel` satisfies `QuicStreamGcTerminalSafe`. -/
theorem quicStreamGcTerminal_safe : QuicStreamGcTerminalSafe quicStreamGcTerminalModel := by
  intro stopAcked st
  refine ⟨?_, ?_⟩
  · intro h
    cases h with
    | inl ha =>
      rw [ha]
      rfl
    | inr hs =>
      cases stopAcked with
      | true => rfl
      | false =>
        cases hs with
        | inl h3 => rw [h3]; rfl
        | inr hr =>
          cases hr with
          | inl h4 => rw [h4]; rfl
          | inr hr2 =>
            cases hr2 with
            | inl h5 => rw [h5]; rfl
            | inr h6 => rw [h6]; rfl
  · intro _ h3 h4 h5 h6
    unfold quicStreamGcTerminalModel
    match st with
    | 0 | 1 | 2 => rfl
    | 3 => exact False.elim (h3 rfl)
    | 4 => exact False.elim (h4 rfl)
    | 5 => exact False.elim (h5 rfl)
    | 6 => exact False.elim (h6 rfl)
    | _ + 7 => rfl

/-- Checksum: Slot 3 exports 50 golden vectors (`>= 48`). -/
theorem goldenVectors_length : goldenVectors.length = 50 := rfl

end OpenSSLCodeCert.Proofs.Slot3QuicBio
