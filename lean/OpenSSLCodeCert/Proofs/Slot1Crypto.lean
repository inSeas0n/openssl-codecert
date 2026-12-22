/-
  OpenSSLCodeCert.Proofs.Slot1Crypto — Tier-1 Security Proofs for H01–H04
  Pure-Init Lean 4.37.0 (0 sorry, 0 Classical.choice, 0 Quot.sound, <= {propext}).
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.Spec.Slot1Crypto

namespace OpenSSLCodeCert.Proofs.Slot1Crypto

open OpenSSLCodeCert.Spec
open OpenSSLCodeCert.Spec.Slot1Crypto

private theorem sliceInBounds_zero_eq_false_of_gt (n cap : Nat) (h : cap < n) :
    ConstellationCore.ByteSec.sliceInBounds 0 n cap = false := by
  have hle : ¬ (0 + n ≤ cap) := by
    rw [Nat.zero_add]
    exact Nat.not_le_of_gt h
  unfold ConstellationCore.ByteSec.sliceInBounds
  exact decide_eq_false hle

private theorem sliceInBounds_zero_eq_true_of_le (n cap : Nat) (h : n ≤ cap) :
    ConstellationCore.ByteSec.sliceInBounds 0 n cap = true := by
  have hle : 0 + n ≤ cap := by
    rw [Nat.zero_add]
    exact h
  unfold ConstellationCore.ByteSec.sliceInBounds
  exact decide_eq_true hle

/-- H01 (`CVE-2026-120667`): `asn1EncLenCheck` satisfies `Asn1EncLenSafe`. -/
theorem asn1EncLen_safe : Asn1EncLenSafe asn1EncLenCheck := by
  intro inlen neg isRestore modified
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro hRes hBad
    subst hRes
    unfold asn1EncLenCheck
    rcases hBad with hNeg | hZero | hGt
    · subst hNeg
      rfl
    · subst hZero
      cases neg <;> rfl
    · cases neg with
      | true => rfl
      | false =>
        cases Nat.eq_zero_or_pos inlen with
        | inl hz =>
          subst hz
          rfl
        | inr hpos =>
          have hne : decide (inlen = 0) = false := decide_eq_false (Nat.ne_of_gt hpos)
          simp only [Bool.false_or, hne, Bool.false_eq_true, ↓reduceIte]
          exact sliceInBounds_zero_eq_false_of_gt inlen intMax hGt
  · intro hRes hNeg hPos hLe
    subst hRes
    subst hNeg
    unfold asn1EncLenCheck
    have hne : decide (inlen = 0) = false := decide_eq_false (Nat.ne_of_gt hPos)
    simp only [Bool.false_or, hne, Bool.false_eq_true, ↓reduceIte]
    exact sliceInBounds_zero_eq_true_of_le inlen intMax hLe
  · intro hRes hBad
    subst hRes
    unfold asn1EncLenCheck
    rcases hBad with hMod | hNeg | hGt
    · subst hMod
      rfl
    · subst hNeg
      cases modified <;> rfl
    · cases modified with
      | true => rfl
      | false =>
        cases neg with
        | true => rfl
        | false =>
          simp only [Bool.false_or, Bool.false_eq_true, ↓reduceIte]
          exact sliceInBounds_zero_eq_false_of_gt inlen intMax hGt
  · intro hRes hMod hNeg hLe
    subst hRes
    subst hMod
    subst hNeg
    unfold asn1EncLenCheck
    simp only [Bool.false_or, Bool.false_eq_true, ↓reduceIte]
    exact sliceInBounds_zero_eq_true_of_le inlen intMax hLe

/-- H02 (`CVE-2026-120666`): `aesSivAadOrderCheck` satisfies `AesSivAadOrderSafe`. -/
theorem aesSivAadOrder_safe : AesSivAadOrderSafe aesSivAadOrderCheck := by
  intro inNonNull outNonNull afterPayload
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro _ _ _; rfl
  · intro _ _ _; rfl
  · intro _ _
    cases afterPayload <;> rfl
  · intro _
    cases outNonNull <;> cases afterPayload <;> rfl

/-- H03 (`CVE-2026-95692`): `aesGcmSivIvLenCheck` satisfies `AesGcmSivIvLenSafe`. -/
theorem aesGcmSivIvLen_safe : AesGcmSivIvLenSafe aesGcmSivIvLenCheck := by
  intro hasParam ivLen
  refine ⟨?_, ?_, ?_⟩
  · intro _ hNe
    unfold aesGcmSivIvLenCheck aesGcmSivNonceSize
    exact decide_eq_false hNe
  · intro _
    rfl
  · intro _
    rfl

/-- H04 (`CVE-2026-107496`): `ecKeyGroupOrderCheck` satisfies `EcKeyGroupOrderSafe`. -/
theorem ecKeyGroupOrder_safe : EcKeyGroupOrderSafe ecKeyGroupOrderCheck := by
  intro orderNeg order
  refine ⟨?_, ?_⟩
  · intro hBad
    rcases hBad with hNeg | hLe1
    · subst hNeg
      rfl
    · cases orderNeg with
      | true => rfl
      | false =>
        unfold ecKeyGroupOrderCheck
        have hNot2 : ¬ (2 ≤ order) := fun h2 =>
          Nat.not_lt_of_ge hLe1 (Nat.lt_of_lt_of_le (by decide : 1 < 2) h2)
        exact decide_eq_false hNot2
  · intro hNeg hGe2
    subst hNeg
    unfold ecKeyGroupOrderCheck
    exact decide_eq_true hGe2

/-- Combined Slot 1 conjunction proving all four crypto invariants simultaneously. -/
theorem slot1_all_safe :
    Asn1EncLenSafe asn1EncLenCheck ∧
    AesSivAadOrderSafe aesSivAadOrderCheck ∧
    AesGcmSivIvLenSafe aesGcmSivIvLenCheck ∧
    EcKeyGroupOrderSafe ecKeyGroupOrderCheck :=
  ⟨asn1EncLen_safe, aesSivAadOrder_safe, aesGcmSivIvLen_safe, ecKeyGroupOrder_safe⟩

end OpenSSLCodeCert.Proofs.Slot1Crypto
