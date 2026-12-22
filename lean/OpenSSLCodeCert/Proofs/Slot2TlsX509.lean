/-
  OpenSSLCodeCert.Proofs.Slot2TlsX509 — Constructive Tier-1 Security Proofs (Peer 2: H05–H08)
  Pure-Init Lean 4.37.0 (0 sorry, 0 Classical.choice, 0 Quot.sound, 0 native_decide, <= {propext}).
-/
import OpenSSLCodeCert.Spec.SecuritySpec
import OpenSSLCodeCert.Spec.Slot2TlsX509

namespace OpenSSLCodeCert.Proofs.Slot2TlsX509

open OpenSSLCodeCert.Spec
open OpenSSLCodeCert.Spec.Slot2TlsX509
open ConstellationCore.Protocol

/-! ### H05 (`CVE-2026-107493`): `PemCallerStackSafe` -/

theorem pemStackFinalCnt_safe : PemCallerStackSafe pemStackFinalCnt := by
  intro hasCallerStack preserveCnt pushedCnt ok
  refine ⟨?_, ?_, ?_⟩
  · intro hok
    subst hok
    simp [pemStackFinalCnt]
  · intro hok hcaller
    subst hok
    subst hcaller
    simp [pemStackFinalCnt]
  · intro hok hcaller
    subst hok
    subst hcaller
    simp [pemStackFinalCnt]

/-- Reachability invariant via `ConstellationCore.Protocol.inv_holds_all_reachable`:
    every rollback state keeps at least `preserveCnt` caller items alive. -/
theorem pemRollback_preserves_caller (hasCaller : Bool) (preserve initial : Nat)
    (hinit : preserve ≤ initial) :
    ∀ s, Reachable (pemRollbackSys hasCaller preserve initial) s → s.preserveCnt ≤ s.currentCnt := by
  apply inv_holds_all_reachable (pemRollbackSys hasCaller preserve initial)
    (fun s => s.preserveCnt ≤ s.currentCnt)
  refine ⟨?_, ?_⟩
  · intro s hs
    simp only [pemRollbackSys] at hs
    subst hs
    exact hinit
  · intro s s' _ hstep
    rcases hstep with ⟨hlt, heq⟩
    subst heq
    exact Nat.le_sub_one_of_lt hlt

/-! ### H06 (`CVE-2026-84786`): `DanePkeysIndexSafe` -/

theorem danePkeysCheck_safe : DanePkeysIndexSafe danePkeysCheck := by
  intro numUntrusted chainLen certNonNull
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro hlen
    subst hlen
    simp [danePkeysCheck, danePkeysIndex]
  · intro hnull
    subst hnull
    simp [danePkeysCheck]
  · intro hnum hpos hnn
    subst hnum
    subst hnn
    simp [danePkeysCheck, danePkeysIndex, hpos]
  · intro hnum hlt hnn
    subst hnn
    simp [danePkeysCheck, danePkeysIndex, hnum, hlt]
  · intro hnum hge
    have hnotlt : ¬ (numUntrusted - 1 < chainLen) := Nat.not_lt_of_ge hge
    simp [danePkeysCheck, danePkeysIndex, hnum, hnotlt]

theorem danePrunedChainLen_le (numUntrusted chainLen : Nat) :
    danePrunedChainLen numUntrusted chainLen ≤ chainLen := by
  unfold danePrunedChainLen
  match h : decide (danePkeysIndex numUntrusted < chainLen) with
  | true =>
      have hlt : danePkeysIndex numUntrusted < chainLen := of_decide_eq_true h
      rw [ite_eq_left hlt]
      exact Nat.succ_le_of_lt hlt
  | false =>
      have hnot : ¬ (danePkeysIndex numUntrusted < chainLen) := of_decide_eq_false h
      rw [ite_eq_right hnot]
      exact Nat.le_refl chainLen

/-! ### H07 (`CVE-2026-35190`): `SuiteBKeyShareTupleSafe` -/

theorem suiteBKeyShareWalk_eq_decide (remaining : Nat) (tuples : List Nat) :
    suiteBKeyShareWalk remaining tuples = decide (listSum tuples ≤ remaining) := by
  induction tuples generalizing remaining with
  | nil =>
      simp [suiteBKeyShareWalk, listSum]
  | cons t ts ih =>
      simp only [suiteBKeyShareWalk, listSum]
      by_cases hgt : t > remaining
      · have hnotle : ¬ (t + listSum ts ≤ remaining) := by
          intro hle
          exact Nat.not_lt_of_ge (Nat.le_trans (Nat.le_add_right t (listSum ts)) hle) hgt
        simp [hgt, hnotle]
      · have hle : t ≤ remaining := Nat.le_of_not_lt hgt
        rw [ite_eq_right hgt, ih (remaining - t)]
        have hiff : listSum ts ≤ remaining - t ↔ t + listSum ts ≤ remaining := by
          constructor
          · intro h1
            have h2 := Nat.add_le_add_left h1 t
            rwa [Nat.add_sub_cancel' hle] at h2
          · intro h1
            exact Nat.le_sub_of_add_le' h1
        by_cases h1 : listSum ts ≤ remaining - t
        · have h2 : t + listSum ts ≤ remaining := hiff.mp h1
          simp [h1, h2]
        · have h2 : ¬ (t + listSum ts ≤ remaining) := fun hx => h1 (hiff.mpr hx)
          simp [h1, h2]

theorem suiteBKeyShareWalk_safe : SuiteBKeyShareTupleSafe suiteBKeyShareWalk := by
  intro srvrGroups tuples
  rw [suiteBKeyShareWalk_eq_decide]
  refine ⟨?_, ?_⟩
  · intro hlt
    exact decide_eq_false (Nat.not_le_of_gt hlt)
  · intro hle
    exact decide_eq_true hle

theorem suiteBGroupTuples_exact (groupsLen : Nat) (h : groupsLen = 1 ∨ groupsLen = 2) :
    listSum (suiteBGroupTuples groupsLen) = groupsLen := by
  rcases h with h1 | h2
  · subst h1
    rfl
  · subst h2
    rfl

/-! ### H08 (`CVE-2026-120665`): `EchHrrFallbackSafe` -/

theorem echHrrDecision_safe : EchHrrFallbackSafe echHrrDecision := by
  intro afterHrr hrrAcc shAcc
  cases afterHrr <;> cases hrrAcc <;> cases shAcc <;> simp [echHrrDecision]

theorem echHrrDecision_range (afterHrr hrrAcc shAcc : Bool) :
    echHrrDecision afterHrr hrrAcc shAcc ≤ 3 := by
  cases afterHrr <;> cases hrrAcc <;> cases shAcc <;> decide

/-! ### Golden Vector Count & Balance Theorems -/

theorem goldenVectors_length : goldenVectors.length = 58 := rfl

theorem goldenVectors_ones_count :
    (goldenVectors.filter (fun r => decide (r.expectedBit = 1))).length = 29 := rfl

theorem goldenVectors_zeros_count :
    (goldenVectors.filter (fun r => decide (r.expectedBit = 0))).length = 29 := rfl

end OpenSSLCodeCert.Proofs.Slot2TlsX509
