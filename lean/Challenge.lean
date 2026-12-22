/-
  Challenge — Palomar Mirror of Headline Slot Theorems, Compositional Safety & 12 CVE Disproofs
  Contains 28 anonymous `example` mirrors and 34 `#guard_msgs (whitespace := lax) in #print axioms`
  axiom-ceiling pins confirming every theorem stays strictly <= {propext}
  (25 zero-axiom `[]`, 9 `[propext]`, 0 Classical.choice, 0 Quot.sound, 0 sorryAx, 0 native_decide).
-/
import OpenSSLCodeCert

open ConstellationCore.Protocol
open OpenSSLCodeCert.Spec
open OpenSSLCodeCert.Spec.Slot1Crypto
open OpenSSLCodeCert.Spec.Slot2TlsX509
open OpenSSLCodeCert.Spec.Slot3QuicBio
open OpenSSLCodeCert.Proofs.Slot1Crypto
open OpenSSLCodeCert.Proofs.Slot2TlsX509
open OpenSSLCodeCert.Proofs.Slot3QuicBio
open OpenSSLCodeCert.Proofs.Compositional
open OpenSSLCodeCert.BugInjection

/-! ### Part 1: 12 Patched `openssl-4.1.1` CVE Headline Soundness Mirrors -/

example : Asn1EncLenSafe asn1EncLenCheck := asn1EncLen_safe
example : AesSivAadOrderSafe aesSivAadOrderCheck := aesSivAadOrder_safe
example : AesGcmSivIvLenSafe aesGcmSivIvLenCheck := aesGcmSivIvLen_safe
example : EcKeyGroupOrderSafe ecKeyGroupOrderCheck := ecKeyGroupOrder_safe
example : PemCallerStackSafe pemStackFinalCnt := pemStackFinalCnt_safe
example : DanePkeysIndexSafe danePkeysCheck := danePkeysCheck_safe
example : SuiteBKeyShareTupleSafe suiteBKeyShareWalk := suiteBKeyShareWalk_safe
example : EchHrrFallbackSafe echHrrDecision := echHrrDecision_safe
example : QuicRstreamLockSafe quicRstreamLockModel := quicRstreamLock_safe
example : DgramDetectPeerAddrSafe dgramDetectPeerAddrModel := dgramDetectPeerAddr_safe
example : QuicRetireConnIdSafe quicRetireConnIdModel := quicRetireConnId_safe
example : QuicStreamGcTerminalSafe quicStreamGcTerminalModel := quicStreamGcTerminal_safe

/-! ### Part 2: ConstellationCore Integration & Compositional Mirrors -/

example (hasCaller : Bool) (preserve initial : Nat) (hinit : preserve ≤ initial) :
    ∀ s, Reachable (pemRollbackSys hasCaller preserve initial) s → s.preserveCnt ≤ s.currentCnt :=
  pemRollback_preserves_caller hasCaller preserve initial hinit

example : ∀ entry, entry ∈ twelveCveBoundaryChecks → entry.2 = true :=
  twelveCveBoundaryChecks_all_pass

example :
    AllTwelveOpenSSLInvariantsHold
      asn1EncLenCheck aesSivAadOrderCheck aesGcmSivIvLenCheck ecKeyGroupOrderCheck
      pemStackFinalCnt danePkeysCheck suiteBKeyShareWalk echHrrDecision
      quicRstreamLockModel dgramDetectPeerAddrModel quicRetireConnIdModel quicStreamGcTerminalModel :=
  allTwelveOpenSSLInvariants_sound

example :
    ¬ Asn1EncLenSafe Historical.H01.buggyAsn1EncLen ∧
    ¬ AesSivAadOrderSafe Historical.H02.buggyAesSivAadOrder ∧
    ¬ AesGcmSivIvLenSafe Historical.H03.buggyAesGcmSivIvLen ∧
    ¬ EcKeyGroupOrderSafe Historical.H04.buggyEcKeyGroupOrder ∧
    ¬ PemCallerStackSafe Historical.H05.buggyPemStackFinalCnt ∧
    ¬ DanePkeysIndexSafe Historical.H06.buggyDanePkeysCheck ∧
    ¬ SuiteBKeyShareTupleSafe Historical.H07.buggySuiteBKeyShareWalk ∧
    ¬ EchHrrFallbackSafe Historical.H08.buggyEchHrrDecision ∧
    ¬ QuicRstreamLockSafe Historical.H09.buggyQuicRstreamLock ∧
    ¬ DgramDetectPeerAddrSafe Historical.H10.buggyDgramDetectPeerAddr ∧
    ¬ QuicRetireConnIdSafe Historical.H11.buggyQuicRetireConnId ∧
    ¬ QuicStreamGcTerminalSafe Historical.H12.buggyQuicStreamGcTerminal :=
  allTwelveHistoricalBugsDisproved

/-! ### Part 3: 12 Historical CVE Disproof Mirrors (Non-Vacuity) -/

example : ¬ Asn1EncLenSafe Historical.H01.buggyAsn1EncLen := Historical.H01.buggy_not_safe
example : ¬ AesSivAadOrderSafe Historical.H02.buggyAesSivAadOrder := Historical.H02.buggy_not_safe
example : ¬ AesGcmSivIvLenSafe Historical.H03.buggyAesGcmSivIvLen := Historical.H03.buggy_not_safe
example : ¬ EcKeyGroupOrderSafe Historical.H04.buggyEcKeyGroupOrder := Historical.H04.buggy_not_safe
example : ¬ PemCallerStackSafe Historical.H05.buggyPemStackFinalCnt := Historical.H05.disproof_buggy_not_safe
example : ¬ DanePkeysIndexSafe Historical.H06.buggyDanePkeysCheck := Historical.H06.disproof_buggy_not_safe
example : ¬ SuiteBKeyShareTupleSafe Historical.H07.buggySuiteBKeyShareWalk := Historical.H07.disproof_buggy_not_safe
example : ¬ EchHrrFallbackSafe Historical.H08.buggyEchHrrDecision := Historical.H08.disproof_buggy_not_safe
example : ¬ QuicRstreamLockSafe Historical.H09.buggyQuicRstreamLock := Historical.H09.buggy_violates_spec
example : ¬ DgramDetectPeerAddrSafe Historical.H10.buggyDgramDetectPeerAddr := Historical.H10.buggy_violates_spec
example : ¬ QuicRetireConnIdSafe Historical.H11.buggyQuicRetireConnId := Historical.H11.buggy_violates_spec
example : ¬ QuicStreamGcTerminalSafe Historical.H12.buggyQuicStreamGcTerminal := Historical.H12.buggy_violates_spec

/-! ### Part 4: Kernel Axiom Ceiling Pins (`34` pins, `<= {propext}`) -/

/-- info: 'OpenSSLCodeCert.Proofs.Slot1Crypto.slot1_all_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Slot1Crypto.slot1_all_safe

/-- info: 'OpenSSLCodeCert.Proofs.Compositional.slot2_all_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Compositional.slot2_all_safe

/-- info: 'OpenSSLCodeCert.Proofs.Compositional.slot3_all_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Compositional.slot3_all_safe

/-- info: 'OpenSSLCodeCert.Proofs.Compositional.allTwelveOpenSSLInvariants_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Compositional.allTwelveOpenSSLInvariants_sound

/-- info: 'OpenSSLCodeCert.BugInjection.allTwelveHistoricalBugsDisproved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.BugInjection.allTwelveHistoricalBugsDisproved

/-- info: 'OpenSSLCodeCert.Proofs.Slot2TlsX509.pemRollback_preserves_caller' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Slot2TlsX509.pemRollback_preserves_caller

/-- info: 'OpenSSLCodeCert.Proofs.Slot2TlsX509.danePrunedChainLen_le' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Slot2TlsX509.danePrunedChainLen_le

/-- info: 'OpenSSLCodeCert.Proofs.Slot2TlsX509.suiteBGroupTuples_exact' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Slot2TlsX509.suiteBGroupTuples_exact

/-- info: 'OpenSSLCodeCert.Proofs.Slot3QuicBio.sframeTrimOverlap_disjoint' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Slot3QuicBio.sframeTrimOverlap_disjoint

/-- info: 'OpenSSLCodeCert.Proofs.Compositional.twelveCveBoundaryChecks_all_pass' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Compositional.twelveCveBoundaryChecks_all_pass

/-- info: 'OpenSSLCodeCert.Proofs.Slot1Crypto.asn1EncLen_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Slot1Crypto.asn1EncLen_safe

/-- info: 'OpenSSLCodeCert.Proofs.Slot1Crypto.aesSivAadOrder_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Slot1Crypto.aesSivAadOrder_safe

/-- info: 'OpenSSLCodeCert.Proofs.Slot1Crypto.aesGcmSivIvLen_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Slot1Crypto.aesGcmSivIvLen_safe

/-- info: 'OpenSSLCodeCert.Proofs.Slot1Crypto.ecKeyGroupOrder_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Slot1Crypto.ecKeyGroupOrder_safe

/-- info: 'OpenSSLCodeCert.Proofs.Slot2TlsX509.pemStackFinalCnt_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Slot2TlsX509.pemStackFinalCnt_safe

/-- info: 'OpenSSLCodeCert.Proofs.Slot2TlsX509.danePkeysCheck_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Slot2TlsX509.danePkeysCheck_safe

/-- info: 'OpenSSLCodeCert.Proofs.Slot2TlsX509.suiteBKeyShareWalk_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Slot2TlsX509.suiteBKeyShareWalk_safe

/-- info: 'OpenSSLCodeCert.Proofs.Slot2TlsX509.echHrrDecision_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Slot2TlsX509.echHrrDecision_safe

/-- info: 'OpenSSLCodeCert.Proofs.Slot3QuicBio.quicRstreamLock_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Slot3QuicBio.quicRstreamLock_safe

/-- info: 'OpenSSLCodeCert.Proofs.Slot3QuicBio.dgramDetectPeerAddr_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Slot3QuicBio.dgramDetectPeerAddr_safe

/-- info: 'OpenSSLCodeCert.Proofs.Slot3QuicBio.quicRetireConnId_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Slot3QuicBio.quicRetireConnId_safe

/-- info: 'OpenSSLCodeCert.Proofs.Slot3QuicBio.quicStreamGcTerminal_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.Proofs.Slot3QuicBio.quicStreamGcTerminal_safe

/-- info: 'OpenSSLCodeCert.BugInjection.Historical.H01.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.BugInjection.Historical.H01.buggy_not_safe

/-- info: 'OpenSSLCodeCert.BugInjection.Historical.H02.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.BugInjection.Historical.H02.buggy_not_safe

/-- info: 'OpenSSLCodeCert.BugInjection.Historical.H03.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.BugInjection.Historical.H03.buggy_not_safe

/-- info: 'OpenSSLCodeCert.BugInjection.Historical.H04.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.BugInjection.Historical.H04.buggy_not_safe

/-- info: 'OpenSSLCodeCert.BugInjection.Historical.H05.disproof_buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.BugInjection.Historical.H05.disproof_buggy_not_safe

/-- info: 'OpenSSLCodeCert.BugInjection.Historical.H06.disproof_buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.BugInjection.Historical.H06.disproof_buggy_not_safe

/-- info: 'OpenSSLCodeCert.BugInjection.Historical.H07.disproof_buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.BugInjection.Historical.H07.disproof_buggy_not_safe

/-- info: 'OpenSSLCodeCert.BugInjection.Historical.H08.disproof_buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.BugInjection.Historical.H08.disproof_buggy_not_safe

/-- info: 'OpenSSLCodeCert.BugInjection.Historical.H09.buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.BugInjection.Historical.H09.buggy_violates_spec

/-- info: 'OpenSSLCodeCert.BugInjection.Historical.H10.buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.BugInjection.Historical.H10.buggy_violates_spec

/-- info: 'OpenSSLCodeCert.BugInjection.Historical.H11.buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.BugInjection.Historical.H11.buggy_violates_spec

/-- info: 'OpenSSLCodeCert.BugInjection.Historical.H12.buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSLCodeCert.BugInjection.Historical.H12.buggy_violates_spec
