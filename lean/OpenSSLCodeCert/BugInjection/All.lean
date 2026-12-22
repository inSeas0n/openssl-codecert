/-
  OpenSSLCodeCert.BugInjection.All — Aggregate Re-Export & 12/12 Historical CVE Disproof Bundle
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound, <= {propext}).
-/
import OpenSSLCodeCert.BugInjection.Historical.H01.Witness
import OpenSSLCodeCert.BugInjection.Historical.H01.NonVacuity
import OpenSSLCodeCert.BugInjection.Historical.H01.Disproof
import OpenSSLCodeCert.BugInjection.Historical.H02.Witness
import OpenSSLCodeCert.BugInjection.Historical.H02.NonVacuity
import OpenSSLCodeCert.BugInjection.Historical.H02.Disproof
import OpenSSLCodeCert.BugInjection.Historical.H03.Witness
import OpenSSLCodeCert.BugInjection.Historical.H03.NonVacuity
import OpenSSLCodeCert.BugInjection.Historical.H03.Disproof
import OpenSSLCodeCert.BugInjection.Historical.H04.Witness
import OpenSSLCodeCert.BugInjection.Historical.H04.NonVacuity
import OpenSSLCodeCert.BugInjection.Historical.H04.Disproof
import OpenSSLCodeCert.BugInjection.Historical.H05.Witness
import OpenSSLCodeCert.BugInjection.Historical.H05.NonVacuity
import OpenSSLCodeCert.BugInjection.Historical.H05.Disproof
import OpenSSLCodeCert.BugInjection.Historical.H06.Witness
import OpenSSLCodeCert.BugInjection.Historical.H06.NonVacuity
import OpenSSLCodeCert.BugInjection.Historical.H06.Disproof
import OpenSSLCodeCert.BugInjection.Historical.H07.Witness
import OpenSSLCodeCert.BugInjection.Historical.H07.NonVacuity
import OpenSSLCodeCert.BugInjection.Historical.H07.Disproof
import OpenSSLCodeCert.BugInjection.Historical.H08.Witness
import OpenSSLCodeCert.BugInjection.Historical.H08.NonVacuity
import OpenSSLCodeCert.BugInjection.Historical.H08.Disproof
import OpenSSLCodeCert.BugInjection.Historical.H09.Witness
import OpenSSLCodeCert.BugInjection.Historical.H09.NonVacuity
import OpenSSLCodeCert.BugInjection.Historical.H09.Disproof
import OpenSSLCodeCert.BugInjection.Historical.H10.Witness
import OpenSSLCodeCert.BugInjection.Historical.H10.NonVacuity
import OpenSSLCodeCert.BugInjection.Historical.H10.Disproof
import OpenSSLCodeCert.BugInjection.Historical.H11.Witness
import OpenSSLCodeCert.BugInjection.Historical.H11.NonVacuity
import OpenSSLCodeCert.BugInjection.Historical.H11.Disproof
import OpenSSLCodeCert.BugInjection.Historical.H12.Witness
import OpenSSLCodeCert.BugInjection.Historical.H12.NonVacuity
import OpenSSLCodeCert.BugInjection.Historical.H12.Disproof

namespace OpenSSLCodeCert.BugInjection

open OpenSSLCodeCert.Spec

/-- Non-vacuity certificate: every one of the 12 historical CVE buggy models (`H01..H12`)
    is strictly disproved against its corresponding Tier-1 specification predicate. -/
theorem allTwelveHistoricalBugsDisproved :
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
  ⟨Historical.H01.buggy_not_safe,
   Historical.H02.buggy_not_safe,
   Historical.H03.buggy_not_safe,
   Historical.H04.buggy_not_safe,
   Historical.H05.disproof_buggy_not_safe,
   Historical.H06.disproof_buggy_not_safe,
   Historical.H07.disproof_buggy_not_safe,
   Historical.H08.disproof_buggy_not_safe,
   Historical.H09.buggy_violates_spec,
   Historical.H10.buggy_violates_spec,
   Historical.H11.buggy_violates_spec,
   Historical.H12.buggy_violates_spec⟩

end OpenSSLCodeCert.BugInjection
