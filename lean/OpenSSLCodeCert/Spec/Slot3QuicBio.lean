/-
  OpenSSLCodeCert.Spec.Slot3QuicBio — Tier-2 Executable Model & Golden Vectors (Peer 3: H09–H12)
  Target: openssl/openssl tag `openssl-4.1.1` (commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound, <= {propext}).
-/
import Vendor.ConstellationCoreSingle
import OpenSSLCodeCert.Spec.VectorSchema

namespace OpenSSLCodeCert.Spec.Slot3QuicBio

open OpenSSLCodeCert.Spec.VectorSchema

/-! ### H09 (`CVE-2026-95691`): QUIC receive-stream zero-copy range lock -/

/-- Models `ossl_quic_rstream_{read(0), get_record(1), release_record(2)}`
    guarded by `qrs->fs.range_locked` in `ssl/quic/quic_rstream.c`. -/
def quicRstreamLockModel (locked : Bool) (op : Nat) : Bool :=
  match op with
  | 0 => !locked
  | 1 => !locked
  | 2 => locked
  | _ => false

/-- Models the overlapping-prefix discard in `ossl_sframe_set_insert()` while
    `fs->range_locked` holds `[lockStart, lockEnd)` (returns trimmed `[newStart, rEnd)`). -/
def sframeTrimOverlap (locked : Bool) (lockStart lockEnd rStart rEnd : Nat) : Nat × Nat :=
  if locked && decide (rStart < lockEnd) && decide (lockStart < rEnd) then
    let overlapEnd := if rEnd < lockEnd then rEnd else lockEnd
    (overlapEnd, rEnd)
  else
    (rStart, rEnd)

/-- Evaluates a vector row for H09 (`op ∈ {0,1,2}`, `dataLen > 0`, optional covering frame). -/
def h09Eval (coverLen dataLen : Nat) (locked : Bool) (op : Nat) : Bool :=
  if decide (dataLen = 0) then false
  else
    let _ := sframeTrimOverlap locked 0 dataLen 0 coverLen
    quicRstreamLockModel locked op

/-! ### H10 (`CVE-2026-88822`): `BIO_CTRL_DGRAM_DETECT_PEER_ADDR` sizing & zero-init -/

/-- Models `BIO_CTRL_DGRAM_DETECT_PEER_ADDR` safety predicate from `crypto/bio/bss_dgram.c`,
    reusing `ConstellationCore.ByteSec.sliceInBounds` for the buffer-length bound. -/
def dgramDetectPeerAddrModel (xaddrZeroed : Bool) (passedLen bioAddrSize : Nat) : Bool :=
  xaddrZeroed && ConstellationCore.ByteSec.sliceInBounds 0 bioAddrSize passedLen

/-- Expected `sockaddr` size on Linux LP64 (`AF_INET=2 -> 16`, `AF_INET6=10 -> 28`). -/
def dgramFamilySize (family : Nat) : Nat :=
  if decide (family = 10) then 28
  else if decide (family = 2) then 16
  else 112

/-- Evaluates a vector row for H10 against the real `BIO_ctrl` parameter tuple. -/
def h10Eval (connected : Bool) (family passedLen : Nat) (presetPeer xaddrZeroed : Bool) : Bool :=
  let addrSz := dgramFamilySize family
  dgramDetectPeerAddrModel (xaddrZeroed && (connected || presetPeer)) passedLen addrSz

/-! ### H11 (`CVE-2026-107494`): `NEW_CONNECTION_ID` retransmission & retire backlog -/

/-- Models `ossl_quic_channel_on_new_conn_id()` guard checks in `ssl/quic/quic_channel.c`
    for `newRetire - curRetire ≤ 10` and `newSeq ≠ curSeq`. -/
def quicRetireConnIdModel (newSeq curSeq newRetire curRetire : Nat) : Bool :=
  decide (newRetire - curRetire ≤ 10) && decide (newSeq ≠ curSeq)

/-- Evaluates a vector row for H11 over valid OpenSSL inputs (`newSeq ≥ curSeq`,
    `newRetire ≥ curRetire`, `newSeq - newRetire ≤ 1`). -/
def h11Eval (curRetire curSeq newRetire newSeq : Nat) : Bool :=
  quicRetireConnIdModel newSeq curSeq newRetire curRetire

/-! ### H12 (`CVE-2026-124709`): `qsm_recv_part_is_terminal` GC drainage predicate -/

/-- Models `qsm_recv_part_is_terminal(qs) || qs->acked_stop_sending` in
    `ssl/quic/quic_stream_map.c` (`DATA_RECVD=3, DATA_READ=4, RESET_RECVD=5, RESET_READ=6`). -/
def quicStreamGcTerminalModel (stopAcked : Bool) (st : Nat) : Bool :=
  if stopAcked then true
  else
    match st with
    | 3 | 4 | 5 | 6 => true
    | _ => false

/-! ### Golden Vector Constructors (Flat Sorted-Key JSON for `c11_parity_runner.py`) -/

private def mkH09 (id label : String) (coverLen dataLen : Nat) (locked : Bool) (op : Nat) :
    GoldenVector :=
  { id := id
    bugId := "H09"
    cve := "CVE-2026-95691"
    slot := "slot3"
    label := label
    expectedBit := bitOf (h09Eval coverLen dataLen locked op)
    inputsJson :=
      "{\"cover_len\": " ++ toString coverLen ++
      ", \"data_len\": " ++ toString dataLen ++
      ", \"locked\": " ++ boolJson locked ++
      ", \"op\": " ++ toString op ++ "}" }

private def mkH10 (id label : String) (connected : Bool) (family passedLen : Nat)
    (presetPeer xaddrZeroed : Bool) : GoldenVector :=
  { id := id
    bugId := "H10"
    cve := "CVE-2026-88822"
    slot := "slot3"
    label := label
    expectedBit := bitOf (h10Eval connected family passedLen presetPeer xaddrZeroed)
    inputsJson :=
      "{\"connected\": " ++ boolJson connected ++
      ", \"family\": " ++ toString family ++
      ", \"passed_len\": " ++ toString passedLen ++
      ", \"preset_peer\": " ++ boolJson presetPeer ++
      ", \"xaddr_zeroed\": " ++ boolJson xaddrZeroed ++ "}" }

private def mkH11 (id label : String) (curRetire curSeq newRetire newSeq : Nat) : GoldenVector :=
  { id := id
    bugId := "H11"
    cve := "CVE-2026-107494"
    slot := "slot3"
    label := label
    expectedBit := bitOf (h11Eval curRetire curSeq newRetire newSeq)
    inputsJson :=
      "{\"cur_retire\": " ++ toString curRetire ++
      ", \"cur_seq\": " ++ toString curSeq ++
      ", \"new_retire\": " ++ toString newRetire ++
      ", \"new_seq\": " ++ toString newSeq ++ "}" }

private def mkH12 (id label : String) (recvState sendKind : Nat) (stopAcked : Bool) : GoldenVector :=
  { id := id
    bugId := "H12"
    cve := "CVE-2026-124709"
    slot := "slot3"
    label := label
    expectedBit := bitOf (quicStreamGcTerminalModel stopAcked recvState)
    inputsJson :=
      "{\"recv_state\": " ++ toString recvState ++
      ", \"send_kind\": " ++ toString sendKind ++
      ", \"stop_acked\": " ++ boolJson stopAcked ++ "}" }

/-- 50 balanced golden vectors across `H09..H12` (`H09`: 12, `H10`: 12, `H11`: 12, `H12`: 14). -/
def goldenVectors : List GoldenVector := [
  -- H09: CVE-2026-95691 (6 accept, 6 reject)
  mkH09 "H09-01" "read_unlocked_16"             0   16 false 0,
  mkH09 "H09-02" "read_unlocked_64"             0   64 false 0,
  mkH09 "H09-03" "read_locked_32_cover_128"   128   32 true  0,
  mkH09 "H09-04" "read_locked_48_cover_48"     48   48 true  0,
  mkH09 "H09-05" "get_record_unlocked_32"       0   32 false 1,
  mkH09 "H09-06" "get_record_unlocked_1200"     0 1200 false 1,
  mkH09 "H09-07" "get_record_locked_32_cov128" 128  32 true  1,
  mkH09 "H09-08" "get_record_locked_64_cov96"  96   64 true  1,
  mkH09 "H09-09" "release_unlocked_32"          0   32 false 2,
  mkH09 "H09-10" "release_unlocked_64"          0   64 false 2,
  mkH09 "H09-11" "release_locked_32_cover_128" 128  32 true  2,
  mkH09 "H09-12" "release_locked_64_no_cover"   0   64 true  2,
  -- H10: CVE-2026-88822 (6 accept, 6 reject)
  mkH10 "H10-01" "ipv6_conn_len_28"            true  10  28 false true,
  mkH10 "H10-02" "ipv6_conn_len_64"            true  10  64 false true,
  mkH10 "H10-03" "ipv6_conn_len_112"           true  10 112 false true,
  mkH10 "H10-04" "ipv6_preset_len_28"          false 10  28 true  true,
  mkH10 "H10-05" "ipv4_conn_len_16"            true   2  16 false true,
  mkH10 "H10-06" "ipv4_preset_len_112"         false  2 112 true  true,
  mkH10 "H10-07" "ipv6_conn_trunc_16"          true  10  16 false true,
  mkH10 "H10-08" "ipv6_conn_trunc_27"          true  10  27 false true,
  mkH10 "H10-09" "ipv6_conn_trunc_8"           true  10   8 false true,
  mkH10 "H10-10" "ipv6_unconnected_28"         false 10  28 false true,
  mkH10 "H10-11" "ipv4_conn_trunc_15"          true   2  15 false true,
  mkH10 "H10-12" "ipv4_unconnected_16"         false  2  16 false true,
  -- H11: CVE-2026-107494 (6 accept, 6 reject)
  mkH11 "H11-01" "advance_seq1_gap0"            0  0  0  1,
  mkH11 "H11-02" "advance_seq1_gap1"            0  0  1  1,
  mkH11 "H11-03" "advance_seq5_gap5"            0  0  5  5,
  mkH11 "H11-04" "advance_seq10_gap10_edge"     0  0 10 10,
  mkH11 "H11-05" "advance_offset_gap10_edge"    2  2 12 12,
  mkH11 "H11-06" "advance_gap10_delta1"         1  3 11 12,
  mkH11 "H11-07" "reject_gap11_from_0"          0  0 11 11,
  mkH11 "H11-08" "reject_gap11_from_2"          2  2 13 13,
  mkH11 "H11-09" "reject_gap11_delta1"          0  0 11 12,
  mkH11 "H11-10" "reject_dup_seq1_gap1"         0  1  1  1,
  mkH11 "H11-11" "reject_dup_seq5_gap5"         0  5  5  5,
  mkH11 "H11-12" "reject_dup_seq10_gap10"       0 10 10 10,
  -- H12: CVE-2026-124709 (streams with recv part, recv_state 1..6 across uni & closed-send bidi; 8 accept, 6 reject)
  mkH12 "H12-01" "uni_state_recv_no_ack"           1 0 false,
  mkH12 "H12-02" "uni_state_size_known_no_ack"     2 0 false,
  mkH12 "H12-03" "bidi_dr_state_recv_no_ack"       1 1 false,
  mkH12 "H12-04" "bidi_dr_state_size_known_no_ack" 2 1 false,
  mkH12 "H12-05" "bidi_rr_state_recv_no_ack"       1 2 false,
  mkH12 "H12-06" "bidi_rr_state_size_known_no_ack" 2 2 false,
  mkH12 "H12-07" "uni_state_data_recvd_no_ack"     3 0 false,
  mkH12 "H12-08" "uni_state_data_read_no_ack"      4 0 false,
  mkH12 "H12-09" "uni_state_reset_recvd_no_ack"    5 0 false,
  mkH12 "H12-10" "uni_state_reset_read_no_ack"     6 0 false,
  mkH12 "H12-11" "uni_state_recv_acked"            1 0 true,
  mkH12 "H12-12" "uni_state_size_known_acked"      2 0 true,
  mkH12 "H12-13" "bidi_dr_state_reset_recvd_no_ack" 5 1 false,
  mkH12 "H12-14" "bidi_rr_state_reset_read_acked"  6 2 true
]

end OpenSSLCodeCert.Spec.Slot3QuicBio
