/-
  neg_11_h11_quic_retire_cid — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts that `quicRetireConnIdModel` accepts a duplicate `newSeq = curSeq = 5`.
-/
import OpenSSLCodeCert

theorem neg_11_false_quic_dup_seq :
    OpenSSLCodeCert.Spec.Slot3QuicBio.quicRetireConnIdModel 5 5 5 0 = true := by
  decide
