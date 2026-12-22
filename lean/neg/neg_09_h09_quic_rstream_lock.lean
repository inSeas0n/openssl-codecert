/-
  neg_09_h09_quic_rstream_lock — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts that `quicRstreamLockModel` permits `read` (`op = 0`) while `range_locked = true`.
-/
import OpenSSLCodeCert

theorem neg_09_false_quic_lock :
    OpenSSLCodeCert.Spec.Slot3QuicBio.quicRstreamLockModel true 0 = true := by
  decide
