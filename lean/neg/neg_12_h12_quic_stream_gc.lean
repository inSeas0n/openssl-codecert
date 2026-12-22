/-
  neg_12_h12_quic_stream_gc — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts that `quicStreamGcTerminalModel` marks an active `RECV` (`1`) stream GC-ready without ACK.
-/
import OpenSSLCodeCert

theorem neg_12_false_quic_gc :
    OpenSSLCodeCert.Spec.Slot3QuicBio.quicStreamGcTerminalModel false 1 = true := by
  decide
