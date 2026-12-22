/-
  OpenSSLCodeCert.BugInjection.Historical.H12.Witness — CVE-2026-124709
  Reverted `ssl/quic/quic_stream_map.c`: hard-codes `recv_stream_fully_drained = 0`.
-/
namespace OpenSSLCodeCert.BugInjection.Historical.H12

/-- Reverted model matching pre-fix `openssl-4.1.1` (`patches/H12.diff`). -/
def buggyQuicStreamGcTerminal (stopAcked : Bool) (_st : Nat) : Bool :=
  stopAcked

/-- Concrete witness input: `QUIC_RSTREAM_STATE_RESET_RECVD (5)` with `acked_stop_sending = false`. -/
def witnessStopAcked : Bool := false
def witnessRecvState : Nat := 5

end OpenSSLCodeCert.BugInjection.Historical.H12
