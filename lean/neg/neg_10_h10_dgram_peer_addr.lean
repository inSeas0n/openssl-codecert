/-
  neg_10_h10_dgram_peer_addr — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts that `dgramDetectPeerAddrModel` accepts an uninitialized (`xaddrZeroed = false`) `BIO_ADDR`.
-/
import OpenSSLCodeCert

theorem neg_10_false_dgram_uninit :
    OpenSSLCodeCert.Spec.Slot3QuicBio.dgramDetectPeerAddrModel false 28 28 = true := by
  decide
