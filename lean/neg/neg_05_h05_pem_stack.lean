/-
  neg_05_h05_pem_stack — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts that `pemStackFinalCnt` wipes a caller-supplied stack (`preserveCnt = 2`) on error.
-/
import OpenSSLCodeCert

theorem neg_05_false_pem_wipe :
    OpenSSLCodeCert.Spec.Slot2TlsX509.pemStackFinalCnt true 2 1 false = 0 := by
  decide
