/-
  neg_06_h06_dane_pkeys — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts that `danePkeysCheck` accepts a NULL certificate entry at clamped index `0`.
-/
import OpenSSLCodeCert

theorem neg_06_false_dane_null :
    OpenSSLCodeCert.Spec.Slot2TlsX509.danePkeysCheck 0 1 false = true := by
  decide
