/-
  OpenSSLCodeCert.Spec.VectorSchema — Shared Golden Vector Schema & JSON Serializer
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
  Each SMAT slot exports `goldenVectors : List GoldenVector` without touching shared files.
-/

namespace OpenSSLCodeCert.Spec.VectorSchema

structure GoldenVector where
  id : String
  bugId : String
  cve : String
  slot : String
  label : String
  expectedBit : Nat
  inputsJson : String
  deriving Repr

def bitOf (b : Bool) : Nat :=
  if b then 1 else 0

def boolJson (b : Bool) : String :=
  if b then "true" else "false"

private def hexDigit (n : Nat) : String :=
  match n % 16 with
  | 0 => "0" | 1 => "1" | 2 => "2" | 3 => "3"
  | 4 => "4" | 5 => "5" | 6 => "6" | 7 => "7"
  | 8 => "8" | 9 => "9" | 10 => "a" | 11 => "b"
  | 12 => "c" | 13 => "d" | 14 => "e" | _ => "f"

private def escapeChar (c : Char) : String :=
  let n := c.toNat
  if decide (n = 34) then "\\\""
  else if decide (n = 92) then "\\\\"
  else if decide (n = 9) then "\\t"
  else if decide (n = 10) then "\\n"
  else if decide (n = 13) then "\\r"
  else if decide (n < 32) || decide (n = 127) then
    "\\u00" ++ hexDigit (n / 16) ++ hexDigit (n % 16)
  else
    String.singleton c

def strJson (s : String) : String :=
  "\"" ++ String.join (s.toList.map escapeChar) ++ "\""

def optStrJson : Option String → String
  | none => "null"
  | some s => strJson s

def natListJson (xs : List Nat) : String :=
  "[" ++ String.intercalate ", " (xs.map toString) ++ "]"

def formatRow (r : GoldenVector) : String :=
  "    {\n" ++
  "      \"id\": " ++ strJson r.id ++ ",\n" ++
  "      \"bug_id\": " ++ strJson r.bugId ++ ",\n" ++
  "      \"cve\": " ++ strJson r.cve ++ ",\n" ++
  "      \"slot\": " ++ strJson r.slot ++ ",\n" ++
  "      \"label\": " ++ strJson r.label ++ ",\n" ++
  "      \"expected_bit\": " ++ toString r.expectedBit ++ ",\n" ++
  "      \"inputs\": " ++ r.inputsJson ++ "\n" ++
  "    }"

def renderGoldenVectorsJson (rows : List GoldenVector) : String :=
  let total := rows.length
  let ones := (rows.filter (fun r => decide (r.expectedBit = 1))).length
  let zeros := (rows.filter (fun r => decide (r.expectedBit = 0))).length
  let body := String.intercalate ",\n" (rows.map formatRow)
  "{\n" ++
  "  \"schema_version\": \"1.0\",\n" ++
  "  \"project\": \"OpenSSLCodeCert\",\n" ++
  "  \"upstream_tag\": \"openssl-4.1.1\",\n" ++
  "  \"upstream_commit\": \"e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39\",\n" ++
  "  \"lean_toolchain\": \"leanprover/lean4:v4.37.0\",\n" ++
  "  \"total_vectors\": " ++ toString total ++ ",\n" ++
  "  \"expected_ones\": " ++ toString ones ++ ",\n" ++
  "  \"expected_zeros\": " ++ toString zeros ++ ",\n" ++
  "  \"vectors\": [\n" ++
  body ++ "\n" ++
  "  ]\n" ++
  "}\n"

end OpenSSLCodeCert.Spec.VectorSchema
