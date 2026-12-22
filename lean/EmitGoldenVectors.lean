/-
  EmitGoldenVectors — Concatenates Golden Vectors from all 3 Disjoint SMAT Slots
  Honors `--stdout` (for CI diff checks) and `--out <path>` (default `../artifacts/golden_vectors.json`).
-/
import OpenSSLCodeCert

open OpenSSLCodeCert.Spec.VectorSchema

namespace EmitGoldenVectors

def allRows : List GoldenVector :=
  OpenSSLCodeCert.Spec.Slot1Crypto.goldenVectors ++
  OpenSSLCodeCert.Spec.Slot2TlsX509.goldenVectors ++
  OpenSSLCodeCert.Spec.Slot3QuicBio.goldenVectors

def renderJson : String :=
  renderGoldenVectorsJson allRows

end EmitGoldenVectors

def main (args : List String) : IO Unit := do
  let json := EmitGoldenVectors.renderJson
  match args with
  | ["--stdout"] =>
      IO.print json
  | ["--out", p] =>
      let outPath := System.FilePath.mk p
      IO.FS.writeFile outPath json
      IO.println s!"Wrote {outPath} ({json.utf8ByteSize} bytes, {EmitGoldenVectors.allRows.length} vectors)"
  | [p] =>
      let outPath := System.FilePath.mk p
      IO.FS.writeFile outPath json
      IO.println s!"Wrote {outPath} ({json.utf8ByteSize} bytes, {EmitGoldenVectors.allRows.length} vectors)"
  | _ =>
      let outPath := System.FilePath.mk "../artifacts/golden_vectors.json"
      IO.FS.writeFile outPath json
      IO.println s!"Wrote {outPath} ({json.utf8ByteSize} bytes, {EmitGoldenVectors.allRows.length} vectors)"
