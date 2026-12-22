/-
  OpenSSLCodeCert.BugInjection.Historical.H10.Witness — CVE-2026-88822
  Reverted `crypto/bio/bss_dgram.c`: leaves `xaddr` uninitialized (ignores zero-init invariant).
-/
namespace OpenSSLCodeCert.BugInjection.Historical.H10

/-- Reverted model matching pre-fix `openssl-4.1.1` (`patches/H10.diff`). -/
def buggyDgramDetectPeerAddr (_xaddrZeroed : Bool) (passedLen bioAddrSize : Nat) : Bool :=
  decide (bioAddrSize ≤ passedLen)

/-- Concrete witness input: unzeroed `xaddr` returned with `passedLen = bioAddrSize = 28` (IPv6). -/
def witnessXaddrZeroed : Bool := false
def witnessPassedLen : Nat := 28
def witnessBioAddrSize : Nat := 28

end OpenSSLCodeCert.BugInjection.Historical.H10
