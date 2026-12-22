/-
  OpenSSLCodeCert.BugInjection.Historical.H09.Witness — CVE-2026-95691
  Reverted `ssl/quic/quic_rstream.c`: omits `range_locked` guard on read/get_record/release_record.
-/
namespace OpenSSLCodeCert.BugInjection.Historical.H09

/-- Reverted model matching pre-fix `openssl-4.1.1` (`patches/H09.diff`). -/
def buggyQuicRstreamLock (_locked : Bool) (op : Nat) : Bool :=
  match op with
  | 0 | 1 | 2 => true
  | _ => false

/-- Concrete witness input: read (`op = 0`) while a zero-copy record is locked (`locked = true`). -/
def witnessLocked : Bool := true
def witnessOp : Nat := 0

end OpenSSLCodeCert.BugInjection.Historical.H09
