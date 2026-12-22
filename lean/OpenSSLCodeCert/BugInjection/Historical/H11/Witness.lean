/-
  OpenSSLCodeCert.BugInjection.Historical.H11.Witness — CVE-2026-107494
  Reverted `ssl/quic/quic_channel.c`: fails to ignore duplicate `new_remote_seq_num == cur_remote_seq_num`.
-/
namespace OpenSSLCodeCert.BugInjection.Historical.H11

/-- Reverted model matching pre-fix `openssl-4.1.1` (`patches/H11.diff`). -/
def buggyQuicRetireConnId (_newSeq _curSeq newRetire curRetire : Nat) : Bool :=
  decide (newRetire - curRetire ≤ 10)

/-- Concrete witness input: retransmitted `NEW_CONNECTION_ID` with `seq = 5`, `retire = 5`. -/
def witnessNewSeq : Nat := 5
def witnessCurSeq : Nat := 5
def witnessNewRetire : Nat := 5
def witnessCurRetire : Nat := 0

end OpenSSLCodeCert.BugInjection.Historical.H11
