/* function: CommandsSender::sendScopeDataRequest  addr: 0x42f4b0  source: REA/Ghidra 12.1.4 decompile */
/* target: vendor datalogger binary, sha256 af7e6bb0b07a025b1e98538a2b4bdf335a994f363ad7a6c8f1f18f45b047d654 */
/* captured: 2026-12-07, question: what wire bytes does the vendor app send for field 220 (scopeData)? */
/* answer: Command{version=1 (local_48=1), oneof case 0xdc=220, ScopeDataReq{channel=param}} - */
/*         identical to raw_exchange(220, pb_varint_field(1, ch)). Single send, no setup command. */
/* context: the only xref to this function is a data pointer at 0x489d74 (no code caller found); */
/*          DataLoggerApp has no scope-response handler symbol - the GUI likely never calls it. */

/* CommandsSender::sendScopeDataRequest(int) */

void __thiscall CommandsSender::sendScopeDataRequest(CommandsSender *this,undefined4 param_1)

{
  ScopeDataReq *this_00;
  undefined1 *local_78 [2];
  undefined1 auStack_68 [16];
  Command local_58 [16];
  undefined4 local_48;
  ScopeDataReq *local_40;
  int local_34;
  
  Command::Command(local_58);
  local_48 = 1;
  if (local_34 != 0xdc) {
    Command::clear_req();
    local_34 = 0xdc;
    this_00 = operator_new(0x18);
    ScopeDataReq::ScopeDataReq(this_00);
    local_40 = this_00;
  }
  *(undefined4 *)(local_40 + 0x10) = param_1;
  google::protobuf::MessageLite::SerializeAsString_abi_cxx11_();
  ComPort::commandSend(*(ComPort **)(this + 0x10),(ulonglong *)local_78);
  if (local_78[0] != auStack_68) {
    operator_delete(local_78[0]);
  }
  Command::~Command(local_58);
  return;
}
