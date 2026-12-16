/* CommandsSender::sendLoggerDataRequest()
   Address: 0x42d6e0 (vendor datalogger binary, config-2.0.1-38)
   Decompiled 06.12.2026 via REA/Ghidra 12.1.4.

   Reads as: Command{version=1, req=case 0x66=102 (loggerGetData)} with an
   empty DataloggerDataReq submessage; serialized and sent.
*/

void __thiscall CommandsSender::sendLoggerDataRequest(CommandsSender *this)

{
  DataloggerDataReq *this_00;
  undefined1 local_68 [2];
  undefined1 auStack_58 [16];
  Command local_48 [16];
  undefined4 local_38;
  DataloggerDataReq *local_30;
  int local_24;

  Command::Command(local_48);
  local_38 = 1;
  if (local_24 != 0x66) {
    Command::clear_req();
    local_24 = 0x66;
    this_00 = operator_new(0x18);
    DataloggerDataReq::DataloggerDataReq(this_00);
    local_30 = this_00;
  }
  google::protobuf::MessageLite::SerializeAsString_abi_cxx11_();
  ComPort::commandSend(*(ComPort **)(this + 0x10),(ulonglong *)local_68);
  if (local_68[0] != auStack_58) {
    operator_delete(local_68[0]);
  }
  Command::~Command(local_48);
  return;
}