/* CommandsSender::sendLoggerStop()
   Address: 0x42d7c0 (vendor datalogger binary, config-2.0.1-38)
   Decompiled 06.12.2026 via REA/Ghidra 12.1.4.

   Reads as: Command{version=1, req=case 0x65=101 (loggerStop)} with an
   empty DataloggerStop submessage; serialized and sent.
*/

void __thiscall CommandsSender::sendLoggerStop(CommandsSender *this)

{
  DataloggerStop *this_00;
  undefined1 local_68 [2];
  undefined1 auStack_58 [16];
  Command local_48 [16];
  undefined4 local_38;
  DataloggerStop *local_30;
  int local_24;

  Command::Command(local_48);
  local_38 = 1;
  if (local_24 != 0x65) {
    Command::clear_req();
    local_24 = 0x65;
    this_00 = operator_new(0x18);
    DataloggerStop::DataloggerStop(this_00);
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