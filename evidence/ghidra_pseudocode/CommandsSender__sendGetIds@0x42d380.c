/* function: CommandsSender::sendGetIds  addr: 0x42d380  source: REA/Ghidra 12.1.4 decompile */

/* CommandsSender::sendGetIds() */

void __thiscall CommandsSender::sendGetIds(CommandsSender *this)

{
  GetDeviceId *this_00;
  undefined1 *local_68 [2];
  undefined1 auStack_58 [16];
  Command local_48 [16];
  undefined4 local_38;
  GetDeviceId *local_30;
  int local_24;
  
  Command::Command(local_48);
  local_38 = 1;
  if (local_24 != 0x32) {
    Command::clear_req();
    local_24 = 0x32;
    this_00 = operator_new(0x18);
    GetDeviceId::GetDeviceId(this_00);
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

