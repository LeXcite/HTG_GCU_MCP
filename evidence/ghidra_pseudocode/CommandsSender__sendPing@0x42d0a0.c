/* function: CommandsSender::sendPing  addr: 0x42d0a0  source: REA/Ghidra 12.1.4 decompile */

/* CommandsSender::sendPing(unsigned int) */

void __thiscall CommandsSender::sendPing(CommandsSender *this,undefined4 param_1)

{
  Ping *this_00;
  undefined1 *local_78 [2];
  undefined1 auStack_68 [16];
  Command local_58 [16];
  undefined4 local_48;
  Ping *local_40;
  int local_34;
  
  Command::Command(local_58);
  local_48 = 1;
  if (local_34 != 7) {
    Command::clear_req();
    local_34 = 7;
    this_00 = operator_new(0x18);
    Ping::Ping(this_00);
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

