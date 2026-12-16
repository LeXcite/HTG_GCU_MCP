/* function: CommandsSender::sendKeyExchange  addr: 0x42ce80  source: REA/Ghidra 12.1.4 decompile */

/* CommandsSender::sendKeyExchange(std::__cxx11::string const&) */

void __thiscall CommandsSender::sendKeyExchange(CommandsSender *this,undefined8 *param_1)

{
  KeyExchangeRequest *this_00;
  undefined1 *local_78 [2];
  undefined1 auStack_68 [16];
  Command local_58 [16];
  undefined4 local_48;
  KeyExchangeRequest *local_40;
  int local_34;
  
  Command::Command(local_58);
  local_48 = 1;
  if (local_34 != 10) {
    Command::clear_req();
    local_34 = 10;
    this_00 = operator_new(0x20);
    KeyExchangeRequest::KeyExchangeRequest(this_00);
    local_40 = this_00;
  }
  if (*(string **)(local_40 + 0x10) ==
      (string *)&_ZN6google8protobuf8internal26fixed_address_empty_stringB5cxx11E) {
    google::protobuf::internal::ArenaStringPtr::CreateInstanceNoArena
              ((ArenaStringPtr *)(local_40 + 0x10),param_1);
  }
  else {
    std::__cxx11::string::_M_assign(*(string **)(local_40 + 0x10));
  }
  google::protobuf::MessageLite::SerializeAsString_abi_cxx11_();
  ComPort::commandSend(*(ComPort **)(this + 0x10),(ulonglong *)local_78);
  if (local_78[0] != auStack_68) {
    operator_delete(local_78[0]);
  }
  Command::~Command(local_58);
  return;
}

