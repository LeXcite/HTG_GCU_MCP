/* DataLoggerApp::on_startLogging_clicked()
   Address: 0x418ba0 (vendor datalogger binary, config-2.0.1-38)
   Decompiled 06.12.2026 via REA/Ghidra 12.1.4.

   Reads as: the GUI builds inputs = [0, 1, ..., N-1] where N comes from a
   combo-box preset table (CSWTCH_2332, 4 entries for indices 0..3; index >= 4
   gives N = 0x40 = 64), then calls
   CommandsSender::sendLoggerStart(&inputs, 0)  -- mode = 0 = active.
   The frequency field of DataloggerStart is never set by this path.
*/

void __thiscall DataLoggerApp::on_startLogging_clicked(DataLoggerApp *this)

{
  uint uVar1;
  undefined8 local_50;
  void *local_48;
  uint *local_40;
  uint *local_38;

  uVar1 = QComboBox::currentIndex();
  if (uVar1 < 4) {
    local_48 = (void *)0x0;
    local_40 = (uint *)0x0;
    local_38 = (uint *)0x0;
    uVar1 = *(uint *)(&CSWTCH_2332 + (ulonglong)uVar1 * 4);
    local_50._0_4_ = 0;
    if (uVar1 == 0) goto LAB_00418c60;
  }
  else {
    uVar1 = 0x40;
  }
  local_50._0_4_ = 0;
  local_38 = (uint *)0x0;
  local_40 = (uint *)0x0;
  local_48 = (void *)0x0;
  do {
    while (local_38 == local_40) {
      std::vector<unsigned_int,std::allocator<unsigned_int>>::
      _M_emplace_back_aux<unsigned_int_const&>
                ((vector<unsigned_int,std::allocator<unsigned_int>> *)&local_48,
                 (undefined4 *)&local_50);
      local_50._0_4_ = (uint)local_50 + 1;
      if (uVar1 <= (uint)local_50) goto LAB_00418c60;
    }
    if (local_40 != (uint *)0x0) {
      *local_40 = (uint)local_50;
    }
    local_50._0_4_ = (uint)local_50 + 1;
    local_40 = local_40 + 1;
  } while ((uint)local_50 < uVar1);
LAB_00418c60:
  CommandsSender::sendLoggerStart((CommandsSender *)(this + 0x170),&local_48,0);
  local_50 = QString::fromAscii_helper("Sent start request",0x12);
  addLog(this,(QString *)&local_50);
  QString::~QString((QString *)&local_50);
  if (local_48 != (void *)0x0) {
    operator_delete(local_48);
  }
  return;
}