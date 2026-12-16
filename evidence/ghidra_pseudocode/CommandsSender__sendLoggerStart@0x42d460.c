/* CommandsSender::sendLoggerStart(std::vector<unsigned int, std::allocator<unsigned int> >&, bool)
   Address: 0x42d460 (vendor datalogger binary, config-2.0.1-38)
   Decompiled 06.12.2026 via REA/Ghidra 12.1.4.

   Reads as: Command{version=1, req=case 100 (loggerStart)};
   the vector is appended element-wise into DataloggerStart.inputs (repeated
   uint32, field 2 - RepeatedField layout: size at +0x10, capacity +0x14,
   data ptr +0x18, element stride 4); the bool parameter is stored at +0x28
   (mode, field 3). The frequency field (field 1) is NOT set here - the GUI
   leaves it at its default. Serialized and sent via ComPort::commandSend.
*/

void __thiscall
CommandsSender::sendLoggerStart(CommandsSender *this,undefined8 *param_1,uint param_2)

{
  undefined4 uVar1;
  undefined4 *puVar2;
  type_info *ptVar3;
  DataloggerStart *pDVar4;
  longlong lVar5;
  undefined8 *puVar6;
  int iVar7;
  int iVar8;
  undefined4 *puVar9;
  longlong *plVar10;
  undefined1 local_98 [2];
  undefined1 auStack_88 [16];
  Command local_78 [16];
  undefined4 local_68;
  DataloggerStart *local_60;
  int local_54;

  Command::Command(local_78);
  local_68 = 1;
  if (local_54 != 100) {
    Command::clear_req();
    local_54 = 100;
    pDVar4 = operator_new(0x30);
    DataloggerStart::DataloggerStart(pDVar4);
    local_60 = pDVar4;
  }
  pDVar4 = local_60;
  puVar9 = (undefined4 *)*param_1;
  puVar2 = (undefined4 *)param_1[1];
  if (puVar2 != puVar9) {
    iVar7 = *(int *)(local_60 + 0x10);
    plVar10 = *(longlong **)(local_60 + 0x18);
    do {
      uVar1 = *puVar9;
      if (iVar7 == *(int *)(pDVar4 + 0x14)) {
        iVar8 = iVar7 + 1;
        if (plVar10 == (longlong *)0x0) {
          if (iVar8 <= iVar7 * 2) {
            iVar8 = iVar7 * 2;
          }
          if (iVar8 < 4) {
            iVar8 = 4;
          }
LAB_0042d62e:
          puVar6 = operator_new((longlong)iVar8 * 4 + 8);
          iVar7 = *(int *)(pDVar4 + 0x10);
          *(undefined8 **)(pDVar4 + 0x18) = puVar6;
          lVar5 = (longlong)*(int *)(pDVar4 + 0x14);
          *puVar6 = 0;
          *(int *)(pDVar4 + 0x14) = iVar8;
          if (0 < iVar7) {
LAB_0042d580:
            memcpy(puVar6 + 1,plVar10 + 1,(longlong)iVar7 << 2);
          }
          if (plVar10 != (longlong *)0x0) goto LAB_0042d597;
        }
        else {
          ptVar3 = (type_info *)*plVar10;
          if (iVar8 <= iVar7 * 2) {
            iVar8 = iVar7 * 2;
          }
          if (iVar8 < 4) {
            iVar8 = 4;
          }
          if (ptVar3 == (type_info *)0x0) goto LAB_0042d62e;
          if (*(longlong *)(ptVar3 + 0x78) != 0) {
            google::protobuf::Arena::OnArenaAllocation(ptVar3,(ulonglong)&_ZTIc);
          }
          puVar6 = (undefined8 *)
                   google::protobuf::internal::ArenaImpl::AllocateAligned((ulonglong)ptVar3);
          iVar7 = *(int *)(pDVar4 + 0x10);
          *(undefined8 **)(pDVar4 + 0x18) = puVar6;
          *puVar6 = ptVar3;
          lVar5 = (longlong)*(int *)(pDVar4 + 0x14);
          *(int *)(pDVar4 + 0x14) = iVar8;
          if (0 < iVar7) goto LAB_0042d580;
LAB_0042d597:
          if (*plVar10 == 0) {
            operator_delete(plVar10,lVar5 * 4 + 8);
          }
        }
        plVar10 = *(longlong **)(pDVar4 + 0x18);
        iVar7 = *(int *)(pDVar4 + 0x10);
      }
      lVar5 = (longlong)iVar7;
      iVar7 = iVar7 + 1;
      puVar9 = puVar9 + 1;
      *(int *)(pDVar4 + 0x10) = iVar7;
      *(undefined4 *)((longlong)plVar10 + lVar5 * 4 + 8) = uVar1;
    } while (puVar2 != puVar9);
  }
  *(uint *)(pDVar4 + 0x28) = param_2 & 0xff;
  google::protobuf::MessageLite::SerializeAsString_abi_cxx11_();
  ComPort::commandSend(*(ComPort **)(this + 0x10),(ulonglong *)local_98);
  if (local_98[0] != auStack_88) {
    operator_delete(local_98[0]);
  }
  Command::~Command(local_78);
  return;
}