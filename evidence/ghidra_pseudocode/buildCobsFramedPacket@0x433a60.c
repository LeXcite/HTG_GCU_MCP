/* function: buildCobsFramedPacket  addr: 0x433a60  source: REA/Ghidra 12.1.4 decompile */

/* buildCobsFramedPacket(char const*, int, QByteArray&) */

undefined8 buildCobsFramedPacket(byte *param_1,uint param_2,undefined8 *param_3)

{
  QArrayData *pQVar1;
  char cVar2;
  code *pcVar3;
  uint uVar4;
  undefined8 uVar5;
  int iVar6;
  undefined2 local_6a;
  uint local_68;
  uint local_64;
  QArrayData *local_60;
  QArrayData *local_58;
  QArrayData *local_50 [2];
  
  if (0x8000 < param_2) {
    return 0;
  }
  uVar5 = crc32c_init();
  uVar4 = crc32c_update((uint)uVar5,param_1,(longlong)(int)param_2);
  uVar4 = crc32c_final(uVar4);
  pcVar3 = shared_null_exref;
  local_60 = (QArrayData *)shared_null_exref;
  if ((*(uint *)shared_null_exref < 2) && (0xc < (*(uint *)(shared_null_exref + 8) & 0x7fffffff))) {
    shared_null_exref[0xb] = (code)((byte)shared_null_exref[0xb] | 0x80);
  }
  else {
    iVar6 = 0xd;
    if (0xb < *(uint *)(shared_null_exref + 4)) {
      iVar6 = *(uint *)(shared_null_exref + 4) + 1;
    }
    QByteArray::reallocData(&local_60,iVar6,1);
  }
  cVar2 = (char)&local_60;
  QByteArray::append(cVar2);
  QByteArray::append(cVar2);
  local_6a = (undefined2)param_2;
  QByteArray::append((char *)&local_60,(int)&local_6a);
  local_68 = uVar4;
  QByteArray::append((char *)&local_60,(int)&local_68);
  uVar5 = crc32c_init();
  uVar4 = crc32c_update((uint)uVar5,(byte *)(local_60 + *(longlong *)(local_60 + 0x10)),
                        (longlong)*(int *)(local_60 + 4));
  local_64 = crc32c_final(uVar4);
  QByteArray::append((char *)&local_60,(int)&local_64);
  local_58 = (QArrayData *)pcVar3;
  uVar4 = *(int *)(local_60 + 4) + param_2;
  if ((*(uint *)pcVar3 < 2) && (uVar4 + 1 <= (*(uint *)(pcVar3 + 8) & 0x7fffffff))) {
    pcVar3[0xb] = (code)((byte)pcVar3[0xb] | 0x80);
  }
  else {
    if (uVar4 <= *(uint *)(pcVar3 + 4)) {
      uVar4 = *(uint *)(pcVar3 + 4);
    }
    QByteArray::reallocData(&local_58,uVar4 + 1,1);
  }
  QByteArray::append((QByteArray *)&local_58);
  QByteArray::append((char *)&local_58,(int)param_1);
  encodeCobs((longlong *)local_50,(longlong *)&local_58);
  pQVar1 = (QArrayData *)*param_3;
  *param_3 = local_50[0];
  local_50[0] = pQVar1;
  if (*(int *)pQVar1 == 0) {
LAB_00433c30:
    QArrayData::deallocate(pQVar1,1,8);
  }
  else if (*(int *)pQVar1 != -1) {
    LOCK();
    *(int *)pQVar1 = *(int *)pQVar1 + -1;
    UNLOCK();
    if (*(int *)pQVar1 == 0) goto LAB_00433c30;
  }
  QByteArray::append((char)param_3);
  if (*(int *)local_58 != 0) {
    if (*(int *)local_58 == -1) goto LAB_00433c0e;
    LOCK();
    *(int *)local_58 = *(int *)local_58 + -1;
    UNLOCK();
    if (*(int *)local_58 != 0) goto LAB_00433c0e;
  }
  QArrayData::deallocate(local_58,1,8);
LAB_00433c0e:
  if (*(int *)local_60 != 0) {
    if (*(int *)local_60 == -1) {
      return 1;
    }
    LOCK();
    *(int *)local_60 = *(int *)local_60 + -1;
    UNLOCK();
    if (*(int *)local_60 != 0) {
      return 1;
    }
  }
  QArrayData::deallocate(local_60,1,8);
  return 1;
}

