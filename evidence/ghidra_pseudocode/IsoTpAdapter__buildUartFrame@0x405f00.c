/* function: IsoTpAdapter::buildUartFrame  addr: 0x405f00  source: REA/Ghidra 12.1.4 decompile */

/* IsoTpAdapter::buildUartFrame(unsigned char, unsigned char, QByteArray const&) */

IsoTpAdapter * __thiscall
IsoTpAdapter::buildUartFrame
          (IsoTpAdapter *this,undefined8 param_1,undefined8 param_3_00,longlong *param_3)

{
  char *pcVar1;
  char cVar2;
  longlong lVar3;
  char *pcVar4;
  char cVar5;
  uint uVar6;
  code *pcVar8;
  int iVar7;
  
  pcVar8 = shared_null_exref;
  *(code **)this = shared_null_exref;
  iVar7 = *(int *)(*param_3 + 4);
  cVar5 = (char)this;
  if (iVar7 < 0x40) {
    if ((*(uint *)pcVar8 < 2) && (iVar7 + 5U <= (*(uint *)(pcVar8 + 8) & 0x7fffffff))) {
      pcVar8[0xb] = (code)((byte)pcVar8[0xb] | 0x80);
    }
    else {
      uVar6 = iVar7 + 4U;
      if (iVar7 + 4U <= *(uint *)(pcVar8 + 4)) {
        uVar6 = *(uint *)(pcVar8 + 4);
      }
      QByteArray::reallocData(this,uVar6 + 1,1);
    }
    pcVar8 = append_exref;
    QByteArray::append(cVar5);
    QByteArray::append(cVar5);
    QByteArray::append(cVar5);
    QByteArray::append((QByteArray *)this);
    lVar3 = *(longlong *)this;
    pcVar4 = (char *)(lVar3 + *(longlong *)(lVar3 + 0x10));
    pcVar1 = (char *)(lVar3 + *(longlong *)(lVar3 + 0x10) + (longlong)*(int *)(lVar3 + 4));
    if (pcVar4 == pcVar1) {
LAB_004060c0:
      iVar7 = 0;
      goto LAB_00405fc4;
    }
    cVar5 = '\0';
    do {
      cVar2 = *pcVar4;
      pcVar4 = pcVar4 + 1;
      cVar5 = cVar2 + cVar5;
    } while (pcVar4 != pcVar1);
  }
  else {
    if ((*(uint *)pcVar8 < 2) && (iVar7 + 6U <= (*(uint *)(pcVar8 + 8) & 0x7fffffff))) {
      pcVar8[0xb] = (code)((byte)pcVar8[0xb] | 0x80);
    }
    else {
      uVar6 = iVar7 + 5U;
      if (iVar7 + 5U <= *(uint *)(pcVar8 + 4)) {
        uVar6 = *(uint *)(pcVar8 + 4);
      }
      QByteArray::reallocData(this,uVar6 + 1,1);
    }
    pcVar8 = append_exref;
    QByteArray::append(cVar5);
    QByteArray::append(cVar5);
    QByteArray::append(cVar5);
    QByteArray::append(cVar5);
    QByteArray::append((QByteArray *)this);
    lVar3 = *(longlong *)this;
    pcVar4 = (char *)(lVar3 + *(longlong *)(lVar3 + 0x10));
    pcVar1 = (char *)(lVar3 + *(longlong *)(lVar3 + 0x10) + (longlong)*(int *)(lVar3 + 4));
    if (pcVar4 == pcVar1) goto LAB_004060c0;
    cVar5 = '\0';
    do {
      cVar2 = *pcVar4;
      pcVar4 = pcVar4 + 1;
      cVar5 = cVar2 + cVar5;
    } while (pcVar4 != pcVar1);
  }
  iVar7 = (int)cVar5;
LAB_00405fc4:
  (*pcVar8)(this,iVar7);
  return this;
}

