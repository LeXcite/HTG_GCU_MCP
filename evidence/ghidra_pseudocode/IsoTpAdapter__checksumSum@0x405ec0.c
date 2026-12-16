/* function: IsoTpAdapter::checksumSum  addr: 0x405ec0  source: REA/Ghidra 12.1.4 decompile */

/* IsoTpAdapter::checksumSum(QByteArray const&) */

uint IsoTpAdapter::checksumSum(longlong *param_1)

{
  byte *pbVar1;
  byte bVar2;
  longlong lVar3;
  uint uVar4;
  uint uVar5;
  byte *pbVar6;
  
  lVar3 = *param_1;
  pbVar6 = (byte *)(lVar3 + *(longlong *)(lVar3 + 0x10));
  pbVar1 = (byte *)(lVar3 + *(longlong *)(lVar3 + 0x10) + (longlong)*(int *)(lVar3 + 4));
  if (pbVar1 != pbVar6) {
    uVar5 = 0;
    do {
      bVar2 = *pbVar6;
      pbVar6 = pbVar6 + 1;
      uVar4 = bVar2 + uVar5;
      uVar5 = uVar4 & 0xff;
    } while (pbVar1 != pbVar6);
    return uVar4;
  }
  return 0;
}

