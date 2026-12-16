/* function: crc32c_update  addr: 0x433e70  source: REA/Ghidra 12.1.4 decompile */

/* crc32c_update(unsigned int, void const*, unsigned long long) */

uint crc32c_update(uint param_1,byte *param_2,longlong param_3)

{
  byte *pbVar1;
  uint uVar3;
  byte *pbVar2;
  
  if (param_3 != 0) {
    pbVar2 = param_2;
    do {
      pbVar1 = pbVar2 + 1;
      uVar3 = (param_1 ^ *pbVar2) >> 1 ^ -((param_1 ^ *pbVar2) & 1) & 0x82f63b78;
      uVar3 = uVar3 >> 1 ^ -(uVar3 & 1) & 0x82f63b78;
      uVar3 = uVar3 >> 1 ^ -(uVar3 & 1) & 0x82f63b78;
      uVar3 = uVar3 >> 1 ^ -(uVar3 & 1) & 0x82f63b78;
      uVar3 = uVar3 >> 1 ^ -(uVar3 & 1) & 0x82f63b78;
      uVar3 = uVar3 >> 1 ^ -(uVar3 & 1) & 0x82f63b78;
      uVar3 = uVar3 >> 1 ^ -(uVar3 & 1) & 0x82f63b78;
      param_1 = uVar3 >> 1 ^ -(uVar3 & 1) & 0x82f63b78;
      pbVar2 = pbVar1;
    } while (pbVar1 != param_2 + param_3);
  }
  return param_1;
}

