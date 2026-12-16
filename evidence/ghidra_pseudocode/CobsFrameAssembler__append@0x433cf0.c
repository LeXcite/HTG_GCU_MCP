/* function: CobsFrameAssembler::append  addr: 0x433cf0  source: REA/Ghidra 12.1.4 decompile */

/* CobsFrameAssembler::append(QByteArray const&, QList<QByteArray>&) */

int __thiscall
CobsFrameAssembler::append
          (CobsFrameAssembler *this,undefined8 param_2_00,QList<QByteArray> *param_2)

{
  int iVar1;
  undefined8 *puVar2;
  int iVar3;
  QArrayData *local_58;
  QArrayData *local_50;
  
  iVar3 = 0;
  QByteArray::append((QByteArray *)this);
LAB_00433d30:
  iVar1 = QByteArray::indexOf((char)this,0);
  if (iVar1 < 0) {
    return iVar3;
  }
  QByteArray::left((int)&local_58);
  QByteArray::remove((int)this,0);
  if (**(uint **)param_2 < 2) {
    local_50 = local_58;
    if (1 < *(int *)local_58 + 1U) {
      LOCK();
      *(int *)local_58 = *(int *)local_58 + 1;
      UNLOCK();
    }
    puVar2 = (undefined8 *)QListData::append();
    *puVar2 = local_50;
  }
  else {
    puVar2 = (undefined8 *)QList<QByteArray>::detach_helper_grow(param_2,0x7fffffff,1);
    if ((puVar2 != (undefined8 *)0x0) && (*puVar2 = local_58, 1 < *(int *)local_58 + 1U)) {
      LOCK();
      *(int *)local_58 = *(int *)local_58 + 1;
      UNLOCK();
    }
  }
  iVar3 = iVar3 + 1;
  if (*(int *)local_58 != 0) goto code_r0x00433da3;
  goto LAB_00433db3;
code_r0x00433da3:
  if (*(int *)local_58 != -1) {
    LOCK();
    *(int *)local_58 = *(int *)local_58 + -1;
    UNLOCK();
    if (*(int *)local_58 == 0) {
LAB_00433db3:
      QArrayData::deallocate(local_58,1,8);
    }
  }
  goto LAB_00433d30;
}

