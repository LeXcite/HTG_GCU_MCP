/* function: encodeCobs  addr: 0x433780  source: REA/Ghidra 12.1.4 decompile */

/* encodeCobs(QByteArray const&) */

longlong * encodeCobs(longlong *param_1,longlong *param_2)

{
  char cVar1;
  int iVar2;
  int iVar3;
  longlong lVar4;
  uint *puVar5;
  longlong lVar6;
  code *pcVar7;
  longlong lVar8;
  int iVar9;
  int iVar10;
  longlong lVar11;
  int iVar12;
  char cVar13;
  
  pcVar7 = shared_null_exref;
  *param_1 = (longlong)shared_null_exref;
  lVar4 = *param_2;
  iVar2 = *(int *)(lVar4 + 4);
  iVar3 = (int)param_1;
  if (0 < iVar2) {
    iVar12 = 1;
    lVar8 = 0;
    lVar11 = 0;
    iVar9 = 1;
    cVar13 = '\x01';
    do {
      cVar1 = *(char *)(lVar4 + *(longlong *)(lVar4 + 0x10) + lVar8);
      if (cVar1 == '\0') {
        if ((int)lVar11 < (int)*(uint *)(pcVar7 + 4)) {
          lVar4 = *param_1;
          if ((1 < *(uint *)pcVar7) || (*(longlong *)(lVar4 + 0x10) != 0x18)) {
            QByteArray::reallocData
                      (param_1,*(int *)(lVar4 + 4) + 1,(uint)(int)*(char *)(lVar4 + 0xb) >> 0x1f);
            goto LAB_00433840;
          }
          lVar6 = 0x18;
        }
        else {
          QByteArray::expand(iVar3);
LAB_00433840:
          lVar4 = *param_1;
          lVar6 = *(longlong *)(lVar4 + 0x10);
        }
        *(char *)(lVar4 + lVar6 + lVar11) = cVar13;
        iVar10 = iVar9 + 1;
LAB_0043385d:
        cVar13 = '\x01';
        lVar11 = (longlong)iVar9;
      }
      else {
        if (iVar9 < (int)*(uint *)(pcVar7 + 4)) {
          lVar4 = *param_1;
          if ((1 < *(uint *)pcVar7) || (*(longlong *)(lVar4 + 0x10) != 0x18)) {
            QByteArray::reallocData
                      (param_1,*(int *)(lVar4 + 4) + 1,(uint)(int)*(char *)(lVar4 + 0xb) >> 0x1f);
            goto LAB_004338c6;
          }
          lVar6 = 0x18;
        }
        else {
          QByteArray::expand(iVar3);
LAB_004338c6:
          lVar4 = *param_1;
          lVar6 = *(longlong *)(lVar4 + 0x10);
        }
        cVar13 = cVar13 + '\x01';
        *(char *)(lVar4 + lVar6 + (longlong)iVar9) = cVar1;
        iVar10 = iVar9 + 1;
        if (cVar13 == -1) {
          puVar5 = (uint *)*param_1;
          if ((int)lVar11 < (int)puVar5[1]) {
            if ((1 < *puVar5) || (*(longlong *)(puVar5 + 4) != 0x18)) {
              QByteArray::reallocData
                        (param_1,puVar5[1] + 1,(uint)(int)*(char *)((longlong)puVar5 + 0xb) >> 0x1f)
              ;
              goto LAB_004339c7;
            }
            lVar4 = 0x18;
          }
          else {
            QByteArray::expand(iVar3);
LAB_004339c7:
            puVar5 = (uint *)*param_1;
            lVar4 = *(longlong *)(puVar5 + 4);
          }
          iVar10 = iVar9 + 2;
          *(undefined1 *)((longlong)puVar5 + lVar11 + lVar4) = 0xff;
          iVar9 = iVar9 + 1;
          goto LAB_0043385d;
        }
      }
      iVar9 = iVar10;
      if (iVar2 <= iVar12) goto LAB_004338fc;
      iVar12 = iVar12 + 1;
      lVar8 = lVar8 + 1;
      pcVar7 = (code *)*param_1;
      lVar4 = *param_2;
    } while( true );
  }
  cVar13 = '\x01';
  lVar11 = 0;
LAB_004338ff:
  if ((int)lVar11 < (int)*(uint *)(pcVar7 + 4)) {
    lVar4 = *param_1;
    if ((*(uint *)pcVar7 < 2) && (*(longlong *)(lVar4 + 0x10) == 0x18)) {
      lVar8 = 0x18;
      goto LAB_00433935;
    }
    QByteArray::reallocData
              (param_1,*(int *)(lVar4 + 4) + 1,(uint)(int)*(char *)(lVar4 + 0xb) >> 0x1f);
  }
  else {
    QByteArray::expand(iVar3);
  }
  lVar4 = *param_1;
  lVar8 = *(longlong *)(lVar4 + 0x10);
LAB_00433935:
  *(char *)(lVar4 + lVar8 + lVar11) = cVar13;
  return param_1;
LAB_004338fc:
  pcVar7 = (code *)*param_1;
  goto LAB_004338ff;
}

