/* function: ComPort::dataAvaliableCobs  addr: 0x430a80  source: REA/Ghidra 12.1.4 decompile */

/* ComPort::dataAvaliableCobs() */

void __thiscall ComPort::dataAvaliableCobs(ComPort *this)

{
  byte bVar1;
  int *piVar2;
  code *pcVar3;
  QArrayData *pQVar4;
  ushort uVar5;
  uint uVar6;
  Data *pDVar7;
  undefined8 uVar8;
  longlong lVar9;
  int iVar10;
  Data *pDVar11;
  int iVar12;
  Data *pDVar13;
  Data *pDVar14;
  ulonglong uVar15;
  QArrayData *pQVar16;
  int iVar17;
  QArrayData *local_a8;
  Data *local_a0;
  QArrayData *local_98;
  QArrayData *local_90;
  QArrayData *local_88;
  ulonglong local_80;
  undefined8 local_74;
  uint local_6c;
  ulonglong *local_68;
  ulonglong local_60;
  ulonglong local_58 [3];
  
  QIODevice::readAll();
  hexdump(local_a8 + *(longlong *)(local_a8 + 0x10),(longlong)*(int *)(local_a8 + 4));
  local_a0 = (Data *)shared_null_exref;
  CobsFrameAssembler::append
            ((CobsFrameAssembler *)(this + 0xa8),&local_a8,(QList<QByteArray> *)&local_a0);
  iVar12 = (int)(QList<QByteArray> *)&local_a0;
  if (*(uint *)local_a0 < 2) goto LAB_00430b7f;
  pDVar13 = local_a0 + (longlong)(int)*(uint *)(local_a0 + 8) * 8 + 0x10;
  pDVar7 = (Data *)QListData::detach(iVar12);
  uVar6 = *(uint *)(local_a0 + 0xc);
  for (pDVar11 = local_a0 + (longlong)(int)*(uint *)(local_a0 + 8) * 8 + 0x10;
      local_a0 + (longlong)(int)uVar6 * 8 + 0x10 != pDVar11; pDVar11 = pDVar11 + 8) {
    if (pDVar11 != (Data *)0x0) {
      piVar2 = *(int **)pDVar13;
      *(int **)pDVar11 = piVar2;
      if (1 < *piVar2 + 1U) {
        LOCK();
        *piVar2 = *piVar2 + 1;
        UNLOCK();
      }
    }
    pDVar13 = pDVar13 + 8;
  }
  if (*(int *)pDVar7 != 0) {
    if (*(int *)pDVar7 == -1) goto LAB_00430b7f;
    LOCK();
    *(int *)pDVar7 = *(int *)pDVar7 + -1;
    UNLOCK();
    if (*(int *)pDVar7 != 0) goto LAB_00430b7f;
  }
  pDVar11 = pDVar7 + (longlong)*(int *)(pDVar7 + 0xc) * 8 + 0x10;
  iVar17 = *(int *)(pDVar7 + 8);
joined_r0x00430fde:
  if (pDVar11 != pDVar7 + (longlong)iVar17 * 8 + 0x10) {
    do {
      pDVar11 = pDVar11 + -8;
      piVar2 = *(int **)pDVar11;
      if (*piVar2 != 0) {
        if (*piVar2 == -1) goto joined_r0x00430fde;
        LOCK();
        *piVar2 = *piVar2 + -1;
        UNLOCK();
        if (*piVar2 != 0) goto joined_r0x00430fde;
      }
      QArrayData::deallocate(*(QArrayData **)pDVar11,1,8);
      if (pDVar7 + (longlong)iVar17 * 8 + 0x10 == pDVar11) break;
    } while( true );
  }
  QListData::dispose(pDVar7);
LAB_00430b7f:
  pDVar11 = local_a0 + (longlong)(int)*(uint *)(local_a0 + 8) * 8 + 0x10;
  if (1 < *(uint *)local_a0) {
    pDVar7 = (Data *)QListData::detach(iVar12);
    uVar6 = *(uint *)(local_a0 + 0xc);
    pDVar14 = pDVar11;
    for (pDVar13 = local_a0 + (longlong)(int)*(uint *)(local_a0 + 8) * 8 + 0x10;
        local_a0 + (longlong)(int)uVar6 * 8 + 0x10 != pDVar13; pDVar13 = pDVar13 + 8) {
      if (pDVar13 != (Data *)0x0) {
        piVar2 = *(int **)pDVar14;
        *(int **)pDVar13 = piVar2;
        if (1 < *piVar2 + 1U) {
          LOCK();
          *piVar2 = *piVar2 + 1;
          UNLOCK();
        }
      }
      pDVar14 = pDVar14 + 8;
    }
    if (*(int *)pDVar7 == 0) goto LAB_00430f59;
    if (*(int *)pDVar7 != -1) {
      LOCK();
      *(int *)pDVar7 = *(int *)pDVar7 + -1;
      UNLOCK();
      if (*(int *)pDVar7 == 0) goto LAB_00430f59;
    }
  }
LAB_00430c16:
  pcVar3 = shared_null_exref;
  pDVar13 = local_a0 + (longlong)(int)*(uint *)(local_a0 + 0xc) * 8 + 0x10;
  if (pDVar11 != pDVar13) {
    do {
      local_98 = (QArrayData *)pcVar3;
      QByteArray::clear();
      uVar6 = *(uint *)(*(longlong *)pDVar11 + 4);
      if ((*(uint *)local_98 < 2) && (uVar6 + 1 <= (*(uint *)(local_98 + 8) & 0x7fffffff))) {
        local_98[0xb] = (QArrayData)((byte)local_98[0xb] | 0x80);
      }
      else {
        if (uVar6 <= *(uint *)(local_98 + 4)) {
          uVar6 = *(uint *)(local_98 + 4);
        }
        QByteArray::reallocData(&local_98,uVar6 + 1,1);
      }
      lVar9 = *(longlong *)pDVar11;
      iVar12 = 0;
      iVar17 = *(int *)(lVar9 + 4);
LAB_00430ce0:
      if (iVar12 < iVar17) {
        do {
          bVar1 = *(byte *)(lVar9 + *(longlong *)(lVar9 + 0x10) + (longlong)iVar12);
          if (bVar1 == 0) goto LAB_00430c70;
          iVar10 = iVar12 + 1;
          iVar12 = iVar10 + (bVar1 - 1);
          if (iVar17 < iVar12) goto LAB_00430c70;
          QByteArray::append((char *)&local_98,
                             (int)lVar9 + (int)*(longlong *)(lVar9 + 0x10) + iVar10);
          if (bVar1 != 0xff) {
            lVar9 = *(longlong *)pDVar11;
            iVar17 = *(int *)(lVar9 + 4);
            if (iVar17 <= iVar12) goto LAB_00430ce0;
            QByteArray::append((char)&local_98);
          }
          lVar9 = *(longlong *)pDVar11;
          iVar17 = *(int *)(lVar9 + 4);
          if (iVar17 <= iVar12) break;
        } while( true );
      }
      local_90 = (QArrayData *)pcVar3;
      if ((int)*(uint *)(local_98 + 4) < 0xc) {
LAB_00430d66:
        if (*(int *)local_90 != 0) {
          if (*(int *)local_90 != -1) {
            LOCK();
            *(int *)local_90 = *(int *)local_90 + -1;
            UNLOCK();
            if (*(int *)local_90 == 0) goto LAB_00430d80;
          }
          goto LAB_00430c70;
        }
LAB_00430d80:
        QArrayData::deallocate(local_90,1,8);
        uVar6 = *(uint *)local_98;
        if (uVar6 != 0) goto LAB_00430c7f;
LAB_00430da5:
        QArrayData::deallocate(local_98,1,8);
      }
      else {
        local_74 = *(undefined8 *)(local_98 + *(longlong *)(local_98 + 0x10));
        local_6c = *(uint *)(local_98 + *(longlong *)(local_98 + 0x10) + 8);
        uVar8 = crc32c_init();
        uVar6 = crc32c_update((uint)uVar8,(byte *)&local_74,8);
        uVar6 = crc32c_final(uVar6);
        uVar5 = local_74._2_2_;
        uVar15 = (ulonglong)local_74._2_2_;
        if (((((byte)local_74 == 0) || (0x8000 < local_74._2_2_)) || (uVar6 != local_6c)) ||
           (*(uint *)(local_98 + 4) != local_74._2_2_ + 0xc)) goto LAB_00430d66;
        pQVar16 = local_98 + *(longlong *)(local_98 + 0x10) + 0xc;
        uVar8 = crc32c_init();
        uVar6 = crc32c_update((uint)uVar8,(byte *)pQVar16,uVar15);
        uVar6 = crc32c_final(uVar6);
        if (uVar6 != local_74._4_4_) goto LAB_00430d66;
        QByteArray::QByteArray((QByteArray *)&local_88,(char *)pQVar16,(uint)uVar5);
        pQVar4 = local_88;
        pQVar16 = local_90;
        local_88 = local_90;
        local_90 = pQVar4;
        if (*(int *)pQVar16 == 0) {
LAB_004311c7:
          QArrayData::deallocate(pQVar16,1,8);
        }
        else if (*(int *)pQVar16 != -1) {
          LOCK();
          *(int *)pQVar16 = *(int *)pQVar16 + -1;
          UNLOCK();
          if (*(int *)pQVar16 == 0) goto LAB_004311c7;
        }
        uVar15 = (ulonglong)*(int *)(local_90 + 4);
        pQVar16 = local_90 + *(longlong *)(local_90 + 0x10);
        local_68 = local_58;
        if ((pQVar16 + uVar15 != (QArrayData *)0x0) && (pQVar16 == (QArrayData *)0x0))
        goto code_r0x00430f4d;
        local_80 = uVar15;
        if (uVar15 < 0x10) {
          if (uVar15 == 1) {
            local_58[0] = CONCAT71(local_58[0]._1_7_,*pQVar16);
          }
          else if (uVar15 != 0) goto LAB_00431191;
        }
        else {
          local_68 = (ulonglong *)
                     std::__cxx11::string::_M_create((ulonglong *)&local_68,(ulonglong)&local_80);
          local_58[0] = local_80;
LAB_00431191:
          memcpy(local_68,pQVar16,uVar15);
        }
        *(undefined1 *)((longlong)local_68 + local_80) = 0;
        local_60 = local_80;
        commandRead(this,&local_68);
        if (local_68 != local_58) {
          operator_delete(local_68);
        }
        if (*(int *)local_90 == 0) {
LAB_00431151:
          QArrayData::deallocate(local_90,1,8);
        }
        else if (*(int *)local_90 != -1) {
          LOCK();
          *(int *)local_90 = *(int *)local_90 + -1;
          UNLOCK();
          if (*(int *)local_90 == 0) goto LAB_00431151;
        }
LAB_00430c70:
        uVar6 = *(uint *)local_98;
        if (uVar6 == 0) goto LAB_00430da5;
LAB_00430c7f:
        if (uVar6 != 0xffffffff) {
          LOCK();
          *(uint *)local_98 = *(uint *)local_98 - 1;
          UNLOCK();
          if (*(uint *)local_98 == 0) goto LAB_00430da5;
        }
      }
      pDVar11 = pDVar11 + 8;
      if (pDVar13 == pDVar11) break;
    } while( true );
  }
  pDVar11 = local_a0;
  if (*(int *)local_a0 != 0) {
    if (*(int *)local_a0 == -1) goto LAB_00430de3;
    LOCK();
    *(int *)local_a0 = *(int *)local_a0 + -1;
    UNLOCK();
    if (*(int *)local_a0 != 0) goto LAB_00430de3;
  }
  pDVar13 = local_a0 + (longlong)*(int *)(local_a0 + 0xc) * 8 + 0x10;
  pDVar7 = local_a0 + (longlong)*(int *)(local_a0 + 8) * 8 + 0x10;
joined_r0x00431060:
  if (pDVar13 != pDVar7) {
    do {
      pDVar13 = pDVar13 + -8;
      piVar2 = *(int **)pDVar13;
      if (*piVar2 != 0) {
        if (*piVar2 == -1) goto joined_r0x00431060;
        LOCK();
        *piVar2 = *piVar2 + -1;
        UNLOCK();
        if (*piVar2 != 0) goto joined_r0x00431060;
      }
      QArrayData::deallocate(*(QArrayData **)pDVar13,1,8);
      if (pDVar7 == pDVar13) break;
    } while( true );
  }
  QListData::dispose(pDVar11);
LAB_00430de3:
  if (*(int *)local_a8 != 0) {
    if (*(int *)local_a8 == -1) {
      return;
    }
    LOCK();
    *(int *)local_a8 = *(int *)local_a8 + -1;
    UNLOCK();
    if (*(int *)local_a8 != 0) {
      return;
    }
  }
  QArrayData::deallocate(local_a8,1,8);
  return;
code_r0x00430f4d:
  std::__throw_logic_error("basic_string::_M_construct null not valid");
  pDVar7 = (Data *)0x0;
LAB_00430f59:
  pDVar13 = pDVar7 + (longlong)*(int *)(pDVar7 + 0xc) * 8 + 0x10;
  iVar12 = *(int *)(pDVar7 + 8);
joined_r0x00430f77:
  if (pDVar13 != pDVar7 + (longlong)iVar12 * 8 + 0x10) {
    do {
      pDVar13 = pDVar13 + -8;
      piVar2 = *(int **)pDVar13;
      if (*piVar2 != 0) {
        if (*piVar2 == -1) goto joined_r0x00430f77;
        LOCK();
        *piVar2 = *piVar2 + -1;
        UNLOCK();
        if (*piVar2 != 0) goto joined_r0x00430f77;
      }
      QArrayData::deallocate(*(QArrayData **)pDVar13,1,8);
      if (pDVar7 + (longlong)iVar12 * 8 + 0x10 == pDVar13) break;
    } while( true );
  }
  QListData::dispose(pDVar7);
  goto LAB_00430c16;
}

