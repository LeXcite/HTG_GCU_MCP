/* function: ComPort::dataAvaliable  addr: 0x42fdf0  source: REA/Ghidra 12.1.4 decompile */

/* ComPort::dataAvaliable() */

void __thiscall ComPort::dataAvaliable(ComPort *this)

{
  int iVar1;
  longlong *plVar2;
  longlong lVar3;
  ostream *poVar4;
  ulonglong *puVar5;
  ulonglong *puVar6;
  undefined8 uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  QArrayData *_Src;
  QArrayData *local_c0;
  ulonglong local_b8;
  ulonglong local_b0;
  ulonglong *local_a8;
  ulonglong local_a0;
  ulonglong local_98 [2];
  ulonglong *local_88;
  ulonglong local_80;
  ulonglong local_78 [2];
  ulonglong *local_68;
  ulonglong local_60;
  ulonglong local_58 [3];
  
  while( true ) {
    (**(code **)(**(longlong **)(this + 0x10) + 0xa0))();
    std::__ostream_insert<char,std::char_traits<char>>((ostream *)&_ZSt4cout,"dataAvaliable ",0xe);
    poVar4 = std::ostream::_M_insert<long_long>((longlong)&_ZSt4cout);
    plVar2 = *(longlong **)(poVar4 + *(longlong *)(*(longlong *)poVar4 + -0x18) + 0xf0);
    if (plVar2 == (longlong *)0x0) break;
    if ((char)plVar2[7] == '\0') {
      std::ctype<char>::_M_widen_init();
      if (*(code **)(*plVar2 + 0x30) != std::ctype<char>::do_widen) {
        (**(code **)(*plVar2 + 0x30))(plVar2,10);
      }
    }
    std::ostream::put((char)poVar4);
    std::ostream::flush();
    iVar1 = *(int *)(this + 0x60);
    if (iVar1 == 0) {
      lVar3 = (**(code **)(**(longlong **)(this + 0x10) + 0xa0))();
      if (lVar3 < 4) {
        return;
      }
      QIODevice::startTransaction();
      lVar3 = QIODevice::read(*(char **)(this + 0x10),(longlong)(this + 100));
      if (lVar3 != 4) {
        QIODevice::rollbackTransaction();
        return;
      }
      QIODevice::commitTransaction();
      *(undefined4 *)(this + 0x60) = 1;
      std::__ostream_insert<char,std::char_traits<char>>((ostream *)&_ZSt4cout,"Header:  ",9);
      poVar4 = std::ostream::_M_insert<unsigned_long>(0x10000008);
      plVar2 = *(longlong **)(poVar4 + *(longlong *)(*(longlong *)poVar4 + -0x18) + 0xf0);
      if (plVar2 == (longlong *)0x0) break;
      if ((char)plVar2[7] == '\0') {
        std::ctype<char>::_M_widen_init();
        if (*(code **)(*plVar2 + 0x30) != std::ctype<char>::do_widen) {
          (**(code **)(*plVar2 + 0x30))(plVar2,10);
        }
      }
      std::ostream::put((char)poVar4);
      std::ostream::flush();
      iVar1 = *(int *)(this + 0x60);
    }
    if (iVar1 == 1) {
      (**(code **)(**(longlong **)(this + 0x10) + 0xa0))();
      std::__ostream_insert<char,std::char_traits<char>>
                ((ostream *)&_ZSt4cout,"Wait for data:  ",0x10);
      poVar4 = std::ostream::_M_insert<unsigned_long>(0x10000008);
      std::__ostream_insert<char,std::char_traits<char>>(poVar4,"/",1);
      poVar4 = std::ostream::_M_insert<long_long>((longlong)poVar4);
      plVar2 = *(longlong **)(poVar4 + *(longlong *)(*(longlong *)poVar4 + -0x18) + 0xf0);
      if (plVar2 == (longlong *)0x0) break;
      if ((char)plVar2[7] == '\0') {
        std::ctype<char>::_M_widen_init();
        if (*(code **)(*plVar2 + 0x30) != std::ctype<char>::do_widen) {
          (**(code **)(*plVar2 + 0x30))(plVar2,10);
        }
      }
      std::ostream::put((char)poVar4);
      std::ostream::flush();
      lVar3 = (**(code **)(**(longlong **)(this + 0x10) + 0xa0))();
      if (lVar3 < (longlong)(ulonglong)*(uint *)(this + 100)) {
        return;
      }
      local_a0 = 0;
      local_98[0] = local_98[0] & 0xffffffffffffff00;
      local_a8 = local_98;
      QIODevice::startTransaction();
      QIODevice::read((longlong)&local_c0);
      uVar9 = (ulonglong)*(int *)(local_c0 + 4);
      _Src = local_c0 + *(longlong *)(local_c0 + 0x10);
      local_88 = local_78;
      if ((_Src + uVar9 != (QArrayData *)0x0) && (_Src == (QArrayData *)0x0)) {
        std::__throw_logic_error("basic_string::_M_construct null not valid");
      }
      local_b8 = uVar9;
      if (uVar9 < 0x10) {
        puVar5 = local_78;
        if (uVar9 == 1) {
          local_78[0] = CONCAT71(local_78[0]._1_7_,*_Src);
        }
        else if (uVar9 != 0) goto LAB_004303e8;
      }
      else {
        local_88 = (ulonglong *)
                   std::__cxx11::string::_M_create((ulonglong *)&local_88,(ulonglong)&local_b8);
        local_78[0] = local_b8;
        puVar5 = local_88;
LAB_004303e8:
        memcpy(puVar5,_Src,uVar9);
        puVar5 = local_88;
      }
      uVar9 = local_98[0];
      puVar6 = local_a8;
      *(undefined1 *)((longlong)puVar5 + local_b8) = 0;
      if (local_88 == local_78) {
        local_80 = local_b8;
        std::__cxx11::string::_M_assign((string *)&local_a8);
      }
      else {
        local_a0 = local_b8;
        if (local_a8 != local_98) {
          local_a8 = local_88;
          local_98[0] = local_78[0];
          if (puVar6 != (ulonglong *)0x0) {
            local_88 = puVar6;
            local_78[0] = uVar9;
            goto LAB_00430161;
          }
        }
        local_98[0] = local_78[0];
        local_a8 = local_88;
        local_88 = local_78;
      }
LAB_00430161:
      local_80 = 0;
      *(undefined1 *)local_88 = 0;
      if (local_88 != local_78) {
        operator_delete(local_88);
      }
      if (*(int *)local_c0 == 0) {
LAB_00430330:
        QArrayData::deallocate(local_c0,1,8);
        if (*(uint *)(this + 100) != local_a0) goto LAB_00430353;
      }
      else {
        if (*(int *)local_c0 != -1) {
          LOCK();
          *(int *)local_c0 = *(int *)local_c0 + -1;
          UNLOCK();
          if (*(int *)local_c0 == 0) goto LAB_00430330;
        }
        if (*(uint *)(this + 100) != local_a0) {
LAB_00430353:
          QIODevice::rollbackTransaction();
          if (local_a8 == local_98) {
            return;
          }
          operator_delete(local_a8);
          return;
        }
      }
      QIODevice::commitTransaction();
      std::__ostream_insert<char,std::char_traits<char>>((ostream *)&_ZSt4cout,"Red:  ",6);
      poVar4 = std::ostream::_M_insert<unsigned_long_long>((ulonglong)&_ZSt4cout);
      plVar2 = *(longlong **)(poVar4 + *(longlong *)(*(longlong *)poVar4 + -0x18) + 0xf0);
      if (plVar2 == (longlong *)0x0) goto LAB_0043051a;
      if ((char)plVar2[7] == '\0') {
        std::ctype<char>::_M_widen_init();
        if (*(code **)(*plVar2 + 0x30) != std::ctype<char>::do_widen) {
          (**(code **)(*plVar2 + 0x30))(plVar2);
        }
      }
      std::ostream::put((char)poVar4);
      std::ostream::flush();
      uVar9 = local_a0;
      puVar5 = local_a8;
      local_68 = local_58;
      if (((undefined1 *)((longlong)local_a8 + local_a0) != (undefined1 *)0x0) &&
         (local_a8 == (ulonglong *)0x0)) {
        std::__throw_logic_error("basic_string::_M_construct null not valid");
      }
      local_b0 = uVar9;
      if (uVar9 < 0x10) {
        if (uVar9 == 1) {
          uVar8 = 1;
          local_58[0] = CONCAT71(local_58[0]._1_7_,(char)*puVar5);
          puVar6 = local_58;
        }
        else {
          puVar6 = local_58;
          uVar8 = 0;
          if (uVar9 != 0) goto LAB_00430448;
        }
      }
      else {
        puVar6 = (ulonglong *)
                 std::__cxx11::string::_M_create((ulonglong *)&local_68,(ulonglong)&local_b0);
        local_58[0] = local_b0;
        local_68 = puVar6;
LAB_00430448:
        memcpy(puVar6,puVar5,uVar9);
        puVar6 = local_68;
        uVar8 = local_b0;
      }
      *(undefined1 *)((longlong)puVar6 + uVar8) = 0;
      local_60 = uVar8;
      commandRead(this,&local_68);
      if (local_68 != local_58) {
        operator_delete(local_68);
      }
      *(undefined4 *)(this + 0x60) = 0;
      if (local_a8 != local_98) {
        operator_delete(local_a8);
      }
    }
    lVar3 = (**(code **)(**(longlong **)(this + 0x10) + 0xa0))();
    if (lVar3 < 1) {
      return;
    }
  }
  std::__throw_bad_cast();
LAB_0043051a:
  uVar7 = std::__throw_bad_cast();
  if (local_68 != (ulonglong *)0x10) {
    operator_delete(local_68);
  }
  do {
    if (local_a8 != local_98) {
      operator_delete(local_a8);
    }
    uVar7 = _Unwind_Resume(uVar7);
  } while( true );
}

