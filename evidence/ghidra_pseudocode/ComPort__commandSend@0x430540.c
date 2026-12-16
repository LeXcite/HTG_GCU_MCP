/* function: ComPort::commandSend  addr: 0x430540  source: REA/Ghidra 12.1.4 decompile */

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* ComPort::commandSend(std::__cxx11::string) */

void __thiscall ComPort::commandSend(ComPort *this,ulonglong *param_1)

{
  int iVar1;
  ulonglong uVar2;
  longlong *plVar3;
  char cVar4;
  longlong lVar5;
  ostream *poVar6;
  longlong *plVar7;
  undefined8 uVar8;
  QByteArray *unaff_RSI;
  undefined4 local_5c;
  QByteArray *local_58;
  longlong local_50;
  QByteArray local_48 [24];
  
  if ((*(longlong *)(this + 0x10) == 0) || (cVar4 = QIODevice::isOpen(), cVar4 == '\0')) {
    std::__ostream_insert<char,std::char_traits<char>>
              ((ostream *)&_ZSt4cout,"Failed to send data",0x13);
    plVar3 = *(longlong **)(*(longlong *)(__ZSt4cout + -0x18) + 0x100000f8);
    if (plVar3 == (longlong *)0x0) goto LAB_00430a46;
    if ((char)plVar3[7] == '\0') {
      std::ctype<char>::_M_widen_init();
      if (*(code **)(*plVar3 + 0x30) != std::ctype<char>::do_widen) {
        (**(code **)(*plVar3 + 0x30))(plVar3,10);
      }
    }
    std::ostream::put('\b');
    std::ostream::flush();
    hexdump((void *)*param_1,param_1[1]);
    return;
  }
  if (this[0xb0] != (ComPort)0x0) {
    unaff_RSI = (QByteArray *)&local_58;
    local_58 = (QByteArray *)shared_null_exref;
    uVar8 = buildCobsFramedPacket((byte *)*param_1,(uint)param_1[1],(undefined8 *)unaff_RSI);
    if ((char)uVar8 == '\0') {
      std::__ostream_insert<char,std::char_traits<char>>
                ((ostream *)&_ZSt4cout,"buildCobsFramedPacket failed (len=",0x22);
      poVar6 = std::ostream::_M_insert<unsigned_long_long>((ulonglong)&_ZSt4cout);
      std::__ostream_insert<char,std::char_traits<char>>(poVar6,")",1);
      plVar3 = *(longlong **)(poVar6 + *(longlong *)(*(longlong *)poVar6 + -0x18) + 0xf0);
      if (plVar3 == (longlong *)0x0) {
        std::__throw_bad_cast();
LAB_00430a5d:
        uVar8 = std::__throw_bad_cast();
        QMutex::unlock();
        do {
          QByteArray::~QByteArray(unaff_RSI);
LAB_00430a32:
          _Unwind_Resume(uVar8);
LAB_00430a3a:
          std::__throw_length_error("basic_string::append");
LAB_00430a46:
          uVar8 = std::__throw_bad_cast();
        } while( true );
      }
      if ((char)plVar3[7] == '\0') {
        std::ctype<char>::_M_widen_init();
        if (*(code **)(*plVar3 + 0x30) != std::ctype<char>::do_widen) {
          (**(code **)(*plVar3 + 0x30))(plVar3,10);
        }
      }
      std::ostream::put((char)poVar6);
      std::ostream::flush();
    }
    else {
      QMutex::lock();
      lVar5 = QIODevice::write(*(char **)(this + 0x10),
                               (longlong)(local_58 + (longlong)*(QByteArray **)(local_58 + 0x10)));
      iVar1 = *(int *)(local_58 + 4);
      if (iVar1 != lVar5) {
        std::__ostream_insert<char,std::char_traits<char>>
                  ((ostream *)&_ZSt4cout,"Partial write: ",0xf);
        poVar6 = std::ostream::_M_insert<long_long>((longlong)&_ZSt4cout);
        std::__ostream_insert<char,std::char_traits<char>>(poVar6,"/",1);
        plVar7 = (longlong *)std::ostream::operator<<(poVar6,iVar1);
        plVar3 = *(longlong **)((longlong)plVar7 + *(longlong *)(*plVar7 + -0x18) + 0xf0);
        if (plVar3 == (longlong *)0x0) goto LAB_00430a5d;
        if ((char)plVar3[7] == '\0') {
          std::ctype<char>::_M_widen_init();
          if (*(code **)(*plVar3 + 0x30) != std::ctype<char>::do_widen) {
            (**(code **)(*plVar3 + 0x30))(plVar3,10);
          }
        }
        std::ostream::put((char)plVar7);
        std::ostream::flush();
      }
      hexdump((void *)*param_1,(longlong)(int)param_1[1]);
      hexdump(local_58 + (longlong)*(QByteArray **)(local_58 + 0x10),
              (longlong)*(int *)(local_58 + 4));
      QSerialPort::flush();
      QMutex::unlock();
    }
    if (*(int *)local_58 != 0) {
      if (*(int *)local_58 == -1) {
        return;
      }
      LOCK();
      *(int *)local_58 = *(int *)local_58 + -1;
      UNLOCK();
      if (*(int *)local_58 != 0) {
        return;
      }
    }
    QArrayData::deallocate((QArrayData *)local_58,1,8);
                    /* WARNING: Read-only address (ram,0x10000008) is written */
    return;
  }
  unaff_RSI = (QByteArray *)&local_58;
  local_50 = 0;
  local_48[0] = (QByteArray)0x0;
  local_58 = local_48;
  uVar2 = param_1[1];
  if ((uVar2 & 0xffffffff) == uVar2) {
    local_5c = (undefined4)uVar2;
    std::__cxx11::string::_M_append((char *)unaff_RSI,(ulonglong)&local_5c);
    if (-1 < (longlong)param_1[1]) {
      if (0x7fffffffffffffffU - local_50 < param_1[1]) goto LAB_00430a3a;
      std::__cxx11::string::_M_append((char *)unaff_RSI,*param_1);
      QMutex::lock();
      std::__ostream_insert<char,std::char_traits<char>>((ostream *)&_ZSt4cout,"<<",2);
      if (-1 < local_50) {
        QIODevice::write(*(char **)(this + 0x10),(longlong)local_58);
        std::__ostream_insert<char,std::char_traits<char>>((ostream *)&_ZSt4cout,"==",2);
        QSerialPort::flush();
        std::__ostream_insert<char,std::char_traits<char>>((ostream *)&_ZSt4cout,">>",2);
        QMutex::unlock();
        std::__ostream_insert<char,std::char_traits<char>>((ostream *)&_ZSt4cout,"X",1);
        plVar3 = *(longlong **)(*(longlong *)(__ZSt4cout + -0x18) + 0x100000f8);
        if (plVar3 != (longlong *)0x0) {
          if ((char)plVar3[7] == '\0') {
            std::ctype<char>::_M_widen_init();
            if (*(code **)(*plVar3 + 0x30) != std::ctype<char>::do_widen) {
              (**(code **)(*plVar3 + 0x30))(plVar3,10);
            }
          }
          std::ostream::put('\b');
          std::ostream::flush();
          if (local_58 == local_48) {
            return;
          }
          operator_delete(local_58);
          return;
        }
        goto LAB_00430a17;
      }
    }
  }
  std::terminate();
LAB_00430a17:
  uVar8 = std::__throw_bad_cast();
  unaff_RSI = local_48;
  if (local_58 == unaff_RSI) goto LAB_00430a32;
  operator_delete(local_58);
  goto LAB_00430a32;
}

