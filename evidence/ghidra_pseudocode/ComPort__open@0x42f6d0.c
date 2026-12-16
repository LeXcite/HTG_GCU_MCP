/* function: ComPort::open  addr: 0x42f6d0  source: REA/Ghidra 12.1.4 decompile */

/* ComPort::open(QSerialPortInfo) */

undefined8 __thiscall ComPort::open(ComPort *this,QSerialPortInfo *param_1)

{
  longlong *plVar1;
  QArrayData *pQVar2;
  char cVar3;
  short sVar4;
  QSerialPort *this_00;
  QArrayData *local_30;
  
  this_00 = operator_new(0x18);
  QSerialPort::QSerialPort(this_00,(QObject *)0x0);
  plVar1 = *(longlong **)(this + 0x10);
  *(QSerialPort **)(this + 0x10) = this_00;
  if (plVar1 != (longlong *)0x0) {
    (**(code **)(*plVar1 + 0x20))();
  }
  QSerialPortInfo::serialNumber();
  pQVar2 = *(QArrayData **)(this + 0x58);
  *(QArrayData **)(this + 0x58) = local_30;
  local_30 = pQVar2;
  if (*(int *)pQVar2 == 0) {
LAB_0042f892:
    QArrayData::deallocate(pQVar2,2,8);
  }
  else if (*(int *)pQVar2 != -1) {
    LOCK();
    *(int *)pQVar2 = *(int *)pQVar2 + -1;
    UNLOCK();
    if (*(int *)pQVar2 == 0) goto LAB_0042f892;
  }
  QSerialPort::setPort(*(QSerialPortInfo **)(this + 0x10));
  sVar4 = QSerialPortInfo::vendorIdentifier();
  if (((sVar4 == 0x451) && (sVar4 = QSerialPortInfo::productIdentifier(), sVar4 == -0x410d)) ||
     ((sVar4 = QSerialPortInfo::vendorIdentifier(), sVar4 == 0x4d8 &&
      ((((sVar4 = QSerialPortInfo::productIdentifier(), sVar4 == -0x1b40 ||
         (sVar4 = QSerialPortInfo::productIdentifier(), sVar4 == -0x1b3f)) ||
        (sVar4 = QSerialPortInfo::productIdentifier(), sVar4 == -0x1b3e)) ||
       (sVar4 = QSerialPortInfo::productIdentifier(), sVar4 == -0x1b3d)))))) {
    this[0xb0] = (ComPort)0x1;
    QSerialPort::setBaudRate(*(undefined8 *)(this + 0x10),0xe1000,3);
    QSerialPort::setFlowControl(*(undefined8 *)(this + 0x10),1);
    QSerialPort::setDataBits(*(undefined8 *)(this + 0x10),8);
    QSerialPort::setStopBits(*(undefined8 *)(this + 0x10),1);
    QSerialPort::setParity(*(undefined8 *)(this + 0x10),0);
    QObject::connect((Connection *)&local_30,*(undefined8 *)(this + 0x10),"2readyRead()",this,
                     "1dataAvaliableCobs()",0);
    QMetaObject::Connection::~Connection((Connection *)&local_30);
  }
  else {
    this[0xb0] = (ComPort)0x0;
    QObject::connect((Connection *)&local_30,*(undefined8 *)(this + 0x10),"2readyRead()",this,
                     "1dataAvaliable()",0);
    QMetaObject::Connection::~Connection((Connection *)&local_30);
    QObject::connect((Connection *)&local_30,this + 0x68,"2timeout()",this,"1dataAvaliable()",0);
    QMetaObject::Connection::~Connection((Connection *)&local_30);
  }
  QSerialPortInfo::operator=((QSerialPortInfo *)(this + 0x18),param_1);
  cVar3 = (**(code **)(**(longlong **)(this + 0x10) + 0x68))();
  if (cVar3 == '\0') {
    return 0;
  }
  if (this[0xb0] == (ComPort)0x0) goto LAB_0042f866;
  local_30 = (QArrayData *)shared_null_exref;
  QByteArray::fill((char)(Connection *)&local_30,0);
  QIODevice::write(*(char **)(this + 0x10),(longlong)(local_30 + *(longlong *)(local_30 + 0x10)));
  if (*(int *)local_30 != 0) {
    if (*(int *)local_30 == -1) goto LAB_0042f866;
    LOCK();
    *(int *)local_30 = *(int *)local_30 + -1;
    UNLOCK();
    if (*(int *)local_30 != 0) goto LAB_0042f866;
  }
  QArrayData::deallocate(local_30,1,8);
LAB_0042f866:
  QTimer::start((int)this + 0x68);
  return 1;
}

