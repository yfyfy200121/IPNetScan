#pragma once

#include <QHash>
#include <QString>
#include <QtGlobal>

// ---------------------------------------------------------------------------
// SnmpArp : 通过 SNMP 查询网关/核心交换机的 ARP 表（MIB-II ipNetToMediaTable）
//
// 用途：跨网段扫描时，目标主机的 MAC 在本机 ARP 表里不可见（L2 隔离），
// 但网关/核心交换机上存有全网的 IP->MAC 映射。只要设备开放 SNMP
// （v1/v2c，community 通常为 public/private），就能远程取回整张 ARP 表，
// 从而补全跨网段主机的 MAC 与厂商。
//
// 原理（nmap --script snmp-arp 同款）：
//   GETNEXT walk 1.3.6.1.2.1.4.22.1（ipNetToMediaTable）
//     .1.2.<index> -> ipNetToMediaPhysAddress (OCTET STRING, 6 字节 MAC)
//     .1.3.<index> -> ipNetToMediaNetAddress  (IpAddress, 4 字节网络序 IP)
//   按 index 配对。
// ---------------------------------------------------------------------------
class SnmpArp
{
public:
    // 查询设备 ARP 表；返回 ip -> "AA:BB:CC:DD:EE:FF"
    // 超时或设备不支持 SNMP 时返回空表（调用方静默降级）
    static QHash<quint32, QString> queryArpTable(quint32 deviceIp,
                                                 const QString &community,
                                                 int timeoutMs = 1200);
};
