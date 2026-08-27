#pragma once

#include <QHash>
#include <QString>
#include <QtGlobal>

// ARP 表中的一条记录
struct ArpEntry {
    quint32 ip = 0;
    QString mac;   // "AA:BB:CC:DD:EE:FF"
    QString type;  // dynamic / static
};

// ---------------------------------------------------------------------------
// ArpCache : 读取系统 ARP 表快照
//
// 原理（同 nmap 局域网存活判定）：Windows 防火墙默认丢弃入站 ICMP echo，
// 但同网段通信必然留下 ARP 记录 —— ARP 表里出现的 IP 可判定为"近期在线"。
// ---------------------------------------------------------------------------
class ArpCache
{
public:
    // 返回 ip -> ArpEntry 映射；失败时返回空表
    static QHash<quint32, ArpEntry> snapshot();

    // 返回本机所有 IPv4 默认网关（0.0.0.0/0 的下一跳）。
    // 企业网中默认网关几乎就是核心三层交换机，持有所有 VLAN 的 ARP 表，
    // 是跨网段补全 MAC 时最该优先查询 SNMP 的设备。
    static QVector<quint32> defaultGateways();
};
