#pragma once

#include <QString>
#include <QtGlobal>

// ---------------------------------------------------------------------------
// NetbiosProbe : NetBIOS 名称服务（NBNS, UDP 137）探测
//
// 原理（nmap nbstat 脚本同款）：向目标 UDP 137 发送 NBSTAT 查询
// （type=0x0021, 通配名），Windows 主机几乎必然响应，响应中含：
//   - 机器名（<00> workstation 唯一名）
//   - 角色信息（<20> 文件服务器、<1C> 域控、<03> 用户等）
//   - 本机 MAC 地址（对"ICMP 存活但 ARP 表无记录"的 Windows 主机是
//     获取 MAC 的兜底通道）
// 无需管理员权限（UDP 即可）。
// ---------------------------------------------------------------------------
struct NetbiosInfo {
    bool responded = false;   // 是否有响应
    QString nbName;           // 机器名（<00>）
    QString serverName;       // 文件服务器名（<20>）
    QString domain;           // 工作组/域（<00> group 或 <1C>）
    QString role;             // 角色描述：域控/文件服务器/工作站/用户
    QString mac;              // 响应中的 MAC（大写，AA:BB:CC:DD:EE:FF）
};

class NetbiosProbe
{
public:
    // 查询目标 NetBIOS 信息；timeoutMs 为 UDP 等待超时
    static NetbiosInfo query(quint32 ip, int timeoutMs = 1500);
};
