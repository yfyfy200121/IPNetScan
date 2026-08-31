#pragma once

#include <QString>
#include <QVector>
#include <QtGlobal>

// ---------------------------------------------------------------------------
// Ipv6Discovery : Windows IPv6 内网发现（独立于 IPv4 扫描链路）
//
// 设计前提：IPv6 的 /64 子网有 2^64 个地址，沿用 IPv4"扫整个网段"的思路
// 完全不可行（即便 10 亿包/秒也要约 584 年）。因此 IPv6 采用"发现"而非
// "扫荡"的范式，走两条低流量路径：
//
//   ① NDP 邻居缓存（零流量）
//      GetIpNetTable2(AF_INET6) 读取本机 IPv6 邻居表，等价于 IPv4 的 ARP 表。
//      可直接拿到 IPv6 + MAC + 接口索引，完全不发任何包，最安全。
//
//   ② 多播 ICMPv6（1 个包发现同链路全部主机）
//      向 ff02::1（链路本地范围内所有节点）发 1 个 echo request，
//      同链路所有主机会各自回 echo reply。
//      Windows 侧用 Icmp6SendEcho2 + Icmp6ParseReplies 收集多个回应。
//
// 关键约束：ICMPv6 必须显式指定源地址，且对 link-local 目标必须带正确的
// sin6_scope_id（接口索引），否则发包直接失败——这与 IPv4 不同。
//
// 本模块只负责"发现存活的 IPv6 主机"，不改动任何 IPv4 链路，避免回归风险。
// ---------------------------------------------------------------------------
namespace Ipv6Discovery {

struct Host {
    QString ip;          // 文本形式；link-local 带 %索引，如 fe80::1%12
    QString mac;         // "AA:BB:CC:DD:EE:FF"，取不到则空
    quint32 ifIndex = 0; // 接口索引（scope id）
    QString via;         // 发现途径：NDP / ICMPv6
    quint32 rttMs = 0;
};

struct LocalAddr {
    QString ip;            // 本机 IPv6 地址，可作为 ICMPv6 源地址
    quint32 ifIndex = 0;
    bool linkLocal = false; // fe80::/10
};

// ① 读 NDP 邻居缓存（零流量，最安全）
QVector<Host> neighborCache();

// 本机可用 IPv6 源地址（ICMPv6 发包必需）
QVector<LocalAddr> localAddrs();

// ② 多播发现：向 ff02::1 发 1 个 echo，收集同链路所有回应
QVector<Host> probeMulticast(const LocalAddr &src, int timeoutMs);

// 单播 ICMPv6 ping：探测指定 IPv6 地址是否存活
bool ping6(const LocalAddr &src, const QString &dstIp, int timeoutMs,
           quint32 *rttOut = nullptr);

// 工具：判断是否为 link-local（fe80::/10）
bool isLinkLocal(const QString &ip);

} // namespace Ipv6Discovery
