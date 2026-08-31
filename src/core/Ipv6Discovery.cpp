#include "core/Ipv6Discovery.h"

#ifdef Q_OS_WIN
// 顺序很重要：winsock2 必须先于 windows.h
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <netioapi.h>
#endif

#include <algorithm>
#include <cstring>
#include <vector>

namespace Ipv6Discovery {

#ifdef Q_OS_WIN

namespace {

// sockaddr_in6 中的 in6_addr -> 文本 IPv6（link-local 附带 %scope）
QString addrToText(const struct in6_addr &a, quint32 scopeId = 0)
{
    char buf[INET6_ADDRSTRLEN];
    if (!inet_ntop(AF_INET6, &a, buf, sizeof(buf)))
        return QString();
    QString s = QString::fromLatin1(buf);
    // Windows 风格 scope：fe80::1%12（同网段多接口时必须区分）
    if (scopeId)
        s += QStringLiteral("%%1").arg(scopeId);
    return s;
}

// 文本 IPv6 -> in6_addr（自动剥离 %scope，并回填 scopeId）
bool textToAddr(const QString &ip, struct in6_addr *out, quint32 *scopeOut = nullptr)
{
    QString s = ip.trimmed();
    quint32 scope = 0;
    const int pct = s.indexOf(QLatin1Char('%'));
    if (pct >= 0) {
        bool ok = false;
        scope = s.mid(pct + 1).toUInt(&ok);
        if (ok)
            s = s.left(pct);
        else
            scope = 0;
    }
    if (scopeOut)
        *scopeOut = scope;

    const QByteArray ba = s.toLatin1();
    return inet_pton(AF_INET6, ba.constData(), out) == 1;
}

bool isZeroAddr(const struct in6_addr &a)
{
    for (int i = 0; i < 16; ++i)
        if (a.s6_addr[i] != 0) return false;
    return true;
}

QString macToText(const unsigned char mac[6])
{
    bool allZero = true;
    for (int i = 0; i < 6; ++i) {
        if (mac[i] != 0) { allZero = false; break; }
    }
    if (allZero) return QString();
    return QStringLiteral("%1:%2:%3:%4:%5:%6")
        .arg(mac[0], 2, 16, QLatin1Char('0'))
        .arg(mac[1], 2, 16, QLatin1Char('0'))
        .arg(mac[2], 2, 16, QLatin1Char('0'))
        .arg(mac[3], 2, 16, QLatin1Char('0'))
        .arg(mac[4], 2, 16, QLatin1Char('0'))
        .arg(mac[5], 2, 16, QLatin1Char('0'))
        .toUpper();
}

// 只发包、不解析响应：向 ff02::1 发 1 个 ICMPv6 echo。
// 同链路主机会各自回 echo reply，这些回应会顺带填充本机 NDP 邻居缓存，
// 之后直接读缓存即可拿到完整 IP+MAC 列表。
// 这样做的好处是不依赖 Icmp6ParseReplies 的内部缓冲区布局（各 Windows
// 版本 stride 不一致，解析错会得到垃圾地址），可靠性高得多。
bool sendProbe(const LocalAddr &src, int timeoutMs)
{
    HANDLE h = Icmp6CreateFile();
    if (!h || h == INVALID_HANDLE_VALUE) return false;

    struct in6_addr srcAddr{}, dstAddr{};
    quint32 srcScope = 0;
    if (!textToAddr(src.ip, &srcAddr, &srcScope)) {
        IcmpCloseHandle(h);
        return false;
    }
    // ff02::1 —— 链路本地范围内的所有节点
    dstAddr.s6_addr[0] = 0xFF;
    dstAddr.s6_addr[1] = 0x02;
    dstAddr.s6_addr[15] = 0x01;

    const quint32 scopeId = src.ifIndex ? src.ifIndex : srcScope;

    sockaddr_in6 saSrc{};
    saSrc.sin6_family = AF_INET6;
    saSrc.sin6_addr = srcAddr;
    saSrc.sin6_scope_id = scopeId;

    sockaddr_in6 saDst{};
    saDst.sin6_family = AF_INET6;
    saDst.sin6_addr = dstAddr;
    saDst.sin6_scope_id = scopeId;

    static const char payload[33] = "abcdefghijklmnopqrstuvwabcdefghi";
    const WORD payloadSize = 32;
    // 单个回复的缓冲区即可（不解析多播响应，只要把包发出去）
    unsigned char replyBuf[8 + sizeof(ICMPV6_ECHO_REPLY) + 8 + 32]{};

    const DWORD n = Icmp6SendEcho2(h, nullptr, nullptr, nullptr, &saSrc, &saDst,
                                   (LPVOID)payload, payloadSize, nullptr,
                                   replyBuf, sizeof(replyBuf), (DWORD)timeoutMs);
    IcmpCloseHandle(h);
    return n > 0 || GetLastError() == IP_REQ_TIMED_OUT;
}

} // namespace

bool isLinkLocal(const QString &ip)
{
    struct in6_addr a;
    if (!textToAddr(ip, &a)) return false;
    return (a.s6_addr[0] == 0xFE) && ((a.s6_addr[1] & 0xC0) == 0x80);
}

QVector<Host> neighborCache()
{
    QVector<Host> out;

    PMIB_IPNET_TABLE2 table = nullptr;
    const DWORD rc = GetIpNetTable2(AF_INET6, &table);
    if (rc != NO_ERROR || !table) return out;

    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const MIB_IPNET_ROW2 &row = table->Table[i];
        if (row.Address.si_family != AF_INET6) continue;

        const struct in6_addr &a = row.Address.Ipv6.sin6_addr;
        // 过滤：全零地址、多播地址
        if (isZeroAddr(a)) continue;
        if (a.s6_addr[0] == 0xFF) continue;
        // 过滤不可达 / 未解析完成的条目
        if (row.State == NlnsUnreachable || row.State == NlnsIncomplete) continue;

        Host h;
        h.ip = addrToText(a, row.InterfaceIndex);
        if (h.ip.isEmpty()) continue;
        h.ifIndex = row.InterfaceIndex;
        h.via = QStringLiteral("NDP");
        if (row.PhysicalAddressLength >= 6)
            h.mac = macToText(row.PhysicalAddress);
        out.append(h);
    }

    FreeMibTable(table);
    return out;
}

QVector<LocalAddr> localAddrs()
{
    QVector<LocalAddr> out;

    ULONG size = 16000;
    std::vector<unsigned char> buf(size);
    PIP_ADAPTER_ADDRESSES addrs =
        reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());

    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST
                        | GAA_FLAG_SKIP_DNS_SERVER;
    DWORD rc = GetAdaptersAddresses(AF_INET6, flags, nullptr, addrs, &size);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        buf.resize(size);
        addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
        rc = GetAdaptersAddresses(AF_INET6, flags, nullptr, addrs, &size);
    }
    if (rc != NO_ERROR) return out;

    for (PIP_ADAPTER_ADDRESSES a = addrs; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp) continue;
        for (PIP_ADAPTER_UNICAST_ADDRESS ua = a->FirstUnicastAddress; ua;
             ua = ua->Next) {
            if (ua->Address.lpSockaddr->sa_family != AF_INET6) continue;

            const sockaddr_in6 *sa =
                reinterpret_cast<const sockaddr_in6 *>(ua->Address.lpSockaddr);
            // 跳过回环 ::1
            struct in6_addr loopback{};
            loopback.s6_addr[15] = 1;
            if (std::memcmp(&sa->sin6_addr, &loopback, sizeof(loopback)) == 0)
                continue;

            LocalAddr la;
            la.ip = addrToText(sa->sin6_addr, a->Ipv6IfIndex);
            if (la.ip.isEmpty()) continue;
            la.ifIndex = a->Ipv6IfIndex;
            la.linkLocal = isLinkLocal(la.ip);
            out.append(la);
        }
    }
    return out;
}

QVector<Host> probeMulticast(const LocalAddr &src, int timeoutMs)
{
    // ① 发 1 个多播包"激活"同链路主机
    // ② 主机回应会填充本机 NDP 邻居缓存
    // ③ 读缓存拿结果（可靠，且自带 MAC）
    sendProbe(src, timeoutMs);
    // 给各主机的 echo reply 留出落地时间，再读缓存
    Sleep(static_cast<DWORD>(qBound(300, timeoutMs, 2000)));
    return neighborCache();
}

bool ping6(const LocalAddr &src, const QString &dstIp, int timeoutMs,
           quint32 *rttOut)
{
    HANDLE h = Icmp6CreateFile();
    if (!h || h == INVALID_HANDLE_VALUE) return false;

    struct in6_addr srcAddr{}, dstAddr{};
    quint32 dstScope = 0;
    if (!textToAddr(src.ip, &srcAddr) || !textToAddr(dstIp, &dstAddr, &dstScope)) {
        IcmpCloseHandle(h);
        return false;
    }

    sockaddr_in6 saSrc{};
    saSrc.sin6_family = AF_INET6;
    saSrc.sin6_addr = srcAddr;
    saSrc.sin6_scope_id = src.ifIndex;

    sockaddr_in6 saDst{};
    saDst.sin6_family = AF_INET6;
    saDst.sin6_addr = dstAddr;
    // link-local 目标必须带 scope，优先用源地址所在接口
    saDst.sin6_scope_id = src.ifIndex ? src.ifIndex : dstScope;

    static const char payload[33] = "abcdefghijklmnopqrstuvwabcdefghi";
    const WORD payloadSize = 32;
    unsigned char replyBuf[8 + sizeof(ICMPV6_ECHO_REPLY) + 8 + 32]{};

    const DWORD n = Icmp6SendEcho2(h, nullptr, nullptr, nullptr, &saSrc, &saDst,
                                   (LPVOID)payload, payloadSize, nullptr,
                                   replyBuf, sizeof(replyBuf), (DWORD)timeoutMs);
    bool ok = false;
    if (n > 0) {
        const ICMPV6_ECHO_REPLY *r =
            reinterpret_cast<const ICMPV6_ECHO_REPLY *>(replyBuf + 8);
        if (r->Status == IP_SUCCESS) {
            ok = true;
            if (rttOut) *rttOut = r->RoundTripTime;
        }
    }
    IcmpCloseHandle(h);
    return ok;
}

#else // 非 Windows：本模块当前仅实现 Windows 分支，其他平台返回空结果

bool isLinkLocal(const QString &) { return false; }
QVector<Host> neighborCache() { return {}; }
QVector<LocalAddr> localAddrs() { return {}; }
QVector<Host> probeMulticast(const LocalAddr &, int) { return {}; }
bool ping6(const LocalAddr &, const QString &, int, quint32 *) { return false; }

#endif

} // namespace Ipv6Discovery
