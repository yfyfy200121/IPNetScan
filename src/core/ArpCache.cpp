#include "core/ArpCache.h"
#include "core/SubnetUtils.h"

#include <QFile>
#include <QStringList>
#include <QTextStream>

#ifdef Q_OS_WIN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <vector>
#else
#include <arpa/inet.h>
#endif

QHash<quint32, ArpEntry> ArpCache::snapshot()
{
    QHash<quint32, ArpEntry> out;

#ifdef Q_OS_WIN
    ULONG size = 0;
    if (GetIpNetTable(nullptr, &size, FALSE) != ERROR_INSUFFICIENT_BUFFER) {
        // 表为空或失败
        if (size == 0) return out;
    }
    if (size == 0) return out;

    std::vector<unsigned char> buf(size);
    const DWORD rc = GetIpNetTable(reinterpret_cast<PMIB_IPNETTABLE>(buf.data()),
                                   &size, FALSE);
    if (rc != NO_ERROR) return out;

    const PMIB_IPNETTABLE table = reinterpret_cast<PMIB_IPNETTABLE>(buf.data());
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const MIB_IPNETROW &row = table->table[i];
        // dwType: 1=Other 2=Invalid 3=Dynamic 4=Static（5+ 未定义）
        if (row.dwType == 2 || row.dwType == 5) continue;

        ArpEntry e;
        e.ip = ntohl(row.dwAddr);
        if (row.dwPhysAddrLen >= 6) {
            e.mac = QStringLiteral("%1:%2:%3:%4:%5:%6")
                        .arg(row.bPhysAddr[0], 2, 16, QChar(u'0'))
                        .arg(row.bPhysAddr[1], 2, 16, QChar(u'0'))
                        .arg(row.bPhysAddr[2], 2, 16, QChar(u'0'))
                        .arg(row.bPhysAddr[3], 2, 16, QChar(u'0'))
                        .arg(row.bPhysAddr[4], 2, 16, QChar(u'0'))
                        .arg(row.bPhysAddr[5], 2, 16, QChar(u'0'))
                        .toUpper();
        }
        e.type = row.dwType == 4 ? QStringLiteral("static")
                                : QStringLiteral("dynamic");
        if (!e.mac.isEmpty())
            out.insert(e.ip, e);
    }
#else
    // Linux: /proc/net/arp
    QFile f(QStringLiteral("/proc/net/arp"));
    if (f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        QTextStream ts(&f);
        QString line = ts.readLine(); // header
        while (ts.readLineInto(&line)) {
            const QStringList cols = line.simplified().split(QLatin1Char(' '));
            if (cols.size() < 4) continue;
            bool ok = false;
            const quint32 ip = SubnetUtils::ipv4FromString(cols.value(0), &ok);
            if (!ok) continue;
            const QString mac = cols.value(3);
            if (mac.size() != 17 || mac.startsWith(QLatin1String("00:00:00:00:00:00")))
                continue;
            ArpEntry e;
            e.ip = ip;
            e.mac = mac.toUpper();
            e.type = cols.value(2).toLower();
            out.insert(e.ip, e);
        }
    }
#endif
    return out;
}

QVector<quint32> ArpCache::defaultGateways()
{
    QVector<quint32> out;

#ifdef Q_OS_WIN
    ULONG size = 0;
    if (GetIpForwardTable(nullptr, &size, FALSE) != ERROR_INSUFFICIENT_BUFFER) {
        if (size == 0) return out;
    }
    if (size == 0) return out;

    std::vector<unsigned char> buf(size);
    const PMIB_IPFORWARDTABLE table =
        reinterpret_cast<PMIB_IPFORWARDTABLE>(buf.data());
    const DWORD rc = GetIpForwardTable(table, &size, FALSE);
    if (rc != NO_ERROR) return out;

    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const MIB_IPFORWARDROW &r = table->table[i];
        // 默认路由：dest=0, mask=0
        if (r.dwForwardDest != 0 || r.dwForwardMask != 0) continue;
        const quint32 gw = ntohl(r.dwForwardNextHop);
        if (gw != 0 && !out.contains(gw))
            out.append(gw);
    }
#else
    // Linux/others: /proc/net/route 取默认路由的网关
    QFile f(QStringLiteral("/proc/net/route"));
    if (f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        QTextStream ts(&f);
        ts.readLine(); // 跳过表头
        QString line;
        while (ts.readLineInto(&line)) {
            const QStringList cols = line.simplified().split(QLatin1Char(' '));
            if (cols.size() < 4) continue;
            bool ok = false;
            const quint32 dest = cols.value(1).toUInt(&ok, 16);
            if (!ok || dest != 0) continue; // 仅默认路由
            const quint32 gwRaw = cols.value(2).toUInt(&ok, 16);
            if (!ok || gwRaw == 0) continue;
            // /proc/net/route 中地址为网络字节序
            const quint32 gw = ((gwRaw & 0xFF) << 24) | ((gwRaw & 0xFF00) << 8)
                              | ((gwRaw & 0xFF0000) >> 8) | ((gwRaw & 0xFF000000) >> 24);
            if (!out.contains(gw))
                out.append(gw);
        }
    }
#endif
    return out;
}
