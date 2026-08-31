#include "core/PingTask.h"
#include "core/NetbiosProbe.h"
#include "core/SubnetUtils.h"

#include <QDateTime>
#include <QtGlobal>

#ifdef Q_OS_WIN
// 顺序很重要：winsock2 必须先于 windows.h
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>
#include <ctime>
#endif

// ===========================================================================
// PingTask
// ===========================================================================

PingTask::PingTask(int runId, const QVector<quint32> &ips, AtomicCursor cursor,
                   AtomicFlag abortFlag, int timeoutMs)
    : QObject(nullptr)
    , QRunnable()
    , m_runId(runId)
    , m_ips(ips)
    , m_cursor(cursor)
    , m_abort(abortFlag)
    , m_timeoutMs(timeoutMs)
{
    setAutoDelete(true);
}

PingTask::~PingTask() = default;

void PingTask::run()
{
    // Worker 线程里不处理事件，只发 queued 信号
#ifdef Q_OS_WIN
    m_icmpHandle = IcmpCreateFile();
    if (!m_icmpHandle) {
        // 无法创建 ICMP 句柄：把所有 IP 报为不存活，保证计数前进
        for (const quint32 ip : std::as_const(m_ips)) {
            if (m_abort && m_abort->load(std::memory_order_relaxed)) return;
            PingResult r;
            r.ip = ip;
            r.alive = false;
            emit resultReady(m_runId, r);
        }
        return;
    }
#endif

    const qint64 total = m_ips.size();
    for (;;) {
        if (m_abort && m_abort->load(std::memory_order_relaxed)) break;
        const qint64 idx = m_cursor->fetch_add(1, std::memory_order_relaxed);
        if (idx >= total) break;

        PingResult r;
        r.ip = m_ips.at(int(idx));
        pingOne(r.ip, r);
        emit resultReady(m_runId, r);
    }

#ifdef Q_OS_WIN
    IcmpCloseHandle(m_icmpHandle);
    m_icmpHandle = nullptr;
#endif
}

#ifdef Q_OS_WIN

bool PingTask::pingOne(quint32 ip, PingResult &out)
{
    out.alive = false;
    out.rttMs = 0;
    out.ttl = 0;

    // 32 字节负载数据（同 Windows ping 默认）
    static const char payload[33] = "abcdefghijklmnopqrstuvwabcdefghi";
    const WORD payloadSize = 32;

    // 官方建议缓冲区：sizeof(ICMP_ECHO_REPLY) + payload + 8 字节 ICMP 错误余量
    unsigned char replyBuf[128];
    const DWORD replySize = sizeof(replyBuf);

    const IPAddr dst = htonl(ip);
    const DWORD n = IcmpSendEcho(m_icmpHandle,
                                 dst,
                                 (LPVOID)payload,
                                 payloadSize,
                                 nullptr,          // 无 IP 选项
                                 replyBuf,
                                 replySize,
                                 (DWORD)m_timeoutMs);
    if (n > 0) {
        const ICMP_ECHO_REPLY *er = reinterpret_cast<const ICMP_ECHO_REPLY *>(replyBuf);
        if (er->Status == IP_SUCCESS) {
            out.alive = true;
            out.rttMs = er->RoundTripTime;
            out.ttl = er->Options.Ttl;
        }
    }
    // n == 0：超时或不可达（GetLastError() == IP_REQ_TIMED_OUT 等）=> 不存活
    return out.alive;
}

#else // Linux / macOS：无特权 ICMP DGRAM socket，失败回退 SOCK_RAW（需 root/cap_net_raw）

// ICMP 校验和（RFC 1071）：SOCK_RAW 模式下必须自行计算
static unsigned short icmpChecksum(const unsigned char *data, int len)
{
    unsigned int sum = 0;
    for (int i = 0; i + 1 < len; i += 2)
        sum += (data[i] << 8) | data[i + 1];
    if (len & 1)
        sum += data[len - 1] << 8;
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return static_cast<unsigned short>(~sum);
}

bool PingTask::pingOne(quint32 ip, PingResult &out)
{
    out.alive = false;
    out.rttMs = 0;
    out.ttl = 0;

    // 优先无特权 DGRAM（内核 ping_group_range 允许时）；
    // 失败（EACCES/EPERM，如 WSL 默认 ping_group_range=1 0）回退 SOCK_RAW
    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    const bool isRaw = (fd < 0);
    if (isRaw) {
        fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
        if (fd < 0) return false;
    }

    struct sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(ip);

    struct timespec t0{}, t1{};
    clock_gettime(CLOCK_MONOTONIC, &t0);

    // ICMP echo：type=8 code=0；DGRAM 由内核算校验和，RAW 自行计算
    unsigned char pkt[8 + 32]{};
    pkt[0] = 8;
    pkt[1] = 0;
    pkt[4] = static_cast<unsigned char>(m_runId & 0xFF); // id
    pkt[5] = static_cast<unsigned char>((m_runId >> 8) & 0xFF);
    pkt[6] = 1; // seq
    pkt[7] = 0;
    if (isRaw) {
        const unsigned short ck = icmpChecksum(pkt, int(sizeof(pkt)));
        pkt[2] = static_cast<unsigned char>(ck >> 8);
        pkt[3] = static_cast<unsigned char>(ck & 0xFF);
    }

    if (sendto(fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        ::close(fd);
        return false;
    }

    struct timeval tv{};
    tv.tv_sec = m_timeoutMs / 1000;
    tv.tv_usec = (m_timeoutMs % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    unsigned char buf[128];
    socklen_t len = sizeof(sa);
    const ssize_t got = recvfrom(fd, buf, sizeof(buf), 0,
                                 (struct sockaddr *)&sa, &len);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    ::close(fd);

    if (got <= 0) return false;

    // DGRAM 返回纯 ICMP；RAW 返回 IP 头 + ICMP，需跳过 IP 头长度
    const unsigned char *icmp = buf;
    int icmpLen = int(got);
    if (isRaw) {
        if (got < 20) return false;
        const int ihl = (buf[0] & 0x0F) * 4;
        if (got < ihl + 8) return false;
        icmp = buf + ihl;
        icmpLen = int(got) - ihl;
    }
    if (icmpLen < 8 || icmp[0] != 0) return false; // type 0 = echo reply

    out.alive = true;
    out.rttMs = quint32((t1.tv_sec - t0.tv_sec) * 1000
                        + (t1.tv_nsec - t0.tv_nsec) / 1000000);
    if (isRaw && got >= 28) {
        // RAW 模式 TTL 在 IP 头偏移 8
        out.ttl = buf[8];
    }
    return out.alive;
}

#endif

// ===========================================================================
// EnrichTask
// ===========================================================================

EnrichTask::EnrichTask(int runId, const HostInfo &host, bool resolveNames,
                       const QVector<int> &ports, int portTimeoutMs,
                       bool resolveNetbios, int netbiosTimeoutMs,
                       bool probeSmb, AtomicFlag abortFlag)
    : QObject(nullptr)
    , QRunnable()
    , m_runId(runId)
    , m_host(host)
    , m_resolveNames(resolveNames)
    , m_ports(ports)
    , m_portTimeoutMs(portTimeoutMs)
    , m_resolveNetbios(resolveNetbios)
    , m_netbiosTimeoutMs(netbiosTimeoutMs)
    , m_probeSmb(probeSmb)
    , m_abort(abortFlag)
{
    setAutoDelete(true);
}

EnrichTask::~EnrichTask() = default;

void EnrichTask::run()
{
    QString hostname;
    if (m_resolveNames) {
        if (m_abort && m_abort->load(std::memory_order_relaxed)) return;
        hostname = resolveHostname(m_host.ip);
    }

    QStringList openPorts;
    for (int port : std::as_const(m_ports)) {
        if (m_abort && m_abort->load(std::memory_order_relaxed)) return;
        if (probeTcpPort(m_host.ip, port, m_portTimeoutMs))
            openPorts.append(QString::number(port));
    }
    // 端口探测结果回填，供 OS 推断使用
    m_host.openPorts = openPorts;

    // 服务指纹识别：对已探测到的开放端口抓 banner / HTTP 头
    QStringList services;
    const int svcTimeout = qBound(200, m_portTimeoutMs, 1500);
    for (const QString &p : std::as_const(openPorts)) {
        if (m_abort && m_abort->load(std::memory_order_relaxed)) return;
        const QString svc = probeService(m_host.ip, p.toInt(), svcTimeout);
        if (!svc.isEmpty())
            services.append(svc);
    }

    // NetBIOS 探测（Windows 主机名/角色/MAC 兜底）
    QString nbName, role, nbMac;
    if (m_resolveNetbios) {
        if (m_abort && m_abort->load(std::memory_order_relaxed)) return;
        NetbiosInfo nb = NetbiosProbe::query(m_host.ip, m_netbiosTimeoutMs);
        // UDP 137 是丢包重灾区，偶发一次不响应会导致 MAC 缺失（实测同一批
        // 主机两次扫描时有时无）。未响应时重试一次，显著提升 MAC 命中率。
        if (!nb.responded
            && !(m_abort && m_abort->load(std::memory_order_relaxed))) {
            nb = NetbiosProbe::query(m_host.ip, m_netbiosTimeoutMs);
        }
        if (nb.responded) {
            nbName = nb.nbName;
            role = nb.role;
            if (!nb.mac.isEmpty())
                nbMac = nb.mac;
            if (nbName.isEmpty() && !nb.serverName.isEmpty())
                nbName = nb.serverName;
        }
    }

    // SMB2 协商探测（TCP 445）：即使 NetBIOS 被禁用，Windows 文件共享
    // 服务也必然响应 SMB2 NEGOTIATE，可直接返回机器名 + 精确系统版本
    // ⚠ 高安全风险通道：对每台存活主机连 445 是最典型的"SMB 端口扫描"特征，
    //   极易被内网安全设备判定为攻击。安全模式下通过 --no-smb 关闭。
    QString smbName, smbOs;
    if (m_probeSmb && (m_resolveNetbios || m_resolveNames)) {
        if (m_abort && m_abort->load(std::memory_order_relaxed)) return;
        const int smbTimeout = qMax(300, m_portTimeoutMs);
        probeSmb(m_host.ip, smbTimeout, &smbName, &smbOs);
    }

    // mDNS 反向查询（UDP 5353 多播）：Apple/Android 设备、Linux avahi
    // 会响应 in-addr.arpa PTR 查询，返回 "hostname.local"
    QString mdnsName;
    if (hostname.isEmpty() && smbName.isEmpty()
        && (m_resolveNetbios || m_resolveNames)) {
        if (m_abort && m_abort->load(std::memory_order_relaxed)) return;
        mdnsName = probeMdns(m_host.ip, 900);
    }

    // 组装最终主机名：反向 DNS > SMB 机器名 > NetBIOS 名 > mDNS 名
    QString finalHostname = hostname;
    if (finalHostname.isEmpty() && !smbName.isEmpty())
        finalHostname = smbName;
    if (finalHostname.isEmpty() && !nbName.isEmpty())
        finalHostname = nbName;
    if (finalHostname.isEmpty() && !mdnsName.isEmpty())
        finalHostname = mdnsName;

    // OS：SMB 协商拿到精确版本则优先，否则组合推测
    m_host.hostname = finalHostname;
    m_host.nbName = nbName;
    m_host.role = role;
    QString os = smbOs.isEmpty() ? guessOs(m_host) : smbOs;

    emit enrichReady(m_runId, m_host.ip, finalHostname, nbName, role, nbMac, os,
                     openPorts, services);
}

namespace {

// 厂商子串匹配（nmap mac-prefixes 库中的厂商名为英文）
bool vendorHas(const QString &vendor, std::initializer_list<const char *> keys)
{
    if (vendor.isEmpty()) return false;
    for (const char *k : keys) {
        if (vendor.contains(QLatin1String(k), Qt::CaseInsensitive))
            return true;
    }
    return false;
}

// 网络设备/基础设施厂商（基本不产个人终端）
bool isInfraVendor(const QString &v)
{
    return vendorHas(v, { "Cisco", "H3C", "TP-Link", "Tenda", "Netgear",
                          "D-Link", "Ruijie", "MikroTik", "Ubiquiti",
                          "Aruba", "Fortinet", "Juniper", "ZTE", "Dahua",
                          "Hikvision", "Axis", "Avaya", "Polycom",
                          "Fiberhome", "Sangfor", "Hillstone" });
}

// 消费电子厂商（手机/平板/电脑）
bool isConsumerVendor(const QString &v)
{
    return vendorHas(v, { "Apple", "Xiaomi", "Redmi", "POCO", "OPPO",
                          "vivo", "OnePlus", "Realme", "Samsung", "Sony",
                          "Lenovo", "Dell", "HP", "Hewlett-Packard", "Acer",
                          "Asus", "Microsoft", "Google", "Motorola",
                          "Nokia", "HTC", "Meizu", "TCL", "Hisense",
                          "HONOR", "Honor", "Huawei", "Gionee", "Coolpad" });
}

// PC 整机厂商（TTL 128 时高度指向 Windows 电脑）
bool isPcVendor(const QString &v)
{
    return vendorHas(v, { "Lenovo", "Dell", "HP", "Hewlett-Packard", "Acer",
                          "Asus", "Microsoft", "Samsung Electronics" });
}

// hostname 品牌特征识别（Android/iOS 随机化 MAC 导致厂商查不到时兜底；
// PTR 记录中的设备名由路由器 DHCP 注册，命名规范且可信）
QString osFromHostname(const QString &hn)
{
    if (hn.isEmpty()) return QString();
    const QString h = hn.trimmed().toLower();

    static const struct { const char *prefix; const char *os; } brands[] = {
        { "iphone",     "苹果 iPhone" },
        { "ipad",       "苹果 iPad" },
        { "xiaomi",     "小米手机" },
        { "redmi",      "红米手机" },
        { "poco",       "POCO 手机" },
        { "oppo",       "OPPO 手机" },
        { "iqoo",       "iQOO 手机" },
        { "honor",      "荣耀手机/平板" },
        { "huawei",     "华为手机/平板" },
        { "hbn-",       "华为手机" },
        { "ctr-",       "华为手机" },
        { "ana-",       "华为手机" },
        { "vog-",       "华为手机" },
        { "ele-",       "华为手机" },
        { "mar-",       "华为手机" },
        { "lio-",       "华为手机" },
        { "vivo",       "vivo 手机" },
        { "sm-",        "三星手机" },
        { "samsung",    "三星手机" },
        { "desktop-",   "Windows 电脑" },
        { "pc-",        "Windows 电脑" },
    };
    for (const auto &b : brands) {
        if (h.startsWith(QLatin1String(b.prefix)))
            return QString::fromUtf8(b.os);
    }
    return QString();
}

} // namespace

QString EnrichTask::guessOs(const HostInfo &h)
{
    const auto &ports = h.openPorts;
    const bool ttlWin = h.ttl >= 125 && h.ttl <= 128;   // Windows 128 减 1~3 跳
    const bool ttlLow = h.ttl >= 62 && h.ttl <= 64;     // 64 减 1~2 跳（无法细分）
    const bool ttl255 = h.ttl == 254 || h.ttl == 255;   // 网络设备

    // 1) NetBIOS 响应 = Windows 系（精确）
    if (!h.nbName.isEmpty()) {
        if (h.role == QStringLiteral("域控")) return QStringLiteral("Windows 域控");
        if (h.role == QStringLiteral("文件服务器")) return QStringLiteral("Windows 文件服务器");
        return QStringLiteral("Windows");
    }

    // 2) 端口强信号
    if (ports.contains(QStringLiteral("445"))
        || ports.contains(QStringLiteral("139"))
        || ports.contains(QStringLiteral("3389")))
        return QStringLiteral("Windows");
    if (ports.contains(QStringLiteral("22"))
        || ports.contains(QStringLiteral("111")))
        return QStringLiteral("Linux/Unix");

    // 3) hostname 品牌特征（Android/iOS 随机 MAC 时厂商不可用，PTR 名兜底）
    const QString fromName = osFromHostname(h.hostname);
    if (!fromName.isEmpty())
        return fromName;

    // 4) 厂商细分（比 TTL 可靠得多）
    if (!h.vendor.isEmpty()) {
        if (isInfraVendor(h.vendor))
            return QStringLiteral("网络设备");
        if (isConsumerVendor(h.vendor)) {
            if (ttlWin || isPcVendor(h.vendor))
                return QStringLiteral("Windows 电脑");
            return QStringLiteral("手机/平板/消费电子");
        }
    }

    // 5) TTL 窗口（保守）
    if (ttlWin) return QStringLiteral("Windows (推测)");
    if (ttl255) return QStringLiteral("网络设备");

    // 6) 无法可靠区分：留空，不猜（避免误报）
    Q_UNUSED(ttlLow);
    return QString();
}

QString EnrichTask::resolveHostname(quint32 ip)
{
#ifdef Q_OS_WIN
    struct sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(ip);
    char host[NI_MAXHOST];
    // NI_NAMEREQD：只接受真实域名，失败返回空（避免拿到数字串）
    const int rc = getnameinfo(reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa),
                     host, sizeof(host), nullptr, 0, NI_NAMEREQD);
    if (rc == 0) {
        return QString::fromLocal8Bit(host);
    }
#else
    struct sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(ip);
    char host[NI_MAXHOST];
    if (getnameinfo(reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa),
                     host, sizeof(host), nullptr, 0, NI_NAMEREQD) == 0) {
        return QString::fromLatin1(host);
    }
#endif
    return QString();
}

bool EnrichTask::probeTcpPort(quint32 ip, int port, int timeoutMs)
{
    // 使用 Winsock 原生 connect + select，避免在 worker 线程依赖
    // QNetwork 的事件循环（QTcpSocket::waitForConnected 在无事件循环的
    // QRunnable 线程中行为不可靠）。
#ifdef Q_OS_WIN
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return false;

    // 非阻塞连接
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);

    struct sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(static_cast<u_short>(port));
    sa.sin_addr.s_addr = htonl(ip);

    ::connect(s, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa));

    fd_set wset;
    FD_ZERO(&wset);
    FD_SET(s, &wset);

    struct timeval tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;

    bool open = false;
    const int r = select(static_cast<int>(s) + 1, nullptr, &wset, nullptr, &tv);
    if (r > 0) {
        int err = 0;
        int len = sizeof(err);
        getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&err), &len);
        open = (err == 0);
    }
    closesocket(s);
    return open;
#else
    int s = ::socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return false;

    struct sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(static_cast<uint16_t>(port));
    sa.sin_addr.s_addr = htonl(ip);

    struct timeval tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    const bool open = ::connect(s, reinterpret_cast<struct sockaddr *>(&sa),
                                sizeof(sa)) == 0;
    ::close(s);
    return open;
#endif
}

void EnrichTask::probeSmb(quint32 ip, int timeoutMs, QString *serverName,
                          QString *os)
{
    if (serverName) serverName->clear();
    if (os) os->clear();

#ifdef Q_OS_WIN
    // ---- 1. 连接 445 ----
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return;
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);

    struct sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(445);
    sa.sin_addr.s_addr = htonl(ip);
    ::connect(s, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa));

    fd_set wset;
    FD_ZERO(&wset);
    FD_SET(s, &wset);
    struct timeval tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    if (select(static_cast<int>(s) + 1, nullptr, &wset, nullptr, &tv) <= 0) {
        closesocket(s);
        return;
    }
    int err = 0;
    int elen = sizeof(err);
    getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&err), &elen);
    if (err != 0) {
        closesocket(s);
        return;
    }

    // ---- 2. 发送 SMB2 NEGOTIATE ----
    unsigned char req[108];
    std::memset(req, 0, sizeof(req));
    req[0] = 0x00;                          // NBSS：消息类型
    req[1] = 0x00; req[2] = 0x00; req[3] = 0x68; // NBSS 长度 104
    req[4] = 0xFE; req[5] = 'S'; req[6] = 'M'; req[7] = 'B'; // \xfeSMB
    req[8] = 0x40; req[9] = 0x00;           // StructureSize 64
    req[12] = 0x00; req[13] = 0x00;         // Status/Reserved
    req[16] = 0x00; req[17] = 0x00;         // Command = NEGOTIATE
    req[18] = 0x01; req[19] = 0x00;         // Credits = 1
    req[24] = 0x00;                         // NextCommand
    req[28] = 0x01;                         // MessageId = 1 (8B LE)
    req[40] = 0x00;                         // TreeId
    req[44] = 0x00; req[45] = 0x00; req[46] = 0x00; req[47] = 0x00; // SessionId 8B
    // offset 52..67: Signature 16B 全 0
    req[68] = 0x24; req[69] = 0x00;         // Body StructureSize 36
    req[70] = 0x02; req[71] = 0x00;         // DialectCount = 2
    req[72] = 0x01; req[73] = 0x00;         // SecurityMode = SIGNING_ENABLED
    req[80] = 0x11; req[81] = 0x22;         // ClientGuid（伪随机即可）
    req[82] = 0x33; req[83] = 0x44; req[84] = 0x55; req[85] = 0x66;
    req[86] = 0x77; req[88] = 0x99; req[89] = 0xAA; req[90] = 0xBB;
    req[91] = 0xCC; req[92] = 0xDD; req[93] = 0xEE; req[94] = 0xFF;
    req[95] = 0x10; req[96] = 0x32; req[97] = 0x54; req[98] = 0x76;
    req[99] = 0x98; req[100] = 0xBA; req[101] = 0xDC; req[102] = 0xFE;
    // ClientStartTime 全 0（offset 96..103 已 memset）
    req[104] = 0x02; req[105] = 0x02;       // Dialect[0] = 2.02
    req[106] = 0x10; req[107] = 0x02;       // Dialect[1] = 2.10

    if (send(s, reinterpret_cast<const char *>(req), sizeof(req), 0) < 0) {
        closesocket(s);
        return;
    }

    // ---- 3. 读响应 ----
    fd_set rset;
    FD_ZERO(&rset);
    FD_SET(s, &rset);
    if (select(static_cast<int>(s) + 1, &rset, nullptr, nullptr, &tv) <= 0) {
        closesocket(s);
        return;
    }

    unsigned char resp[512];
    const int got = recv(s, reinterpret_cast<char *>(resp), sizeof(resp), 0);
    closesocket(s);
    if (got < 68 + 68) return; // NBSS4 + SMB2头64 + body 至少 68

    // 校验 SMB2 协议标识
    if (resp[4] != 0xFE || resp[5] != 'S' || resp[6] != 'M' || resp[7] != 'B')
        return;
    // Command 必须是 NEGOTIATE(0)
    if (resp[16] != 0x00 || resp[17] != 0x00) return;

    const int bodyOff = 68; // NBSS 4 + SMB2 header 64
    const int dialect = (resp[bodyOff + 4] << 8) | resp[bodyOff + 5];

    // ServerName：body 偏移 52 处，16 字节空格填充
    char name[17]{};
    std::memcpy(name, resp + bodyOff + 52, 16);
    for (int i = 15; i >= 0; --i) {
        if (name[i] == ' ' || name[i] == '\0') name[i] = '\0';
        else break;
    }
    if (serverName && name[0])
        *serverName = QString::fromLatin1(name);

    if (os) {
        switch (dialect) {
        case 0x0202: *os = QStringLiteral("Windows 7/Server 2008 (SMB 2.02)"); break;
        case 0x0210: *os = QStringLiteral("Windows 7/Server 2008 R2 (SMB 2.1)"); break;
        case 0x0300: *os = QStringLiteral("Windows 8/Server 2012 (SMB 3.0)"); break;
        case 0x0302: *os = QStringLiteral("Windows 8.1/Server 2012 R2 (SMB 3.02)"); break;
        case 0x0311: *os = QStringLiteral("Windows 10/11/Server 2016+ (SMB 3.1.1)"); break;
        default:     *os = QStringLiteral("Windows (SMB %1.%2)")
                            .arg(dialect >> 8).arg(dialect & 0xFF); break;
        }
    }
#else
    Q_UNUSED(ip);
    Q_UNUSED(timeoutMs);
    Q_UNUSED(serverName);
    Q_UNUSED(os);
#endif
}

namespace {

// DNS 名字解码（支持压缩指针）；返回解码后字符串；off 为读取起点
bool decodeDnsName(const unsigned char *buf, int avail, int off,
                   QString &out, int *endOff)
{
    out.clear();
    int pos = off;
    bool jumped = false;
    int jumpTarget = -1;
    for (int guard = 0; guard < 64; ++guard) {
        if (pos >= avail) return false;
        const int len = buf[pos];
        if (len == 0) {
            if (!jumped) *endOff = pos + 1;
            return !out.isEmpty();
        }
        if ((len & 0xC0) == 0xC0) { // 压缩指针
            if (pos + 1 >= avail) return false;
            const int target = ((len & 0x3F) << 8) | buf[pos + 1];
            if (!jumped) *endOff = pos + 2;
            jumped = true;
            if (jumpTarget < 0) jumpTarget = target;
            pos = target;
            continue;
        }
        if (len > 63 || pos + 1 + len > avail) return false;
        if (!out.isEmpty()) out.append(QLatin1Char('.'));
        for (int i = 0; i < len; ++i)
            out.append(QLatin1Char(static_cast<char>(buf[pos + 1 + i])));
        pos += 1 + len;
    }
    return false;
}

} // namespace

QString EnrichTask::probeMdns(quint32 ip, int timeoutMs)
{
#ifdef Q_OS_WIN
    // ---- 构造 in-addr.arpa 反向查询 ----
    // 192.168.2.3 -> "3.2.168.192.in-addr.arpa"
    const quint32 a = (ip >> 24) & 0xFF, b = (ip >> 16) & 0xFF;
    const quint32 c = (ip >> 8) & 0xFF, d = ip & 0xFF;
    const QString reverse = QStringLiteral("%1.%2.%3.%4.in-addr.arpa")
                                .arg(d).arg(c).arg(b).arg(a);

    unsigned char pkt[512];
    std::memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x00; pkt[1] = 0x00;      // TXID（mDNS 固定 0）
    pkt[2] = 0x00; pkt[3] = 0x00;      // Flags: QU
    pkt[5] = 0x01;                     // QDCOUNT=1

    int pos = 12;
    const QStringList labels = reverse.split(QLatin1Char('.'));
    for (const QString &lab : labels) {
        const int n = lab.size();
        if (n <= 0 || n > 63) return QString();
        pkt[pos++] = static_cast<unsigned char>(n);
        for (int i = 0; i < n; ++i)
            pkt[pos++] = static_cast<unsigned char>(lab.at(i).toLatin1());
    }
    pkt[pos++] = 0x00;                 // 名字结束
    pkt[pos++] = 0x00; pkt[pos++] = 0x0C; // QTYPE = PTR
    pkt[pos++] = 0x00; pkt[pos++] = 0x01; // QCLASS = IN
    const int pktLen = pos;

    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s == INVALID_SOCKET) return QString();

    // 加入 mDNS 组播组（224.0.0.251:5353）
    struct ip_mreq mreq{};
    mreq.imr_multiaddr.s_addr = inet_addr("224.0.0.251");
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);
    if (setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP,
                   reinterpret_cast<const char *>(&mreq), sizeof(mreq)) != 0) {
        closesocket(s);
        return QString();
    }
    int ttl = 255;
    setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL,
               reinterpret_cast<const char *>(&ttl), sizeof(ttl));

    struct sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(5353);
    dst.sin_addr.s_addr = inet_addr("224.0.0.251");
    if (sendto(s, reinterpret_cast<const char *>(pkt), pktLen, 0,
               reinterpret_cast<struct sockaddr *>(&dst), sizeof(dst)) < 0) {
        closesocket(s);
        return QString();
    }

    // ---- 收响应（超时循环）----
    QString result;
    const qint64 startMs = QDateTime::currentMSecsSinceEpoch();

    while (QDateTime::currentMSecsSinceEpoch() - startMs < timeoutMs) {
        fd_set rset;
        FD_ZERO(&rset);
        FD_SET(s, &rset);
        struct timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 150000; // 150ms 轮询
        if (select(static_cast<int>(s) + 1, &rset, nullptr, nullptr, &tv) <= 0)
            continue;
        if (!FD_ISSET(s, &rset)) continue;

        unsigned char resp[2048];
        const int got = recv(s, reinterpret_cast<char *>(resp), sizeof(resp), 0);
        if (got < 12) continue;

        // 解析 Answer：跳过 Question（QDCOUNT）
        int qd = (resp[4] << 8) | resp[5];
        const int an = (resp[6] << 8) | resp[7];
        if (an < 1) continue;
        int off = 12;
        for (int i = 0; i < qd; ++i) {
            QString qn;
            int e = 0;
            if (!decodeDnsName(resp, got, off, qn, &e)) break;
            off = e + 4; // + QTYPE/QCLASS
        }

        for (int i = 0; i < an; ++i) {
            QString name;
            int e = 0;
            if (!decodeDnsName(resp, got, off, name, &e)) break;
            off = e;
            if (off + 10 > got) break;
            const int rtype = (resp[off] << 8) | resp[off + 1];
            const int rdlen = (resp[off + 8] << 8) | resp[off + 9];
            off += 10;
            if (off + rdlen > got) break;

            if (rtype == 0x000C && name.compare(reverse, Qt::CaseInsensitive) == 0) {
                // PTR 且名字匹配本机查询
                QString host;
                int e2 = 0;
                if (decodeDnsName(resp, got, off, host, &e2) && !host.isEmpty()) {
                    if (host.endsWith(QStringLiteral(".local"),
                                      Qt::CaseInsensitive))
                        host.chop(6);
                    result = host;
                    closesocket(s);
                    return result;
                }
            }
            off += rdlen;
        }
    }
    closesocket(s);
    return result;
#else
    Q_UNUSED(ip);
    Q_UNUSED(timeoutMs);
    return QString();
#endif
}

QString EnrichTask::probeService(quint32 ip, int port, int timeoutMs)
{
    // HTTP 管理端口（常见 Web 界面/路由/摄像头/NVR）
    const bool isHttp = (port == 80 || port == 81 || port == 82
                         || port == 443 || port == 8000 || port == 8008
                         || port == 8080 || port == 8081 || port == 8888
                         || port == 5000);

#ifdef Q_OS_WIN
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return QString();
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);

    struct sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(static_cast<u_short>(port));
    sa.sin_addr.s_addr = htonl(ip);
    ::connect(s, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa));

    fd_set wset;
    FD_ZERO(&wset);
    FD_SET(s, &wset);
    struct timeval tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    if (select(static_cast<int>(s) + 1, nullptr, &wset, nullptr, &tv) <= 0) {
        closesocket(s);
        return QString();
    }
    int err = 0;
    int elen = sizeof(err);
    getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&err), &elen);
    if (err != 0) {
        closesocket(s);
        return QString();
    }

    QString result;

    if (isHttp) {
        // 发送 HTTP GET /（HTTP/1.0 不需要长连接）
        const QByteArray ipStr = SubnetUtils::ipToString(ip).toLatin1();
        QByteArray req = "GET / HTTP/1.0\r\nHost: " + ipStr
                         + "\r\nUser-Agent: IPNetScan/1.0\r\n"
                             "Connection: close\r\n\r\n";
        send(s, req.constData(), int(req.size()), 0);

        // 读响应（循环收直到超时或读到足够数据）
        QByteArray buf;
        buf.reserve(8192);
        const qint64 startMs = QDateTime::currentMSecsSinceEpoch();
        while (QDateTime::currentMSecsSinceEpoch() - startMs < timeoutMs
               && buf.size() < 8192) {
            fd_set rset;
            FD_ZERO(&rset);
            FD_SET(s, &rset);
            struct timeval stv{};
            stv.tv_sec = 0;
            stv.tv_usec = 150000;
            if (select(static_cast<int>(s) + 1, &rset, nullptr, nullptr, &stv) <= 0)
                continue;
            char chunk[2048];
            const int n = recv(s, chunk, sizeof(chunk), 0);
            if (n <= 0) break;
            buf.append(chunk, n);
        }

        QString server, title;
        const QString respText = QString::fromLatin1(buf);
        // 按行解析响应头
        const QStringList lines = respText.split(QLatin1Char('\n'));
        for (const QString &rawLine : lines) {
            const QString line = rawLine.trimmed();
            if (line.startsWith(QStringLiteral("Server:"), Qt::CaseInsensitive)) {
                server = line.mid(7).trimmed();
                break;
            }
        }
        // 提取 <title>
        const int ti = respText.indexOf(QStringLiteral("<title"), 0,
                                        Qt::CaseInsensitive);
        if (ti >= 0) {
            const int tb = respText.indexOf(QLatin1Char('>'), ti);
            const int te = respText.indexOf(QStringLiteral("</title"), tb + 1,
                                            Qt::CaseInsensitive);
            if (tb > 0 && te > tb) {
                title = respText.mid(tb + 1, te - tb - 1).trimmed();
                if (title.size() > 48)
                    title = title.left(48) + QStringLiteral("...");
            }
        }
        if (!server.isEmpty() && !title.isEmpty())
            result = QStringLiteral("%1: %2 [%3]").arg(port).arg(server, title);
        else if (!server.isEmpty())
            result = QStringLiteral("%1: %2").arg(port).arg(server);
        else if (!title.isEmpty())
            result = QStringLiteral("%1: Web界面[%2]").arg(port).arg(title);
    } else {
        // 服务端主动 banner（SSH/FTP/SMTP/Telnet 等）：读首行
        QByteArray buf;
        const qint64 startMs = QDateTime::currentMSecsSinceEpoch();
        while (QDateTime::currentMSecsSinceEpoch() - startMs < timeoutMs
               && buf.size() < 2048) {
            fd_set rset;
            FD_ZERO(&rset);
            FD_SET(s, &rset);
            struct timeval stv{};
            stv.tv_sec = 0;
            stv.tv_usec = 150000;
            if (select(static_cast<int>(s) + 1, &rset, nullptr, nullptr, &stv) <= 0)
                continue;
            char chunk[1024];
            const int n = recv(s, chunk, sizeof(chunk), 0);
            if (n <= 0) break;
            buf.append(chunk, n);
            if (buf.contains('\n')) break; // 拿到一行即可
        }
        int lineEnd = buf.indexOf('\n');
        if (lineEnd < 0) lineEnd = buf.size();
        QByteArray line = buf.left(lineEnd).trimmed();
        // 去掉控制字符
        for (int i = 0; i < line.size();) {
            const char c = line.at(i);
            if (c < 0x20 && c != '\t') { line.remove(i, 1); }
            else ++i;
        }
        if (line.size() > 64)
            line = line.left(64);
        if (!line.isEmpty())
            result = QStringLiteral("%1: %2").arg(port)
                         .arg(QString::fromLatin1(line));
    }

    closesocket(s);
    return result;
#else
    Q_UNUSED(ip);
    Q_UNUSED(port);
    Q_UNUSED(timeoutMs);
    return QString();
#endif
}
