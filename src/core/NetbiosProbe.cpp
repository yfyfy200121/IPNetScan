#include "core/NetbiosProbe.h"

#include <QtGlobal>

#include <cstring>
#include <cstdint>

#ifdef Q_OS_WIN
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

namespace {

// 构造 NBSTAT 查询包（UDP 137, 通配名 *）
// 返回包长度；txid 填充随机事务号
int buildNbstatQuery(unsigned char *buf, uint16_t txid)
{
    buf[0] = static_cast<unsigned char>(txid >> 8);
    buf[1] = static_cast<unsigned char>(txid & 0xFF);
    buf[2] = 0x00; // Flags: 标准查询
    buf[3] = 0x00;
    buf[4] = 0x00; // QDCOUNT=1
    buf[5] = 0x01;
    buf[6] = 0x00; // ANCOUNT=0
    buf[7] = 0x00;
    buf[8] = 0x00; // NSCOUNT=0
    buf[9] = 0x00;
    buf[10] = 0x00; // ARCOUNT=0
    buf[11] = 0x00;
    buf[12] = 0x20; // Name 长度：32 字节
    // 通配名 "*<00>"：'*' + 15 个 NUL，NBNS first-level 编码
    // （nmap 同款；全 0x41 的纯 NUL 名会被 Windows 丢弃不响应）
    buf[13] = 0x43; // '*' (0x2A) 高 nibble + 0x41
    buf[14] = 0x4B; // '*' (0x2A) 低 nibble + 0x41
    std::memset(buf + 15, 0x41, 30); // NUL (0x00) × 15 的编码
    buf[45] = 0x00; // Name 类型：0 = 任意
    buf[46] = 0x00; // QTYPE 高字节
    buf[47] = 0x21; // QTYPE 低字节 = NBSTAT (0x0021)
    buf[48] = 0x00; // QCLASS 高字节
    buf[49] = 0x01; // QCLASS 低字节 = IN
    return 50;
}

// 响应中的名字条目解析
struct NbNameEntry {
    char name[16];   // 15 字符 + 补空格后的原始 15 字节
    unsigned char suffix;
    bool group = false;
    bool hasData = false; // <00> 类

    QString displayName() const
    {
        QString s = QString::fromLatin1(name, 15).trimmed();
        return s;
    }
};

// 解析压缩指针或完整名字：返回消耗字节数；out 为空表示指针（2 字节）
int parseName(const unsigned char *buf, int remain, int *outConsumed)
{
    if (remain < 2) return -1;
    if (buf[0] == 0xC0) { // 压缩指针
        *outConsumed = 2;
        return 1;
    }
    const int len = buf[0];
    if (len > 63 || remain < 2 + len) return -1;
    // NBNS 名字字段 = length(1) + name(len) + terminator(1)
    *outConsumed = 2 + len;
    return 0;
}

// 从响应解析 NetBIOS 信息；data 指向 RDATA 起始
bool parseNbstat(const unsigned char *rdata, int rdlen, NetbiosInfo &out)
{
    if (rdlen < 1) return false;
    const int numNames = rdata[0];
    if (numNames <= 0 || numNames > 64) return false;
    const int need = 1 + numNames * 18 + 6;
    if (rdlen < need) return false;

    int pos = 1;
    for (int i = 0; i < numNames; ++i) {
        NbNameEntry e;
        std::memcpy(e.name, rdata + pos, 15);
        e.suffix = rdata[pos + 15];
        const int flags = (rdata[pos + 16] << 8) | rdata[pos + 17];
        e.group = (flags & 0x8000) != 0;

        const QString n = e.displayName();
        if (e.suffix == 0x00 && !e.group) {
            // <00> unique = 机器名（工作站）
            if (out.nbName.isEmpty() && !n.isEmpty())
                out.nbName = n;
        } else if (e.suffix == 0x20 && !e.group) {
            // <20> unique = 文件服务器
            if (out.serverName.isEmpty() && !n.isEmpty())
                out.serverName = n;
        } else if (e.suffix == 0x00 && e.group) {
            // <00> group = 工作组
            if (out.domain.isEmpty() && !n.isEmpty())
                out.domain = n;
        } else if (e.suffix == 0x1C) {
            // <1C> = 域控
            if (out.domain.isEmpty() && !n.isEmpty())
                out.domain = n;
            out.role = QStringLiteral("域控");
        } else if (e.suffix == 0x03) {
            // <03> = 用户/机器消息名（用户名）
        }
        pos += 18;
    }

    // MAC：名字记录之后 6 字节
    const unsigned char *mac = rdata + pos;
    const bool allZero = (mac[0] == 0 && mac[1] == 0 && mac[2] == 0
                          && mac[3] == 0 && mac[4] == 0 && mac[5] == 0);
    if (!allZero) {
        out.mac = QStringLiteral("%1:%2:%3:%4:%5:%6")
                      .arg(mac[0], 2, 16, QChar(u'0'))
                      .arg(mac[1], 2, 16, QChar(u'0'))
                      .arg(mac[2], 2, 16, QChar(u'0'))
                      .arg(mac[3], 2, 16, QChar(u'0'))
                      .arg(mac[4], 2, 16, QChar(u'0'))
                      .arg(mac[5], 2, 16, QChar(u'0'))
                      .toUpper();
    }

    if (!out.serverName.isEmpty() && out.role.isEmpty())
        out.role = QStringLiteral("文件服务器");
    if (out.role.isEmpty())
        out.role = QStringLiteral("工作站");
    return true;
}

} // namespace

NetbiosInfo NetbiosProbe::query(quint32 ip, int timeoutMs)
{
    NetbiosInfo out;

#ifdef Q_OS_WIN
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s == INVALID_SOCKET) return out;

    // 关键：不要绑定源端口 137！本机 NetBIOS 系统服务占用 137 时，
    // 目标的响应会被系统服务截获（我们的 socket 收不到），导致误判
    // "目标无响应"。用任意源端口，响应可直接送达（已实测验证）。
    struct sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    local.sin_port = 0; // 任意源端口
    if (bind(s, reinterpret_cast<struct sockaddr *>(&local), sizeof(local)) != 0) {
        closesocket(s);
        return out;
    }

    struct sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(137);
    dst.sin_addr.s_addr = htonl(ip);

    unsigned char pkt[64];
    const uint16_t txid = static_cast<uint16_t>(rand() & 0xFFFF);
    const int pktLen = buildNbstatQuery(pkt, txid);

    const int sent = sendto(s, reinterpret_cast<const char *>(pkt), pktLen, 0,
               reinterpret_cast<struct sockaddr *>(&dst), sizeof(dst));
    if (sent < 0) {
        closesocket(s);
        return out;
    }

    // 等待响应（select 超时）
    fd_set rset;
    FD_ZERO(&rset);
    FD_SET(s, &rset);
    struct timeval tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;

    const int r = select(static_cast<int>(s) + 1, &rset, nullptr, nullptr, &tv);
    if (r <= 0 || !FD_ISSET(s, &rset)) {
        closesocket(s);
        return out;
    }

    unsigned char resp[1024];
    struct sockaddr_in src{};
    socklen_t srcLen = sizeof(src);
    const int got = recvfrom(s, reinterpret_cast<char *>(resp), sizeof(resp), 0,
                             reinterpret_cast<struct sockaddr *>(&src), &srcLen);
    closesocket(s);
    if (got < 12) return out;

    // 事务号回显匹配
    if (resp[0] != pkt[0] || resp[1] != pkt[1]) return out;
    // 响应标志（bit15=1 响应）；ANCOUNT>=1
    const int ancount = (resp[6] << 8) | resp[7];
    if (ancount < 1) return out;

    // 跳过 Question 区：QDCOUNT
    const int qdcount = (resp[4] << 8) | resp[5];
    int pos = 12;
    for (int i = 0; i < qdcount; ++i) {
        int consumed = 0;
        if (parseName(resp + pos, got - pos, &consumed) < 0) return out;
        pos += consumed;
        if (pos + 4 > got) return out;
        pos += 4; // QTYPE + QCLASS
    }
    if (pos >= got) return out;

    // 第一个 Answer：名字 + type + class + ttl + rdlength + rdata
    {
        int consumed = 0;
        if (parseName(resp + pos, got - pos, &consumed) < 0) return out;
        pos += consumed;
        if (pos + 10 > got) return out;
        const int rtype = (resp[pos] << 8) | resp[pos + 1];
        const int rdlength = (resp[pos + 8] << 8) | resp[pos + 9];
        pos += 10;
        if (rtype != 0x0021) return out; // 不是 NBSTAT
        if (pos + rdlength > got) return out;
        if (!parseNbstat(resp + pos, rdlength, out)) return out;
        out.responded = true;
    }
#else
    Q_UNUSED(ip);
    Q_UNUSED(timeoutMs);
#endif
    return out;
}
