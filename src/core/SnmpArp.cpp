#include "core/SnmpArp.h"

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

// ipNetToMediaTable 的 OID 前缀：1.3.6.1.2.1.4.22.1
const quint32 kTablePrefix[] = { 1, 3, 6, 1, 2, 1, 4, 22, 1 };
const int kTablePrefixLen = 9;

// ---- BER 编码 ----

int encodeLen(unsigned char *buf, int len)
{
    if (len < 128) {
        buf[0] = static_cast<unsigned char>(len);
        return 1;
    }
    unsigned char tmp[4];
    int n = 0;
    while (len > 0) {
        tmp[n++] = static_cast<unsigned char>(len & 0xFF);
        len >>= 8;
    }
    buf[0] = static_cast<unsigned char>(0x80 | n);
    for (int i = 0; i < n; ++i)
        buf[1 + i] = tmp[n - 1 - i];
    return n + 1;
}

// 解析 BER 长度（支持长格式）；返回长度字节数，-1 出错
int decodeLen(const unsigned char *buf, int avail, int *lenOut)
{
    if (avail < 1) return -1;
    const unsigned char b = buf[0];
    if (!(b & 0x80)) {
        *lenOut = b;
        return 1;
    }
    const int n = b & 0x7F;
    if (n == 0 || n > 4 || avail < 1 + n) return -1;
    int v = 0;
    for (int i = 0; i < n; ++i)
        v = (v << 8) | buf[1 + i];
    *lenOut = v;
    return n + 1;
}

// OID 数组 -> BER 子标识符字节（不含 0x06 标签）
int encodeOid(unsigned char *buf, const quint32 *oid, int oidLen)
{
    int pos = 0;
    if (oidLen < 2) return 0;
    buf[pos++] = static_cast<unsigned char>(oid[0] * 40 + oid[1]);
    for (int i = 2; i < oidLen; ++i) {
        quint32 v = oid[i];
        unsigned char tmp[5];
        int n = 0;
        tmp[n++] = static_cast<unsigned char>(v & 0x7F);
        v >>= 7;
        while (v > 0) {
            tmp[n++] = static_cast<unsigned char>((v & 0x7F) | 0x80);
            v >>= 7;
        }
        while (n-- > 0)
            buf[pos++] = tmp[n];
    }
    return pos;
}

// BER 子标识符 -> OID 数组（oid 容量 oidCap）；返回子标识符个数，-1 出错
int decodeOid(const unsigned char *buf, int avail, quint32 *oid, int oidCap)
{
    if (avail < 1) return -1;
    // 第一字节：40*a + b
    const int first = buf[0];
    int n = 0;
    if (oidCap >= 1) oid[n] = static_cast<quint32>(first / 40);
    if (oidCap >= 2) oid[n + 1] = static_cast<quint32>(first % 40);
    n = 2;
    int pos = 1;
    while (pos < avail && n < oidCap) {
        quint32 v = 0;
        bool any = false;
        while (pos < avail) {
            const unsigned char b = buf[pos++];
            if (v > 0xFFFFFFu) return -1;
            v = (v << 7) | (b & 0x7F);
            any = true;
            if (!(b & 0x80)) break;
        }
        if (!any) return -1;
        oid[n++] = v;
    }
    if (n >= oidCap) return -1;
    return n;
}

// 构建 SNMP v2c GETNEXT 请求；返回包长（<= pktCap）
int buildGetNext(unsigned char *pkt, int pktCap, quint32 reqId,
                 const QString &community, const quint32 *oid, int oidLen)
{
    const QByteArray comm = community.toLatin1();
    if (comm.isEmpty()) return -1;

    unsigned char oidBytes[64];
    const int oidBytesLen = encodeOid(oidBytes, oid, oidLen);
    if (oidBytesLen <= 0) return -1;

    unsigned char tmp[512];
    int p = 0;
    // varbind: SEQUENCE { OID, NULL }
    tmp[p++] = 0x06;
    const int oidHdr = p;
    tmp[p++] = 0x00;
    if (p + oidBytesLen > int(sizeof(tmp))) return -1;
    std::memcpy(tmp + p, oidBytes, oidBytesLen);
    p += oidBytesLen;
    tmp[oidHdr] = static_cast<unsigned char>(oidBytesLen);
    tmp[p++] = 0x05; tmp[p++] = 0x00; // NULL
    const int vbLen = p;
    // varbind list: SEQUENCE
    unsigned char vbList[600];
    int vp = 0;
    vbList[vp++] = 0x30;
    const int vblHdr = vp;
    vbList[vp++] = 0x00;
    if (vp + vbLen > int(sizeof(vbList))) return -1;
    std::memcpy(vbList + vp, tmp, vbLen);
    vp += vbLen;
    vbList[vblHdr] = static_cast<unsigned char>(vp - 2);

    // PDU GETNEXT: INTEGER reqId, INTEGER 0, INTEGER 0, SEQUENCE
    unsigned char pdu[700];
    int pp = 0;
    pdu[pp++] = 0x02; pdu[pp++] = 0x04;
    pdu[pp++] = (reqId >> 24) & 0xFF;
    pdu[pp++] = (reqId >> 16) & 0xFF;
    pdu[pp++] = (reqId >> 8) & 0xFF;
    pdu[pp++] = reqId & 0xFF;
    pdu[pp++] = 0x02; pdu[pp++] = 0x01; pdu[pp++] = 0x00; // error-status
    pdu[pp++] = 0x02; pdu[pp++] = 0x01; pdu[pp++] = 0x00; // error-index
    if (pp + vp > int(sizeof(pdu))) return -1;
    std::memcpy(pdu + pp, vbList, vp);
    pp += vp;
    const int pduLen = pp;

    // SNMP 消息: SEQUENCE { INTEGER v2c, OCTET STRING community, PDU }
    int q = 0;
    pkt[q++] = 0x30;
    const int msgLenHdr = q;
    pkt[q++] = 0x00;
    if (q + 3 + 2 + comm.size() > pktCap) return -1;
    pkt[q++] = 0x02; pkt[q++] = 0x01; pkt[q++] = 0x01; // v2c
    pkt[q++] = 0x04;
    pkt[q++] = static_cast<unsigned char>(comm.size());
    std::memcpy(pkt + q, comm.constData(), comm.size());
    q += comm.size();
    if (q + 1 + 1 + pduLen > pktCap) return -1;
    pkt[q++] = 0xA1; // GETNEXT
    const int pduHdr = q;
    pkt[q++] = 0x00;
    if (q + pduLen > pktCap) return -1;
    std::memcpy(pkt + q, pdu, pduLen);
    q += pduLen;
    // 回填长度（单字节假设：包 < 128 字节）
    if (pduLen > 127) return -1;
    pkt[pduHdr] = static_cast<unsigned char>(pduLen);
    pkt[msgLenHdr] = static_cast<unsigned char>(q - 2);
    return q;
}

// 解析 SNMP 响应：提取 varbind 列表，nextOid 为列表中最后一个 OID（用于继续 walk）
// 返回值：0 成功（varbind 数 >0）；-1 失败
struct Varbind {
    quint32 oid[16];
    int oidLen = 0;
    unsigned char type = 0;
    unsigned char value[16];
    int valueLen = 0;
};

bool parseVarbind(const unsigned char *buf, int avail, int *off, Varbind &vb)
{
    if (*off + 2 > avail) return false;
    if (buf[*off] != 0x30) return false;
    int len = 0;
    const int lh = decodeLen(buf + *off + 1, avail - *off - 1, &len);
    if (lh < 0 || *off + 1 + lh + len > avail) return false;
    int p = *off + 1 + lh;
    const int end = p + len;
    // OID
    if (p + 2 > end || buf[p] != 0x06) return false;
    int oidLenHdr = 0;
    int oidLen = 0;
    oidLenHdr = decodeLen(buf + p + 1, end - p - 1, &oidLen);
    if (oidLenHdr < 0 || p + 1 + oidLenHdr + oidLen > end) return false;
    p += 1 + oidLenHdr;
    const int n = decodeOid(buf + p, oidLen, vb.oid, 16);
    if (n < 0) return false;
    vb.oidLen = n;
    p += oidLen;
    // value
    if (p + 2 > end) return false;
    vb.type = buf[p];
    int vLen = 0;
    const int vlh = decodeLen(buf + p + 1, end - p - 1, &vLen);
    if (vlh < 0 || p + 1 + vlh + vLen > end) return false;
    p += 1 + vlh;
    vb.valueLen = vLen > 16 ? 16 : vLen;
    std::memcpy(vb.value, buf + p, vb.valueLen);
    *off = end;
    return true;
}

} // namespace

QHash<quint32, QString> SnmpArp::queryArpTable(quint32 deviceIp,
                                               const QString &community,
                                               int timeoutMs)
{
    QHash<quint32, QString> out;
    if (community.isEmpty()) return out;

#ifdef Q_OS_WIN
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s == INVALID_SOCKET) return out;

    struct sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(161);
    dst.sin_addr.s_addr = htonl(deviceIp);

    struct timeval tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&tv),
               sizeof(tv));

    // 当前 OID（从表开头 walk）
    quint32 oid[16] = { 1, 3, 6, 1, 2, 1, 4, 22, 1, 0, 0, 0, 0, 0, 0, 0 };
    int oidLen = kTablePrefixLen + 1;

    QHash<QString, QString> macByIndex; // index -> MAC
    QHash<QString, quint32> ipByIndex;  // index -> IP

    const quint32 reqIdBase = static_cast<quint32>(rand() & 0x7FFF);
    int iter = 0;
    const int kMaxIter = 200;

    while (iter++ < kMaxIter) {
        unsigned char pkt[512];
        const int pktLen = buildGetNext(pkt, sizeof(pkt), reqIdBase + iter,
                                        community, oid, oidLen);
        if (pktLen <= 0) break;
        if (sendto(s, reinterpret_cast<const char *>(pkt), pktLen, 0,
                   reinterpret_cast<struct sockaddr *>(&dst), sizeof(dst)) < 0)
            break;

        unsigned char resp[4096];
        const int got = recv(s, reinterpret_cast<char *>(resp), sizeof(resp), 0);
        if (got < 2) break;

        // 校验：SEQUENCE 头 + version + community 大致跳过
        // 直接解析 varbind：定位到 PDU 内 SEQUENCE OF varbind
        int off = 0;
        if (resp[off] != 0x30) break;
        int msgLen = 0;
        int lh = decodeLen(resp + off + 1, got - off - 1, &msgLen);
        if (lh < 0 || off + 1 + lh + msgLen > got) break;
        off += 1 + lh;

        // version INTEGER
        if (off + 2 > got || resp[off] != 0x02) break;
        int vlen = 0;
        lh = decodeLen(resp + off + 1, got - off - 1, &vlen);
        if (lh < 0) break;
        off += 1 + lh + vlen;
        // community OCTET STRING
        if (off + 2 > got || resp[off] != 0x04) break;
        lh = decodeLen(resp + off + 1, got - off - 1, &vlen);
        if (lh < 0) break;
        off += 1 + lh + vlen;
        // PDU
        if (off + 2 > got) break;
        const unsigned char pduType = resp[off];
        if (pduType != 0xA1 && pduType != 0xA2 && pduType != 0xA0) break; // GETNEXT/GETBULK/TRAP? 只要响应
        lh = decodeLen(resp + off + 1, got - off - 1, &vlen);
        if (lh < 0 || off + 1 + lh + vlen > got) break;
        off += 1 + lh;
        const int pduEnd = off + vlen;
        // request-id INTEGER
        if (off + 2 > pduEnd || resp[off] != 0x02) break;
        lh = decodeLen(resp + off + 1, pduEnd - off - 1, &vlen);
        if (lh < 0) break;
        off += 1 + lh + vlen;
        // error-status INTEGER
        if (off + 2 > pduEnd || resp[off] != 0x02) break;
        lh = decodeLen(resp + off + 1, pduEnd - off - 1, &vlen);
        if (lh < 0) break;
        const int errStatus = (vlen >= 1) ? resp[off + 1 + lh] : 0;
        off += 1 + lh + vlen;
        // error-index INTEGER
        if (off + 2 > pduEnd || resp[off] != 0x02) break;
        lh = decodeLen(resp + off + 1, pduEnd - off - 1, &vlen);
        if (lh < 0) break;
        off += 1 + lh + vlen;
        // varbind SEQUENCE
        if (off + 2 > pduEnd || resp[off] != 0x30) break;
        int vbListLen = 0;
        lh = decodeLen(resp + off + 1, pduEnd - off - 1, &vbListLen);
        if (lh < 0) break;
        off += 1 + lh;
        const int vbEnd = off + vbListLen;
        if (vbEnd > pduEnd) break;

        // 解析所有 varbind
        Varbind last;
        bool any = false;
        while (off < vbEnd) {
            Varbind vb;
            if (!parseVarbind(resp, vbEnd, &off, vb)) break;
            any = true;
            last = vb;
            // 收集 ipNetToMedia 条目
            if (vb.oidLen >= kTablePrefixLen + 1
                && std::memcmp(vb.oid, kTablePrefix, kTablePrefixLen * sizeof(quint32)) == 0) {
                const int subType = static_cast<int>(vb.oid[kTablePrefixLen]);
                if (subType == 2 && vb.type == 0x04 && vb.valueLen == 6) {
                    // ipNetToMediaPhysAddress
                    QString idx;
                    for (int i = kTablePrefixLen + 1; i < vb.oidLen; ++i)
                        idx += QString::number(vb.oid[i]) + QLatin1Char('.');
                    if (!idx.isEmpty()) {
                        macByIndex.insert(idx,
                            QStringLiteral("%1:%2:%3:%4:%5:%6")
                                .arg(vb.value[0], 2, 16, QChar(u'0'))
                                .arg(vb.value[1], 2, 16, QChar(u'0'))
                                .arg(vb.value[2], 2, 16, QChar(u'0'))
                                .arg(vb.value[3], 2, 16, QChar(u'0'))
                                .arg(vb.value[4], 2, 16, QChar(u'0'))
                                .arg(vb.value[5], 2, 16, QChar(u'0'))
                                .toUpper());
                    }
                } else if (subType == 3 && vb.type == 0x40 && vb.valueLen == 4) {
                    // ipNetToMediaNetAddress
                    QString idx;
                    for (int i = kTablePrefixLen + 1; i < vb.oidLen; ++i)
                        idx += QString::number(vb.oid[i]) + QLatin1Char('.');
                    if (!idx.isEmpty()) {
                        const quint32 ip = (vb.value[0] << 24) | (vb.value[1] << 16)
                                         | (vb.value[2] << 8) | vb.value[3];
                        ipByIndex.insert(idx, ntohl(ip));
                    }
                }
            }
        }

        if (errStatus != 0 || !any) {
            // noSuchName / 结束
            if (errStatus == 0 && !any) break;
            if (errStatus != 0) break;
        }

        // 继续 walk：下一个 OID
        if (last.oidLen == 0) break;
        // 超出表范围则停止
        if (last.oidLen < kTablePrefixLen + 1
            || std::memcmp(last.oid, kTablePrefix,
                           kTablePrefixLen * sizeof(quint32)) != 0)
            break;
        oidLen = last.oidLen > 16 ? 16 : last.oidLen;
        std::memcpy(oid, last.oid, sizeof(quint32) * oidLen);
    }
    closesocket(s);

    // 按 index 配对 IP 与 MAC
    for (auto it = ipByIndex.cbegin(); it != ipByIndex.cend(); ++it) {
        const auto macIt = macByIndex.constFind(it.key());
        if (macIt != macByIndex.cend())
            out.insert(it.value(), macIt.value());
    }
#else
    Q_UNUSED(deviceIp);
    Q_UNUSED(community);
    Q_UNUSED(timeoutMs);
#endif
    return out;
}
