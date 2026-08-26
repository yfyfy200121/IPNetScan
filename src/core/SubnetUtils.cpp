#include "core/SubnetUtils.h"

#include <QChar>
#include <QRegularExpression>
#include <algorithm>

namespace SubnetUtils {

QString ipToString(quint32 ip)
{
    return QString::fromLatin1("%1.%2.%3.%4")
            .arg((ip >> 24) & 0xFF)
            .arg((ip >> 16) & 0xFF)
            .arg((ip >> 8) & 0xFF)
            .arg(ip & 0xFF);
}

quint32 ipv4FromString(const QString &s, bool *ok)
{
    if (ok) *ok = false;
    if (s.isEmpty()) return 0;

    const QStringList parts = s.split(QLatin1Char('.'));
    if (parts.size() != 4) return 0;

    quint32 value = 0;
    for (const QString &p : parts) {
        if (p.isEmpty() || p.size() > 3) return 0;
        bool pok = false;
        const quint32 n = p.toUInt(&pok);
        if (!pok || n > 255) return 0;
        value = (value << 8) | n;
    }
    if (ok) *ok = true;
    return value;
}

bool isUsableHostAddress(quint32 ip)
{
    if (ip == 0u) return false;                    // 0.0.0.0 / 0.x.x.x
    if (ip == 0xFFFFFFFFu) return false;           // 255.255.255.255 受限广播
    const quint32 first = (ip >> 24) & 0xFF;
    if (first >= 224 && first <= 239) return false; // 组播
    if (first == 255) return false;                 // 255.x 网段（旧广播风格）
    return true;                                    // 127 回环保留（本机自测需要）
}

// 把 "  192.168.1.0/24 ; 10.0.0.1-254 , 1.2.3.4  " 切成原子 token
static QStringList splitTokens(const QString &text)
{
    QString t = text;
    t.replace(QLatin1Char(';'), QLatin1Char(','));
    QStringList raw = t.split(QRegularExpression(QStringLiteral("[,\\s]+")),
                              Qt::SkipEmptyParts);
    return raw;
}

static bool expandCidr(const QString &token, QVector<quint32> &out)
{
    const int slash = token.indexOf(QLatin1Char('/'));
    const QString ipPart = token.left(slash);
    const QString maskPart = token.mid(slash + 1);

    bool ok = false;
    const quint32 base = ipv4FromString(ipPart, &ok);
    if (!ok) return false;

    int prefix = 0;
    if (maskPart.contains(QLatin1Char('.'))) {
        // 点分掩码 255.255.255.0
        bool mok = false;
        const quint32 mask = ipv4FromString(maskPart, &mok);
        if (!mok) return false;
        if (mask == 0) {
            prefix = 0;
        } else {
            // 校验连续 1 开头
            const quint32 inv = ~mask;
            if ((inv & (inv + 1)) != 0) return false; // 掩码不连续
            prefix = 32;
            const quint32 m = mask;
            quint32 v = m;
            while (!(v & 1)) { v >>= 1; --prefix; }
        }
    } else {
        prefix = maskPart.toInt(&ok);
        if (!ok || prefix < 0 || prefix > 32) return false;
    }

    const quint32 mask = prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - prefix));
    const quint32 network = base & mask;
    const quint32 broadcast = network | ~mask;
    // 防御：超大网段直接拒绝（/13 及更大范围 > 262144 地址），
    // 避免 /8、/0 之类的输入把机器拖进 42 亿次循环
    if (prefix < 14)
        return false;

    if (prefix <= 30) {
        // 常规网段：跳过网络地址与定向广播地址
        for (quint32 ip = network + 1; ip < broadcast; ++ip)
            out.append(ip);
    } else if (prefix == 31) {
        // RFC 3021 点对点链路：两个地址都可用
        out.append(network);
        out.append(broadcast);
    } else {
        out.append(network);
    }
    return true;
}

static bool expandRange(const QString &token, QVector<quint32> &out)
{
    const int dash = token.indexOf(QLatin1Char('-'));
    const QString loStr = token.left(dash);
    const QString hiStr = token.mid(dash + 1);

    bool ok = false;
    quint32 lo = ipv4FromString(loStr, &ok);
    if (!ok) return false;

    quint32 hi = 0;
    if (hiStr.count(QLatin1Char('.')) == 3) {
        hi = ipv4FromString(hiStr, &ok);
        if (!ok) return false;
    } else {
        // 尾段简写：10.0.0.1-254
        bool tok = false;
        const quint32 n = hiStr.toUInt(&tok);
        if (!tok || n > 255) return false;
        const quint32 prefix3 = lo & 0xFFFFFF00u;
        hi = prefix3 | n;
        // 若简写尾段小于起始尾段，视为跨到本网段结束（如 .250-10 不合法，直接报错）
        if (hi < lo) return false;
    }
    if (hi < lo) return false;
    if (hi - lo > 65535) return false; // 防御：范围过大视为输入错误

    for (quint32 ip = lo; ip <= hi; ++ip)
        out.append(ip);
    return true;
}

QVector<quint32> parseTargets(const QString &text, QString *errorMsg, int maxCount)
{
    if (errorMsg) errorMsg->clear();
    QVector<quint32> out;

    const QStringList tokens = splitTokens(text);
    if (tokens.isEmpty()) {
        if (errorMsg) *errorMsg = QStringLiteral("未输入扫描目标");
        return {};
    }

    for (const QString &token : tokens) {
        bool ok = true;
        if (token.contains(QLatin1Char('/'))) {
            ok = expandCidr(token, out);
            if (!ok && errorMsg)
                *errorMsg = QStringLiteral("无法解析的网段：%1").arg(token);
        } else if (token.contains(QLatin1Char('-'))) {
            ok = expandRange(token, out);
            if (!ok && errorMsg)
                *errorMsg = QStringLiteral("无法解析的范围：%1").arg(token);
        } else {
            bool pok = false;
            const quint32 ip = ipv4FromString(token, &pok);
            if (pok) {
                out.append(ip);
            } else {
                ok = false;
                if (errorMsg)
                    *errorMsg = QStringLiteral("无法解析的 IP：%1").arg(token);
            }
        }
        if (!ok) return {};
    }

    // 去重 + 过滤不可用地址
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());

    QVector<quint32> usable;
    usable.reserve(out.size());
    for (quint32 ip : std::as_const(out)) {
        if (isUsableHostAddress(ip))
            usable.append(ip);
    }

    if (usable.isEmpty()) {
        if (errorMsg) *errorMsg = QStringLiteral("目标中没有可扫描的主机地址");
        return {};
    }
    if (usable.size() > maxCount) {
        if (errorMsg)
            *errorMsg = QStringLiteral("目标 IP 数 %1 超过上限 %2，请缩小范围")
                            .arg(usable.size()).arg(maxCount);
        return {};
    }
    return usable;
}

} // namespace SubnetUtils
