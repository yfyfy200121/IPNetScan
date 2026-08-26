#pragma once

#include <QString>
#include <QVector>
#include <QtGlobal>

// ---------------------------------------------------------------------------
// 子网/目标解析工具
//
// IP 表示约定：quint32 主机序，首八位位于最高字节
//   192.168.1.1 -> 0xC0A80101
//   调用 Windows 原生 API（IcmpSendEcho / GetIpNetTable / getnameinfo）时
//   需 htonl() 转网络序；Winsock 返回值 ntohl() 转回本约定。
// ---------------------------------------------------------------------------
namespace SubnetUtils {

// 数值 -> "a.b.c.d"
QString ipToString(quint32 ip);

// "a.b.c.d" -> 数值；失败时 *ok=false（返回 0）
quint32 ipv4FromString(const QString &s, bool *ok = nullptr);

// 是否为可扫描的单播地址（排除 0.x、组播 224-239、255.255.255.255）
bool isUsableHostAddress(quint32 ip);

// 解析扫描目标串，支持以下写法（逗号/空格/分号分隔，可混合）：
//   192.168.1.0/24            CIDR
//   10.0.0.5/24               CIDR（自动按掩码规整网络地址）
//   10.0.0.1-10.0.0.254       完整范围
//   10.0.0.1-254              尾段简写范围
//   192.168.1.1               单 IP
// 返回升序去重列表；解析失败时返回空列表并设置 errorMsg。
// 超过 maxCount 条目同样视为错误（防止误输 /8 之类把机器拖死）。
QVector<quint32> parseTargets(const QString &text, QString *errorMsg = nullptr,
                              int maxCount = 262144);

} // namespace SubnetUtils
