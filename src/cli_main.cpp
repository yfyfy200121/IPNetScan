// ---------------------------------------------------------------------------
// netscan-cli : 控制台版 IP 网段扫描工具
//
// 用法:
//   netscan-cli [选项] <目标...>
//
// 目标格式（逗号/空格分隔，可混合）:
//   192.168.1.0/24        CIDR
//   10.0.0.1-10.0.0.254   完整范围
//   10.0.0.1-254          尾段简写
//   192.168.1.1           单 IP
//
// 选项:
//   --timeout <ms>    ICMP 超时（默认 300）
//   --threads <n>     并发线程数（默认 64）
//   --no-arp          跳过 ARP 合并阶段
//   --no-dns          跳过反向 DNS 解析
//   --ports <list>    TCP 端口探测，如 80,443,3389
//   --port-timeout <ms> 端口探测超时（默认 300）
//   --csv <file>      导出 CSV 到文件（UTF-8 BOM）
//   --json            以 JSON 输出结果（自动化/管道消费）
//   --progress        进度输出到 stderr
//   --help / -h       帮助
//
// 退出码:
//   0 = 扫描完成（无论存活数多少）
//   1 = 参数/目标解析错误
//   2 = 运行时错误（无法初始化等）
// ---------------------------------------------------------------------------
#include <QCoreApplication>
#include <QCommandLineOption>
#include <QCommandLineParser>
#include <QEventLoop>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStringConverter>
#include <QRegularExpression>
#include <QTextStream>
#include <QTimer>

#include <cstdio>

#include <algorithm>

#ifdef Q_OS_WIN
#include <windows.h>
#include <io.h>
#endif

#include "core/ScanEngine.h"
#include "core/MacVendor.h"
#include "core/RemarkStore.h"

static void printHelp()
{
    fputs(
        "netscan-cli 1.4.0 - IP 网段存活扫描（ICMP + ARP，无需管理员权限）\n"
        "\n"
        "用法: netscan-cli [选项] <目标...>\n"
        "\n"
        "目标: 192.168.1.0/24 | 10.0.0.1-10.0.0.254 | 10.0.0.1-254 | 192.168.1.1\n"
        "      多个目标用空格或逗号分隔\n"
        "\n"
        "选项:\n"
        "  --timeout <ms>        ICMP 超时（默认 300）\n"
        "  --threads <n>         并发线程数（默认 64）\n"
        "  --no-arp              跳过 ARP 合并阶段\n"
        "  --no-dns              跳过反向 DNS 解析\n"
        "  --no-netbios          跳过 NetBIOS 探测（UDP 137）\n"
        "  --no-snmp             跳过 SNMP 网关 ARP 查询（跨网段 MAC）\n"
        "  --snmp-community <c>  SNMP community（默认自动试 public/private）\n"
        "  --snmp-server <ip>    手动指定 SNMP 服务器（核心交换机管理 IP，\n"
        "                         默认自动发现 .1/.254/高TTL设备）\n"
        "  --ports <list>        TCP 端口探测，如 80,443,3389\n"
        "  --port-timeout <ms>   端口探测超时（默认 300）\n"
        "  --retries <n>         漏报补扫轮数（默认 2，0 = 仅一轮）\n"
        "  --csv <file>          导出 CSV（UTF-8 BOM）\n"
        "  --json                以 JSON 输出结果\n"
        "  --progress            进度输出到 stderr\n"
        "  -h, --help            显示本帮助\n",
        stdout);
}

// ---------------------------------------------------------------------------
// 终端表格对齐：CJK 全角字符按 2 个显示宽度计算
// ---------------------------------------------------------------------------
static int dispWidth(const QString &s)
{
    int w = 0;
    for (const QChar c : s) {
        const ushort u = c.unicode();
        if ((u >= 0x1100 && u <= 0x115F)        // Hangul Jamo
            || u == 0x2329 || u == 0x232A       // 〈 〉
            || (u >= 0x2E80 && u <= 0xA4CF && u != 0x303F) // CJK 等
            || (u >= 0xAC00 && u <= 0xD7A3)     // Hangul 音节
            || (u >= 0xF900 && u <= 0xFAFF)     // CJK 兼容
            || (u >= 0xFE30 && u <= 0xFE4F)     // CJK 兼容形式
            || (u >= 0xFF00 && u <= 0xFF60)     // 全角
            || (u >= 0xFFE0 && u <= 0xFFE6)) {  // 全角符号
            w += 2;
        } else {
            w += 1;
        }
    }
    return w;
}

// 按显示宽度填充（超出宽度则截断补 ".."）；right=true 右对齐
static QString padDisp(const QString &s, int width, bool right = false)
{
    const int w = dispWidth(s);
    if (w > width) {
        QString t;
        int tw = 0;
        for (const QChar c : s) {
            const int cw = dispWidth(QString(c));
            if (tw + cw > width - 2) break;
            t += c;
            tw += cw;
        }
        return t + QStringLiteral("..");
    }
    const int pad = width - w;
    if (right)
        return QString(pad, QLatin1Char(' ')) + s;
    return s + QString(pad, QLatin1Char(' '));
}

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("netscan-cli"));
    QCoreApplication::setApplicationVersion(QStringLiteral("1.4.0"));

    QTextStream out(stdout);
    QTextStream err(stderr);

#ifdef Q_OS_WIN
    // Windows 控制台代码页切到 UTF-8：cmd / PowerShell / Git Bash 均能
    // 正确显示 UTF-8 输出（Win10 1903+）。非终端（管道/重定向）不影响。
    if (_isatty(_fileno(stdout))) SetConsoleOutputCP(CP_UTF8);
    if (_isatty(_fileno(stderr))) SetConsoleOutputCP(CP_UTF8);
#endif

    // ---- 参数解析（手写以支持中置目标与混合分隔）----
    QStringList rawArgs;
    for (int i = 1; i < argc; ++i)
        rawArgs.append(QString::fromLocal8Bit(argv[i]));

    ScanOptions opt;
    QString csvPath;
    bool jsonOutput = false;
    bool vendorDiag = false;
    bool showProgress = false;

    int i = 0;
    while (i < rawArgs.size()) {
        const QString &a = rawArgs.at(i);

        if (a == QStringLiteral("-h") || a == QStringLiteral("--help")) {
            printHelp();
            return 0;
        } else if (a == QStringLiteral("--json")) {
            jsonOutput = true;
        } else if (a == QStringLiteral("--progress")) {
            showProgress = true;
        } else if (a == QStringLiteral("--no-arp")) {
            opt.doArpMerge = false;
        } else if (a == QStringLiteral("--no-dns")) {
            opt.doResolveNames = false;
        } else if (a == QStringLiteral("--no-netbios")) {
            opt.doResolveNetbios = false;
        } else if (a == QStringLiteral("--no-snmp")) {
            opt.doSnmpArp = false;
        } else if (a == QStringLiteral("--snmp-community")) {
            if (++i >= rawArgs.size()) {
                err << QStringLiteral("错误: --snmp-community 需要参数\n");
                return 1;
            }
            opt.snmpCommunity = rawArgs.at(i);
        } else if (a == QStringLiteral("--snmp-server")) {
            if (++i >= rawArgs.size()) {
                err << QStringLiteral("错误: --snmp-server 需要参数\n");
                return 1;
            }
            bool ok = false;
            opt.snmpServer = SubnetUtils::ipv4FromString(rawArgs.at(i), &ok);
            if (!ok) {
                err << QStringLiteral("错误: 无效的 SNMP 服务器地址: ")
                    << rawArgs.at(i) << "\n";
                return 1;
            }
        } else if (a == QStringLiteral("--timeout")) {
            if (++i >= rawArgs.size()) {
                err << QStringLiteral("错误: --timeout 需要参数\n");
                return 1;
            }
            opt.timeoutMs = rawArgs.at(i).toInt();
        } else if (a == QStringLiteral("--threads")) {
            if (++i >= rawArgs.size()) {
                err << QStringLiteral("错误: --threads 需要参数\n");
                return 1;
            }
            opt.maxThreads = rawArgs.at(i).toInt();
        } else if (a == QStringLiteral("--port-timeout")) {
            if (++i >= rawArgs.size()) {
                err << QStringLiteral("错误: --port-timeout 需要参数\n");
                return 1;
            }
            opt.portTimeoutMs = rawArgs.at(i).toInt();
        } else if (a == QStringLiteral("--retries")) {
            if (++i >= rawArgs.size()) {
                err << QStringLiteral("错误: --retries 需要参数\n");
                return 1;
            }
            opt.pingRetries = qBound(0, rawArgs.at(i).toInt(), 5);
        } else if (a == QStringLiteral("--ports")) {
            if (++i >= rawArgs.size()) {
                err << QStringLiteral("错误: --ports 需要参数\n");
                return 1;
            }
            for (const QString &p : rawArgs.at(i).split(
                     QRegularExpression(QStringLiteral("[,;\\s]+")), Qt::SkipEmptyParts)) {
                bool ok = false;
                const int port = p.toInt(&ok);
                if (ok && port > 0 && port < 65536 && !opt.probePorts.contains(port))
                    opt.probePorts.append(port);
            }
        } else if (a == QStringLiteral("--csv")) {
            if (++i >= rawArgs.size()) {
                err << QStringLiteral("错误: --csv 需要参数\n");
                return 1;
            }
            csvPath = rawArgs.at(i);
        } else if (a == QStringLiteral("--vendor-check")) {
            vendorDiag = true;
        } else if (a.startsWith(QStringLiteral("--"))) {
            err << QStringLiteral("错误: 未知选项 ") << a
                << QStringLiteral("\n（--help 查看用法）\n");
            return 1;
        } else {
            // 第一个非选项参数：其后全部视为扫描目标
            break;
        }
        ++i;
    }

    // i..end 全部是目标
    QString targets = rawArgs.mid(i).join(QStringLiteral(" ")).trimmed();
    if (targets.isEmpty()) {
        err << QStringLiteral("错误: 缺少扫描目标\n（--help 查看用法）\n");
        return 1;
    }

    // 临时诊断：验证厂商库加载与匹配
    if (vendorDiag) {
        out << "MacVendor 条目数: " << MacVendor::instance().size() << "\n";
        out << "lookup(B4:D7:DB:7C:65:56) = "
            << MacVendor::instance().lookup(QStringLiteral("B4:D7:DB:7C:65:56")) << "\n";
        out << "lookup(EC:CD:4C:1D:28:C0) = "
            << MacVendor::instance().lookup(QStringLiteral("EC:CD:4C:1D:28:C0")) << "\n";
        out.flush();
        return 0;
    }

    // ---- 执行扫描 ----
    // 参数防御
    opt.timeoutMs = qBound(50, opt.timeoutMs, 60000);
    opt.portTimeoutMs = qBound(50, opt.portTimeoutMs, 60000);
    opt.maxThreads = qBound(2, opt.maxThreads, 512);
    std::sort(opt.probePorts.begin(), opt.probePorts.end());

    ScanEngine engine;

    int exitCode = 0;
    bool aborted = false;
    int total = 0, alive = 0;
    qint64 elapsedMs = 0;

    QObject::connect(&engine, &ScanEngine::error,
                     [&](const QString &msg) {
                         err << QStringLiteral("错误: ") << msg << "\n";
                         exitCode = 1;
                     });

    QObject::connect(&engine, &ScanEngine::finished,
                     [&](bool ab, int t, int a, qint64 ms) {
                         aborted = ab;
                         total = t;
                         alive = a;
                         elapsedMs = ms;
                         QCoreApplication::exit(0);
                     });

    if (showProgress) {
        QObject::connect(&engine, &ScanEngine::progress,
                         [&](int scanned, int t) {
                             err << QString::fromLatin1("\r%1/%2")
                                        .arg(scanned).arg(t);
                             err.flush();
                         });
        QObject::connect(&engine, &ScanEngine::retryRound,
                         [&](int round, int totalRounds, int pendingIps) {
                             err << QString::fromUtf8("\r补扫第 %1/%2 轮（待查 %3 台）...")
                                        .arg(round).arg(totalRounds).arg(pendingIps);
                             err.flush();
                         });
    }

    QEventLoop loop;
    QTimer::singleShot(0, &loop, [&]() {
        engine.start(targets, opt);
        // start 同步校验目标，error 信号发出后 exitCode 已置 1
        if (exitCode != 0)
            QCoreApplication::exit(1);
    });
    loop.exec();

    if (exitCode != 0)
        return exitCode;

    if (showProgress)
        err << "\n";
    Q_UNUSED(aborted);

    // ---- 输出 ----
    const QHash<quint32, HostInfo> &results = engine.results();
    // QHash 无序：先按 IP 升序收集，保证输出稳定
    QVector<quint32> ips;
    ips.reserve(results.size());
    for (auto it = results.cbegin(); it != results.cend(); ++it)
        ips.append(it.key());
    std::sort(ips.begin(), ips.end());

    // 备注存储（按 MAC 关联，持久化到 exe 同目录 remarks.json）
    RemarkStore remarks(QCoreApplication::applicationDirPath()
                        + QStringLiteral("/remarks.json"));
    remarks.load();

    if (jsonOutput) {
        QJsonObject root;
        root.insert(QStringLiteral("aborted"), aborted);
        root.insert(QStringLiteral("total"), total);
        root.insert(QStringLiteral("alive"), alive);
        root.insert(QStringLiteral("elapsedMs"), double(elapsedMs));
        QJsonArray hosts;
        for (quint32 ip : ips) {
            const HostInfo &h = results.value(ip);
            QJsonObject o;
            o.insert(QStringLiteral("ip"), SubnetUtils::ipToString(h.ip));
            if (!h.hostname.isEmpty())
                o.insert(QStringLiteral("hostname"), h.hostname);
            if (!h.nbName.isEmpty())
                o.insert(QStringLiteral("nbName"), h.nbName);
            if (!h.role.isEmpty())
                o.insert(QStringLiteral("role"), h.role);
            if (!h.mac.isEmpty())
                o.insert(QStringLiteral("mac"), h.mac);
            if (!h.vendor.isEmpty())
                o.insert(QStringLiteral("vendor"), h.vendor);
            if (!h.os.isEmpty())
                o.insert(QStringLiteral("os"), h.os);
            if (h.ttl > 0)
                o.insert(QStringLiteral("ttl"), double(h.ttl));
            o.insert(QStringLiteral("rttMs"), double(h.rttMs));
            o.insert(QStringLiteral("via"), h.via);
            if (!h.openPorts.isEmpty()) {
                QJsonArray ports;
                for (const QString &p : h.openPorts) ports.append(p);
                o.insert(QStringLiteral("openPorts"), ports);
            }
            if (!h.services.isEmpty()) {
                QJsonArray svcs;
                for (const QString &sv : h.services) svcs.append(sv);
                o.insert(QStringLiteral("services"), svcs);
            }
            const QString rmk = remarks.remark(h.mac,
                                               SubnetUtils::ipToString(h.ip));
            if (!rmk.isEmpty())
                o.insert(QStringLiteral("remark"), rmk);
            hosts.append(o);
        }
        root.insert(QStringLiteral("hosts"), hosts);
        out << QString::fromUtf8(QJsonDocument(root).toJson(QJsonDocument::Compact)) << "\n";
        out.flush();
    } else {
        // 表格输出（存活主机）—— 按显示宽度对齐（CJK 全角算 2 格）
        static const int wIp = 16, wHost = 24, wMac = 19, wVendor = 26,
                         wOs = 18, wTtl = 4, wRtt = 8, wVia = 11, wPorts = 12;
        if (ips.isEmpty()) {
            out << QStringLiteral("未发现存活主机（目标不可达或全部离线）\n");
        } else {
            out << padDisp(QStringLiteral("IP 地址"), wIp) << ' '
            << padDisp(QStringLiteral("主机名"), wHost) << ' '
            << padDisp(QStringLiteral("MAC 地址"), wMac) << ' '
            << padDisp(QStringLiteral("厂商"), wVendor) << ' '
            << padDisp(QStringLiteral("系统"), wOs) << ' '
            << padDisp(QStringLiteral("TTL"), wTtl) << ' '
            << padDisp(QStringLiteral("延迟(ms)"), wRtt) << ' '
            << padDisp(QStringLiteral("探测方式"), wVia) << ' '
            << padDisp(QStringLiteral("开放端口"), wPorts) << ' '
            << QStringLiteral("服务识别") << "\n";
        const int sepW = wIp + wHost + wMac + wVendor + wOs + wTtl + wRtt
                         + wVia + wPorts + 9 + 15;
        out << QString(sepW, QLatin1Char('-')) << "\n";

        for (quint32 ip : ips) {
            const HostInfo &h = results.value(ip);
            QString hostDisp = h.hostname;
            if (hostDisp.isEmpty() && !h.nbName.isEmpty()) {
                hostDisp = h.nbName;
                if (!h.role.isEmpty())
                    hostDisp += QStringLiteral(" (%1)").arg(h.role);
            }
            out << padDisp(SubnetUtils::ipToString(h.ip), wIp) << ' '
                << padDisp(hostDisp, wHost) << ' '
                << padDisp(h.mac, wMac) << ' '
                << padDisp(h.vendor, wVendor) << ' '
                << padDisp(h.os, wOs) << ' '
                << padDisp(QString::number(h.ttl), wTtl, true) << ' '
                << padDisp(QString::number(h.rttMs), wRtt, true) << ' '
                << padDisp(h.via, wVia) << ' '
                << padDisp(h.openPorts.join(QStringLiteral(",")), wPorts) << ' '
                << h.services.join(QStringLiteral("; "))
                << "\n";
        }
        }
        out << "\n";
        if (aborted)
            out << QString::fromUtf8("已中止: ");
        out << QString::fromUtf8("扫描完成: 共 %1 个地址, 存活 %2, 耗时 %3 秒\n")
                   .arg(total).arg(alive).arg(elapsedMs / 1000.0, 0, 'f', 1);
        out.flush();
    }

    // ---- CSV 导出 ----
    if (!csvPath.isEmpty()) {
        QFile f(csvPath);
        if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) {
            err << QStringLiteral("错误: 无法写入 ") << csvPath << "\n";
            return 2;
        }
        // UTF-8 BOM（Excel 友好）
        f.putChar('\xEF');
        f.putChar('\xBB');
        f.putChar('\xBF');
        QTextStream ts(&f);
#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
        ts.setEncoding(QStringConverter::Utf8);
#endif
        ts << QStringLiteral("IP地址,主机名,NetBIOS名,角色,MAC地址,厂商,系统,TTL,延迟(ms),探测方式,开放端口,服务识别,备注\n");
        for (quint32 ip : ips) {
            const HostInfo &h = results.value(ip);
            QStringList row;
            row << SubnetUtils::ipToString(h.ip) << h.hostname << h.nbName << h.role
                << h.mac << h.vendor << h.os
                << QString::number(h.ttl) << QString::number(h.rttMs) << h.via
                << h.openPorts.join(QStringLiteral(" "))
                << h.services.join(QStringLiteral("; "))
                << remarks.remark(h.mac, SubnetUtils::ipToString(h.ip));
            QStringList escaped;
            for (const QString &cell : row) {
                QString c = cell;
                if (c.contains(QLatin1Char(',')) || c.contains(QLatin1Char('"'))) {
                    c.replace(QLatin1Char('"'), QStringLiteral("\"\""));
                    c = QLatin1Char('"') + c + QLatin1Char('"');
                }
                escaped << c;
            }
            ts << escaped.join(QStringLiteral(",")) << "\n";
        }
        f.close();
        out << QStringLiteral("CSV 已导出: ") << csvPath << "\n";
    }

    return 0;
}
