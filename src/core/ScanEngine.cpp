#include "core/ScanEngine.h"

#include <QDateTime>
#include <QMetaObject>
#include <QtGlobal>

#include <algorithm>
#include <utility>

#ifdef Q_OS_WIN
// 顺序很重要：winsock2 必须先于 windows.h
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#endif

#include "core/MacVendor.h"
#include "core/SnmpArp.h"

Q_DECLARE_METATYPE(PingResult)
Q_DECLARE_METATYPE(HostInfo)

ScanEngine::ScanEngine(QObject *parent)
    : QObject(parent)
{
#ifdef Q_OS_WIN
    // 关键：Winsock 必须显式初始化，否则 getnameinfo / socket / select 等
    // 全部返回 WSA_NOT_INITIALISED(10093)（Qt 不会替我们调用 WSAStartup）。
    // 多次调用安全（引用计数），重复初始化无副作用。
    WSADATA wsaData;
    const int wsaRc = WSAStartup(MAKEWORD(2, 2), &wsaData);
    if (wsaRc != 0)
        fprintf(stderr, "[ScanEngine] WSAStartup failed: %d\n", wsaRc);
#endif

    qRegisterMetaType<PingResult>("PingResult");
    qRegisterMetaType<HostInfo>("HostInfo");
}

ScanEngine::~ScanEngine()
{
    if (m_abort) m_abort->store(true, std::memory_order_relaxed);
    m_pool.clear();
    m_pool.waitForDone(2000);
}

void ScanEngine::start(const QString &targets, const ScanOptions &opt)
{
    if (m_running) {
        emit error(QStringLiteral("扫描正在进行中，请先停止"));
        return;
    }

    QString err;
    const QVector<quint32> ips = SubnetUtils::parseTargets(targets, &err);
    if (ips.isEmpty()) {
        emit error(err.isEmpty() ? QStringLiteral("目标解析失败") : err);
        return;
    }

    // ---- 初始化本轮扫描状态 ----
    m_results.clear();
    m_ips = ips;
    m_opt = opt;
    m_total = ips.size();
    m_scanned = 0;
    m_enrichTotal = 0;
    m_enrichDone = 0;

    // 漏报补扫：首轮基础上，对尚未存活的 IP 再轮询若干轮，降低漏报
    m_pingRounds = 1 + qBound(0, opt.pingRetries, 5);

    // 新代数 + 新的共享游标/中止标志（与旧扫描的迟到信号隔离）
    ++m_runId;
    m_abort = std::make_shared<std::atomic_bool>(false);
    m_running = true;
    m_timer.start();

    m_pool.setMaxThreadCount(qBound(2, opt.maxThreads, 512));
    m_pool.clear();

    // ---- 阶段 1：并行 ICMP 扫荡（首轮）----
    startRound(1, m_ips);
    emit progress(0, m_total);
}

void ScanEngine::startRound(int round, const QVector<quint32> &ips)
{
    m_round = round;
    m_roundIps = ips;
    m_roundCount = 0;
    // 每轮独立游标：worker 构造时按值捕获，重赋值不影响已投入的 worker
    m_cursor = std::make_shared<std::atomic_llong>(0);
    const int workerCount = qBound(1, qMin(m_opt.maxThreads, ips.size()), 512);
    for (int i = 0; i < workerCount; ++i) {
        auto *task = new PingTask(m_runId, ips, m_cursor, m_abort,
                                  m_opt.timeoutMs);
        connect(task, &PingTask::resultReady,
                this, &ScanEngine::onPingResult, Qt::QueuedConnection);
        m_pool.start(task);
    }
}

void ScanEngine::stop()
{
    if (!m_running) return;
    if (m_abort) m_abort->store(true, std::memory_order_relaxed);
    m_pool.clear(); // 清除尚未开始的排队任务
    finishScan(true);
}

void ScanEngine::onPingResult(int runId, const PingResult &r)
{
    if (runId != m_runId || !m_running) return; // 过期/已停止的迟到结果

    ++m_roundCount;

    // 首轮按"唯一已探测 IP"计进度；补扫轮不重复计数（总数恒 = IP 数）
    if (m_round == 1) {
        ++m_scanned;
        emit progress(m_scanned, m_total);
    }

    if (r.alive) {
        // 首轮已写入则跳过（补扫轮再次命中时仅保留，不重复发 hostAlive）
        if (!m_results.contains(r.ip)) {
            HostInfo h;
            h.ip = r.ip;
            h.alive = true;
            h.rttMs = r.rttMs;
            h.ttl = r.ttl;
            h.via = QStringLiteral("ICMP");
            m_results.insert(h.ip, h);
            emit hostAlive(h);
        }
    }

    // 当前轮 ICMP 全部出结果
    if (m_roundCount >= m_roundIps.size()) {
        if (m_round < m_pingRounds) {
            // 收集仍未存活的目标，进入下一轮补扫
            QVector<quint32> next;
            for (quint32 ip : std::as_const(m_ips)) {
                if (!m_results.contains(ip))
                    next.append(ip);
            }
            if (next.isEmpty()) {
                // 全部已发现，直接进入 ARP / 富化
                if (m_opt.doArpMerge) runArpPhase();
                runEnrichPhase();
            } else {
                emit retryRound(m_round + 1, m_pingRounds, next.size());
                startRound(m_round + 1, next);
            }
        } else {
            // 全部轮次完成 -> 阶段 2 / 阶段 3
            if (m_opt.doArpMerge) {
                runArpPhase();
            }
            runEnrichPhase();
        }
    }
}

void ScanEngine::runArpPhase()
{
    // 主线程同步执行：GetIpNetTable 是本地 API，毫秒级
    mergeArpSnapshot();

    // 跨网段补充：SNMP 查询目标网段网关的 ARP 表（设备开放 SNMP 时，
    // 可拿回整张 IP->MAC 表，补全本机 ARP 表覆盖不到的跨网段主机）
    if (m_opt.doSnmpArp)
        mergeSnmpArp();

    // ---- 兜底：ICMP 存活但 ARP 表无记录的，补一轮短 ping ----
    // ping 会触发本机 ARP 解析，之后 ARP 表即有此主机（仅同网段有效）
    QList<quint32> missing;
    for (auto it = m_results.begin(); it != m_results.end(); ++it) {
        if (it->mac.isEmpty() && it->via.contains(QStringLiteral("ICMP")))
            missing.append(it.key());
    }
    if (missing.isEmpty()) return;

    pingMissingForArp(missing, qMin(200, m_opt.timeoutMs));
    mergeArpSnapshot(); // 二次合并
}

void ScanEngine::mergeSnmpArp()
{
    if (m_ips.isEmpty() || !m_opt.doSnmpArp) return;

    // ---- 发现候选 SNMP 设备（不依赖单一网关，主动找网段内所有可能
    //      开放 SNMP 的管理设备，正是 nmap snmp-arp 脚本的做法）----
    const quint32 net = m_ips.first() & 0xFFFFFF00u;
    QVector<quint32> candidates;

    // 跨网段补全关键：本机默认网关通常是核心三层交换机，持有所有 VLAN 的
    // ARP 表。优先查询它（而非仅目标网段的 .1/.254），才能拿到目标网段 MAC。
    const QVector<quint32> gws = ArpCache::defaultGateways();
    for (quint32 g : gws)
        candidates << g;

    if (m_opt.snmpServer != 0)
        candidates << m_opt.snmpServer; // 用户手动指定的核心交换机管理 IP
    candidates << (net | 1);        // 目标网段常见网关/核心设备 .1
    candidates << (net | 254);      // 目标网段常见备用管理地址 .254
    // 目标内 TTL>=250 的主机（网络设备/交换机特征）
    for (auto it = m_results.cbegin(); it != m_results.cend(); ++it) {
        if (it->ttl >= 250)
            candidates.append(it.key());
    }
    // 保序去重：这里**不能**用 std::sort，否则会按 IP 数值重排，把"默认网关
    // 优先"的顺序打乱（net|.1 会排到真正的默认网关前面）。原来的实现正是
    // 被 sort 破坏了优先级，在只试前 2 台时会先试错设备。
    QVector<quint32> uniq;
    uniq.reserve(candidates.size());
    for (quint32 c : candidates) {
        if (!uniq.contains(c))
            uniq.append(c);
    }
    candidates = uniq;

    // 防扫描收敛：原实现最多 8 台设备 × 3 个 community × 每台 200 次 GETNEXT
    // ≈ 4800 次请求，对核心交换机连续猛打，极易触发内网防扫描把本机拉黑
    //（表现为"一扫就断网"）。候选已按"默认网关优先"排序，取前 N 台
    //（默认 2，可调）即可覆盖绝大多数场景。
    const int maxDev = qBound(1, m_opt.snmpMaxDevices, 8);
    if (candidates.size() > maxDev)
        candidates.resize(maxDev);

    // 同样收敛 community：多数设备用 public，不再自动追加 private。
    // 若确用 private，由用户通过 --snmp-community 显式指定。
    QStringList communities;
    if (!m_opt.snmpCommunity.isEmpty())
        communities << m_opt.snmpCommunity;
    else
        communities << QStringLiteral("public");

    for (quint32 dev : candidates) {
        for (const QString &community : communities) {
            const QHash<quint32, QString> table =
                SnmpArp::queryArpTable(dev, community, m_opt.snmpTimeoutMs);
            if (table.isEmpty()) continue;

            int merged = 0;
            for (auto it = table.cbegin(); it != table.cend(); ++it) {
                if (!std::binary_search(m_ips.cbegin(), m_ips.cend(), it.key()))
                    continue;
                auto hit = m_results.find(it.key());
                if (hit != m_results.end() && hit->mac.isEmpty()) {
                    hit->mac = it.value();
                    hit->vendor = MacVendor::instance().lookup(it.value());
                    if (!hit->via.contains(QStringLiteral("SNMP")))
                        hit->via += hit->via.isEmpty()
                            ? QStringLiteral("SNMP") : QStringLiteral("+SNMP");
                    emit hostUpdated(*hit);
                    ++merged;
                }
            }
            if (merged > 0)
                return; // 某台设备成功拉到 ARP 表即完成
        }
    }
}

void ScanEngine::mergeArpSnapshot()
{
    const QHash<quint32, ArpEntry> arp = ArpCache::snapshot();
    if (arp.isEmpty()) return;

    for (auto it = arp.constBegin(); it != arp.constEnd(); ++it) {
        // m_ips 升序 -> 二分判定是否属于本轮目标
        if (!std::binary_search(m_ips.cbegin(), m_ips.cend(), it.key()))
            continue;

        const ArpEntry &e = it.value();
        auto hit = m_results.find(it.key());
        if (hit != m_results.end()) {
            // ICMP 已判存活：补 MAC / 厂商，探测方式升级
            if (hit->mac.isEmpty() && !e.mac.isEmpty()) {
                hit->mac = e.mac;
                hit->vendor = MacVendor::instance().lookup(e.mac);
                hit->via = QStringLiteral("ICMP+ARP");
                emit hostUpdated(*hit);
            }
        } else {
            // ARP 独有：防火墙挡 ICMP，但近期有过同网段通信
            HostInfo h;
            h.ip = it.key();
            h.alive = true;
            h.mac = e.mac;
            h.vendor = MacVendor::instance().lookup(e.mac);
            h.via = QStringLiteral("ARP");
            m_results.insert(h.ip, h);
            emit hostAlive(h);
        }
    }
}

void ScanEngine::runEnrichPhase()
{
    m_enrichDone = 0;
    const bool needEnrich = m_opt.doResolveNames || !m_opt.probePorts.isEmpty()
                            || m_opt.doResolveNetbios;
    if (!needEnrich || m_results.isEmpty()) {
        finishScan(false);
        return;
    }

    // 快照存活列表（runEnrichPhase 内 results 已定型）
    const QList<quint32> aliveIps = m_results.keys();
    m_enrichTotal = aliveIps.size();

    for (quint32 ip : aliveIps) {
        auto *task = new EnrichTask(m_runId, m_results.value(ip),
                                    m_opt.doResolveNames, m_opt.probePorts,
                                    m_opt.portTimeoutMs,
                                    m_opt.doResolveNetbios,
                                    m_opt.netbiosTimeoutMs,
                                    m_opt.doProbeSmb,
                                    m_abort);
        connect(task, &EnrichTask::enrichReady,
                this, &ScanEngine::onEnrichResult, Qt::QueuedConnection);
        m_pool.start(task);
    }
}

void ScanEngine::onEnrichResult(int runId, quint32 ip, const QString &hostname,
                                const QString &nbName, const QString &role,
                                const QString &mac, const QString &os,
                                const QStringList &openPorts,
                                const QStringList &services)
{
    if (runId != m_runId || !m_running) return;

    auto hit = m_results.find(ip);
    if (hit == m_results.end()) return;

    bool changed = false;
    if (!hostname.isEmpty() && hit->hostname != hostname) {
        hit->hostname = hostname;
        changed = true;
    }
    if (!nbName.isEmpty() && hit->nbName != nbName) {
        hit->nbName = nbName;
        changed = true;
    }
    if (!role.isEmpty() && hit->role != role) {
        hit->role = role;
        changed = true;
    }
    // NetBIOS 返回的 MAC 兜底（ARP 表缺失时）
    if (!mac.isEmpty() && hit->mac.isEmpty()) {
        hit->mac = mac;
        hit->vendor = MacVendor::instance().lookup(mac);
        changed = true;
    }
    if (!os.isEmpty() && hit->os != os) {
        hit->os = os;
        changed = true;
    }
    if (!openPorts.isEmpty() && hit->openPorts != openPorts) {
        hit->openPorts = openPorts;
        changed = true;
    }
    if (!services.isEmpty() && hit->services != services) {
        hit->services = services;
        changed = true;
    }
    if (changed)
        emit hostUpdated(*hit);

    ++m_enrichDone;
    if (m_enrichDone >= m_enrichTotal)
        finishScan(false);
}

void ScanEngine::finishScan(bool aborted)
{
    if (!m_running) return;
    m_running = false;
    if (m_abort) m_abort->store(true, std::memory_order_relaxed);
    emit finished(aborted, m_total, m_results.size(), m_timer.elapsed());
}

void ScanEngine::pingMissingForArp(const QList<quint32> &ips, int timeoutMs)
{
    if (ips.isEmpty()) return;
#ifdef Q_OS_WIN
    HANDLE icmp = IcmpCreateFile();
    if (!icmp) return;
    static const char payload[33] = "abcdefghijklmnopqrstuvwabcdefghi";
    unsigned char replyBuf[128];
    for (quint32 ip : ips) {
        if (m_abort && m_abort->load(std::memory_order_relaxed)) break;
        const IPAddr dst = htonl(ip);
        // 仅触发本机 ARP 解析，结果用于后续 ARP 快照
        IcmpSendEcho(icmp, dst, (LPVOID)payload, 32, nullptr,
                     replyBuf, sizeof(replyBuf), (DWORD)timeoutMs);
    }
    IcmpCloseHandle(icmp);
#else
    Q_UNUSED(ips);
    Q_UNUSED(timeoutMs);
#endif
}
