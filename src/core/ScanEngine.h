#pragma once

#include <QObject>
#include <QElapsedTimer>
#include <QHash>
#include <QThreadPool>
#include <QVector>
#include <memory>

#include "core/ArpCache.h"
#include "core/PingTask.h"
#include "core/SubnetUtils.h"

// 扫描行为配置（GUI 与 CLI 共用）
struct ScanOptions {
    int timeoutMs = 300;            // ICMP 超时
    int maxThreads = 64;            // 并发 ping 线程数
    bool doArpMerge = true;         // ARP 表合并阶段
    bool doResolveNames = true;     // 反向 DNS
    bool doResolveNetbios = true;   // NetBIOS 探测（UDP 137）
    bool doProbeSmb = true;         // SMB2 协商探测（TCP 445，高安全风险通道）
    bool doSnmpArp = true;          // SNMP 查询网关 ARP 表（跨网段 MAC）
    int snmpMaxDevices = 3;         // SNMP 最多尝试的设备台数（防扫描收敛：设备越多
                                    // 越容易拿全 MAC，但请求量线性上升、触发防扫描
                                    // 被拉黑的风险越高；3 默认，可调至 1-8）
    QString snmpCommunity;          // SNMP community（空 = 自动试 public）
    quint32 snmpServer = 0;         // SNMP 服务器手动指定（0 = 自动发现）
    int snmpTimeoutMs = 1000;       // 单次 SNMP 请求超时
    QVector<int> probePorts;        // TCP 端口探测列表（可为空）
    int portTimeoutMs = 300;
    int netbiosTimeoutMs = 1200;    // NetBIOS UDP 等待超时
    int pingRetries = 2;            // 漏报补扫轮数（额外轮次，0 = 不补扫）

    bool operator==(const ScanOptions &o) const {
        return timeoutMs == o.timeoutMs && maxThreads == o.maxThreads
            && doArpMerge == o.doArpMerge && doResolveNames == o.doResolveNames
            && doResolveNetbios == o.doResolveNetbios && doProbeSmb == o.doProbeSmb
            && doSnmpArp == o.doSnmpArp && snmpMaxDevices == o.snmpMaxDevices
            && snmpCommunity == o.snmpCommunity
            && snmpServer == o.snmpServer
            && probePorts == o.probePorts && portTimeoutMs == o.portTimeoutMs
            && netbiosTimeoutMs == o.netbiosTimeoutMs
            && pingRetries == o.pingRetries;
    }
};

// ---------------------------------------------------------------------------
// ScanEngine : 三阶段扫描引擎
//
//   阶段 1  并行 ICMP 扫荡（QThreadPool + 共享原子游标）
//   阶段 2  ARP 表快照合并（主线程同步，毫秒级）
//             - 为 ICMP 存活主机补 MAC / 厂商 / 探测方式
//             - 发现"仅 ARP"存活主机（防火墙挡 ICMP 的机器）
//   阶段 3  存活主机富化（worker 线程：反向 DNS + TCP 端口探测）
//
// 并发与取消：
//   - runId 代数计数器：每轮扫描 +1，所有 worker 信号携带 runId，
//     引擎侧丢弃过期代数的结果（stale result）。
//   - 每轮扫描独立的 atomic cursor / abort 标志（shared_ptr 分发），
//     保证"停止旧扫描 + 立刻开始新扫描"互不串扰。
//   - stop() 立即以部分结果结束（pool->clear() 清空未开始的任务，
//     运行中的任务在当前 IP 完成后自行退出）。
// ---------------------------------------------------------------------------
class ScanEngine : public QObject
{
    Q_OBJECT
public:
    explicit ScanEngine(QObject *parent = nullptr);
    ~ScanEngine() override;

    bool isRunning() const { return m_running; }
    int total() const { return m_total; }
    const QHash<quint32, HostInfo> &results() const { return m_results; }

public slots:
    void start(const QString &targets, const ScanOptions &opt);
    void stop();

signals:
    // 新发现存活主机（ICMP 或 ARP 判定）
    void hostAlive(const HostInfo &info);
    // 已有主机信息更新（补 MAC / 厂商 / 主机名 / 端口）
    void hostUpdated(const HostInfo &info);
    // 进度（已探测 IP 数 / 总 IP 数，补扫轮不重复计数）
    void progress(int scanned, int total);
    // 补扫轮次开始（round=1-based 轮次, totalRounds=总轮数, pendingIps=本轮待查数）
    void retryRound(int round, int totalRounds, int pendingIps);
    // 结束（aborted=用户中止；alive=存活数；elapsedMs=耗时）
    void finished(bool aborted, int total, int alive, qint64 elapsedMs);
    // 目标解析错误
    void error(const QString &message);

private slots:
    void onPingResult(int runId, const PingResult &r);
    void onEnrichResult(int runId, quint32 ip, const QString &hostname,
                        const QString &nbName, const QString &role,
                        const QString &mac, const QString &os,
                        const QStringList &openPorts,
                        const QStringList &services);

private:
    void runArpPhase();
    void mergeArpSnapshot();
    void mergeSnmpArp();
    void runEnrichPhase();
    void finishScan(bool aborted);
    void pingMissingForArp(const QList<quint32> &ips, int timeoutMs);
    void startRound(int round, const QVector<quint32> &ips); // 单轮 ICMP 扫荡

    QThreadPool m_pool;
    QHash<quint32, HostInfo> m_results;

    int m_runId = 0;              // 扫描代数
    bool m_running = false;       // 仅主线程访问
    int m_total = 0;
    QVector<quint32> m_ips;       // 本轮目标（升序）
    ScanOptions m_opt;

    // 漏报补扫轮次状态
    int m_pingRounds = 1;         // 总 ICMP 轮数 = 1 + pingRetries
    int m_round = 1;              // 当前轮（1-based）
    int m_roundCount = 0;         // 当前轮已出结果的 IP 数
    QVector<quint32> m_roundIps;  // 当前轮目标
    int m_scanned = 0;            // 已探测过的 IP 数（唯一计数，进度用）

    int m_enrichTotal = 0;        // 阶段 3 待富化数
    int m_enrichDone = 0;

    AtomicCursor m_cursor;
    AtomicFlag m_abort;

    QElapsedTimer m_timer;
};
