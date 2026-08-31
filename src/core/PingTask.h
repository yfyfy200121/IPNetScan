#pragma once

#include <QObject>
#include <QRunnable>
#include <QString>
#include <QStringList>
#include <QVector>
#include <atomic>
#include <memory>

// 单次 ping 结果
struct PingResult {
    quint32 ip = 0;
    bool alive = false;
    quint32 rttMs = 0;  // 往返毫秒
    quint32 ttl = 0;    // 回应 TTL
};

// 单台存活主机的完整信息（引擎聚合后发出）
struct HostInfo {
    quint32 ip = 0;
    bool alive = false;
    quint32 rttMs = 0;
    quint32 ttl = 0;
    QString mac;          // "AA:BB:CC:DD:EE:FF"
    QString vendor;       // 厂商名（OUI 匹配）
    QString hostname;     // 反向 DNS
    QString nbName;       // NetBIOS 名（Windows）
    QString role;         // NetBIOS 角色（域控/文件服务器/工作站）
    QString os;           // 系统类型（推测：TTL+端口+NetBIOS）
    QString via;          // 探测方式：ICMP / ARP / ICMP+ARP
    QStringList openPorts;
    QStringList services; // 服务指纹：如 "80: nginx/1.24.0"、"22: SSH-2.0-OpenSSH"
    QString remark;       // 用户备注（按 MAC 关联，跨扫描保留）

    bool operator==(const HostInfo &o) const { return ip == o.ip; }
};

using AtomicFlag = std::shared_ptr<std::atomic_bool>;
using AtomicCursor = std::shared_ptr<std::atomic_llong>;

// ---------------------------------------------------------------------------
// PingTask : 从共享原子游标领取 IP 并逐个 ICMP 探测
// 生命周期：投入 QThreadPool；结果经 queued signal 送回主线程 ScanEngine，
// 信号携带 runId，引擎据此丢弃过期扫描的迟到结果。
// ---------------------------------------------------------------------------
class PingTask : public QObject, public QRunnable
{
    Q_OBJECT
public:
    PingTask(int runId,
             const QVector<quint32> &ips,
             AtomicCursor cursor,
             AtomicFlag abortFlag,
             int timeoutMs);
    ~PingTask() override;

    void run() override;

signals:
    void resultReady(int runId, const PingResult &result);

private:
    bool pingOne(quint32 ip, PingResult &out);

    int m_runId = 0;
    QVector<quint32> m_ips;
    AtomicCursor m_cursor;
    AtomicFlag m_abort;
    int m_timeoutMs = 300;

#ifdef Q_OS_WIN
    void *m_icmpHandle = nullptr;   // HANDLE
#endif
};

// ---------------------------------------------------------------------------
// EnrichTask : 对单台存活主机做富化
//   - 反向 DNS（getnameinfo）
//   - TCP 端口探测（connect + select）
//   - NetBIOS 探测（UDP 137 NBSTAT：主机名/角色/MAC 兜底）
//   - OS 推断（TTL + 端口 + NetBIOS 后缀综合）
// ---------------------------------------------------------------------------
class EnrichTask : public QObject, public QRunnable
{
    Q_OBJECT
public:
    EnrichTask(int runId,
               const HostInfo &host,
               bool resolveNames,
               const QVector<int> &ports,
               int portTimeoutMs,
               bool resolveNetbios,
               int netbiosTimeoutMs,
               bool probeSmb,
               AtomicFlag abortFlag);
    ~EnrichTask() override;

    void run() override;

signals:
    void enrichReady(int runId, quint32 ip, const QString &hostname,
                      const QString &nbName, const QString &role,
                      const QString &mac, const QString &os,
                      const QStringList &openPorts,
                      const QStringList &services);

private:
    static QString resolveHostname(quint32 ip);
    static bool probeTcpPort(quint32 ip, int port, int timeoutMs);
    static void probeSmb(quint32 ip, int timeoutMs, QString *serverName,
                         QString *os);
    static QString probeMdns(quint32 ip, int timeoutMs);
    static QString probeService(quint32 ip, int port, int timeoutMs);
    static QString guessOs(const HostInfo &h);

    int m_runId = 0;
    HostInfo m_host;
    bool m_resolveNames = true;
    QVector<int> m_ports;
    int m_portTimeoutMs = 300;
    bool m_resolveNetbios = true;
    int m_netbiosTimeoutMs = 1500;
    bool m_probeSmb = true;     // SMB2 协商探测（TCP 445）；高安全风险通道
    AtomicFlag m_abort;
};
