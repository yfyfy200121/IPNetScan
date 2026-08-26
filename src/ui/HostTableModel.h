#pragma once

#include <QAbstractTableModel>
#include <QSortFilterProxyModel>
#include <QVector>

#include "core/ScanEngine.h"

class RemarkStore;

// ---------------------------------------------------------------------------
// HostTableModel : 结果网格的数据模型
//   内部 m_rows 始终按 IP 数值升序，upsert 用二分定位，
//   保证大网段扫描时实时插入仍然高效且顺序稳定。
// ---------------------------------------------------------------------------
class HostTableModel : public QAbstractTableModel
{
    Q_OBJECT
public:
    enum Column {
        ColStatus = 0,   // 状态（存活 / 空闲）
        ColIp,           // IP 地址
        ColHostname,     // 主机名（反向 DNS + NetBIOS）
        ColMac,          // MAC 地址
        ColVendor,       // 厂商
        ColOs,           // 系统类型（推测）
        ColTtl,          // TTL
        ColRtt,          // 延迟 ms
        ColVia,          // 探测方式
        ColPorts,        // 开放端口
        ColServices,     // 服务识别（banner/HTTP）
        ColRemark,       // 备注（按 MAC 关联，可编辑）
        ColCount
    };

    enum ItemRole {
        RoleIpValue = Qt::UserRole + 1, // quint32，IP 数值排序用
        RoleAlive,                       // bool，存活过滤用
        RoleRttValue,                    // quint32，延迟数值排序用
    };

    explicit HostTableModel(QObject *parent = nullptr);

    void bulkSet(const QVector<HostInfo> &hosts); // 整批替换（CLI/GUI 复位）
    void upsert(const HostInfo &info);             // 插入或更新单台主机
    void clearAll();

    const HostInfo *find(quint32 ip) const;
    QVector<HostInfo> all() const { return m_rows; }
    int aliveCount() const { return m_aliveCount; }

    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    int columnCount(const QModelIndex &parent = QModelIndex()) const override;
    QVariant data(const QModelIndex &index, int role) const override;
    QVariant headerData(int section, Qt::Orientation orientation,
                        int role = Qt::DisplayRole) const override;
    Qt::ItemFlags flags(const QModelIndex &index) const override;
    bool setData(const QModelIndex &index, const QVariant &value,
                 int role = Qt::EditRole) override;

    void setRemarkStore(RemarkStore *store) { m_store = store; }

    // 编辑弹窗写入：更新某主机的 MAC 与备注（MAC 为空时备注按 IP 兜底持久化）
    void setMacAndRemark(quint32 ip, const QString &mac, const QString &remark);

private:
    int lowerBound(quint32 ip) const; // 二分：第一个 >= ip 的行号

    QVector<HostInfo> m_rows;
    int m_aliveCount = 0;
    RemarkStore *m_store = nullptr;
};

// ---------------------------------------------------------------------------
// HostProxyModel : 排序/过滤代理
//   - IP 列按 RoleIpValue 数值排序（而非字符串）
//   - 延迟列按 RoleRttValue 数值排序
//   - 过滤模式：仅存活 / 全部
//   - 文本过滤：IP / 主机名 / MAC / 厂商 任一包含
// ---------------------------------------------------------------------------
class HostProxyModel : public QSortFilterProxyModel
{
    Q_OBJECT
public:
    explicit HostProxyModel(QObject *parent = nullptr);

    void setShowAliveOnly(bool only) { m_aliveOnly = only; invalidateFilter(); }
    bool showAliveOnly() const { return m_aliveOnly; }

    void setFilterText(const QString &text);

protected:
    bool filterAcceptsRow(int sourceRow, const QModelIndex &sourceParent) const override;
    bool lessThan(const QModelIndex &left, const QModelIndex &right) const override;

private:
    bool m_aliveOnly = true;
    QString m_filterText;
};
