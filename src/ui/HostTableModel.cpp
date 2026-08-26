#include "ui/HostTableModel.h"

#include "core/MacVendor.h"
#include "core/RemarkStore.h"

#include <QBrush>
#include <QColor>
#include <QFont>
#include <algorithm>

// ===========================================================================
// HostTableModel
// ===========================================================================

HostTableModel::HostTableModel(QObject *parent)
    : QAbstractTableModel(parent)
{
}

int HostTableModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : m_rows.size();
}

int HostTableModel::columnCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : ColCount;
}

QVariant HostTableModel::headerData(int section, Qt::Orientation orientation,
                                    int role) const
{
    if (role != Qt::DisplayRole) return QVariant();
    if (orientation != Qt::Horizontal) return QVariant();

    switch (section) {
    case ColStatus:   return QStringLiteral("状态");
    case ColIp:       return QStringLiteral("IP 地址");
    case ColHostname: return QStringLiteral("主机名");
    case ColMac:      return QStringLiteral("MAC 地址");
    case ColVendor:   return QStringLiteral("厂商");
    case ColOs:       return QStringLiteral("系统");
    case ColTtl:      return QStringLiteral("TTL");
    case ColRtt:      return QStringLiteral("延迟(ms)");
    case ColVia:      return QStringLiteral("探测方式");
    case ColPorts:    return QStringLiteral("开放端口");
    case ColServices: return QStringLiteral("服务识别");
    case ColRemark:   return QStringLiteral("备注");
    default:          return QVariant();
    }
}

QVariant HostTableModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid()) return QVariant();
    const int row = index.row();
    if (row < 0 || row >= m_rows.size()) return QVariant();
    const HostInfo &h = m_rows.at(row);
    const int col = index.column();

    // 通用角色
    if (role == RoleIpValue)  return h.ip;
    if (role == RoleAlive)    return h.alive;
    if (role == RoleRttValue) return h.rttMs;

    if (role == Qt::TextAlignmentRole) {
        // 数值列右对齐，其余左对齐
        if (col == ColTtl || col == ColRtt)
            return int(Qt::AlignRight | Qt::AlignVCenter);
        return int(Qt::AlignLeft | Qt::AlignVCenter);
    }

    if (role == Qt::ForegroundRole && h.alive) {
        // 存活行高亮（NetScan 风格）
        if (col == ColStatus) return QBrush(QColor(0, 130, 60));
        if (col == ColIp)     return QBrush(QColor(20, 20, 20));
    }

    if (role == Qt::FontRole && col == ColIp) {
        QFont f;
        f.setBold(h.alive);
        return f;
    }

    if (role != Qt::DisplayRole && role != Qt::EditRole) return QVariant();

    switch (col) {
    case ColStatus:
        return h.alive ? QStringLiteral("存活") : QStringLiteral("空闲");
    case ColIp:
        return SubnetUtils::ipToString(h.ip);
    case ColHostname: {
        // 优先反向 DNS，其次 NetBIOS 名；都无则空
        if (!h.hostname.isEmpty()) return h.hostname;
        if (!h.nbName.isEmpty())
            return h.nbName + (h.role.isEmpty() ? QString()
                                                : QStringLiteral(" (%1)").arg(h.role));
        return QString();
    }
    case ColMac:
        return h.mac;
    case ColVendor:
        return h.vendor;
    case ColOs:
        return h.os;
    case ColTtl:
        return h.ttl > 0 ? QString::number(h.ttl) : QString();
    case ColRtt:
        return h.alive ? QString::number(h.rttMs) : QString();
    case ColVia:
        return h.via;
    case ColPorts:
        return h.openPorts.join(QStringLiteral(", "));
    case ColServices:
        return h.services.join(QStringLiteral("; "));
    case ColRemark:
        // 有 MAC 按 MAC 关联；无 MAC 退化为按 IP 兜底（跨扫描保留）
        if (m_store)
            return m_store->remark(h.mac, SubnetUtils::ipToString(h.ip));
        return h.remark;
    default:
        return QVariant();
    }
}

Qt::ItemFlags HostTableModel::flags(const QModelIndex &index) const
{
    Qt::ItemFlags f = QAbstractTableModel::flags(index);
    if (index.isValid() && index.column() == ColRemark)
        f |= Qt::ItemIsEditable;
    return f;
}

bool HostTableModel::setData(const QModelIndex &index, const QVariant &value,
                             int role)
{
    if (role != Qt::EditRole && role != Qt::DisplayRole) return false;
    if (!index.isValid() || index.column() != ColRemark) return false;
    const int row = index.row();
    if (row < 0 || row >= m_rows.size()) return false;
    HostInfo &h = m_rows[row];
    // 无 MAC 时按 IP 兜底存储，仍可编辑（跨扫描保留）

    const QString text = value.toString().trimmed();
    h.remark = text;
    if (m_store) {
        m_store->set(h.mac, SubnetUtils::ipToString(h.ip), text);
        m_store->save();
    }
    emit dataChanged(index, index, { Qt::DisplayRole, Qt::EditRole });
    return true;
}

void HostTableModel::setMacAndRemark(quint32 ip, const QString &mac,
                                     const QString &remark)
{
    const int row = lowerBound(ip);
    if (row >= m_rows.size() || m_rows.at(row).ip != ip) return;
    HostInfo &h = m_rows[row];

    const QString oldMac = h.mac;
    const bool macChanged = oldMac.compare(mac, Qt::CaseInsensitive) != 0;
    h.mac = mac; // 已统一大写（调用方规范化）
    h.remark = remark.trimmed();
    if (h.vendor.isEmpty() && !h.mac.isEmpty())
        h.vendor = MacVendor::instance().lookup(h.mac);

    if (m_store) {
        // 旧 MAC 的备注不再被查询，清理避免残留
        if (macChanged && !oldMac.isEmpty())
            m_store->set(oldMac, SubnetUtils::ipToString(h.ip), QString());
        // 写入新 MAC（为空则按 IP 兜底）
        m_store->set(h.mac, SubnetUtils::ipToString(h.ip), h.remark);
        m_store->save();
    }

    const QModelIndex idx = index(row, 0);
    emit dataChanged(idx, index(row, ColCount - 1),
                     { Qt::DisplayRole, Qt::EditRole });
}

int HostTableModel::lowerBound(quint32 ip) const
{
    const auto it = std::lower_bound(m_rows.cbegin(), m_rows.cend(), ip,
                                     [](const HostInfo &h, quint32 v) {
                                         return h.ip < v;
                                     });
    return int(it - m_rows.cbegin());
}

const HostInfo *HostTableModel::find(quint32 ip) const
{
    const int row = lowerBound(ip);
    if (row < m_rows.size() && m_rows.at(row).ip == ip)
        return &m_rows.at(row);
    return nullptr;
}

void HostTableModel::clearAll()
{
    beginResetModel();
    m_rows.clear();
    m_aliveCount = 0;
    endResetModel();
}

void HostTableModel::bulkSet(const QVector<HostInfo> &hosts)
{
    beginResetModel();
    m_rows = hosts;
    std::sort(m_rows.begin(), m_rows.end(),
              [](const HostInfo &a, const HostInfo &b) { return a.ip < b.ip; });
    m_aliveCount = 0;
    for (const HostInfo &h : std::as_const(m_rows))
        if (h.alive) ++m_aliveCount;
    endResetModel();
}

void HostTableModel::upsert(const HostInfo &info)
{
    const int row = lowerBound(info.ip);
    const bool exists = row < m_rows.size() && m_rows.at(row).ip == info.ip;

    if (exists) {
        const bool wasAlive = m_rows.at(row).alive;
        m_rows[row] = info;
        if (info.alive && !wasAlive) ++m_aliveCount;
        if (!info.alive && wasAlive) --m_aliveCount;
        const QModelIndex idx = index(row, 0);
        emit dataChanged(idx, index(row, ColCount - 1),
                         { Qt::DisplayRole, Qt::FontRole, Qt::ForegroundRole,
                           RoleAlive, RoleRttValue });
        return;
    }

    beginInsertRows(QModelIndex(), row, row);
    m_rows.insert(row, info);
    if (info.alive) ++m_aliveCount;
    endInsertRows();
}

// ===========================================================================
// HostProxyModel
// ===========================================================================

HostProxyModel::HostProxyModel(QObject *parent)
    : QSortFilterProxyModel(parent)
{
    // 排序默认按 IP 数值升序
    setSortRole(int(HostTableModel::RoleIpValue));
}

void HostProxyModel::setFilterText(const QString &text)
{
    const QString t = text.trimmed();
    if (t == m_filterText) return;
    m_filterText = t;
    invalidateFilter();
}

bool HostProxyModel::filterAcceptsRow(int sourceRow,
                                      const QModelIndex &sourceParent) const
{
    const QAbstractItemModel *m = sourceModel();
    const QModelIndex idx = m->index(sourceRow, 0, sourceParent);

    const bool alive = m->data(idx, HostTableModel::RoleAlive).toBool();
    if (m_aliveOnly && !alive) return false;

    if (m_filterText.isEmpty()) return true;

    static const int cols[] = { HostTableModel::ColIp, HostTableModel::ColHostname,
                                HostTableModel::ColMac, HostTableModel::ColVendor,
                                HostTableModel::ColOs, HostTableModel::ColPorts,
                                HostTableModel::ColServices };
    for (int col : cols) {
        const QString v = m->data(m->index(sourceRow, col, sourceParent),
                                  Qt::DisplayRole).toString();
        if (v.contains(m_filterText, Qt::CaseInsensitive))
            return true;
    }
    return false;
}

bool HostProxyModel::lessThan(const QModelIndex &left, const QModelIndex &right) const
{
    const int col = left.column();
    if (col == HostTableModel::ColIp)
        return left.data(HostTableModel::RoleIpValue).toUInt()
             < right.data(HostTableModel::RoleIpValue).toUInt();
    if (col == HostTableModel::ColRtt) {
        const quint32 a = left.data(HostTableModel::RoleRttValue).toUInt();
        const quint32 b = right.data(HostTableModel::RoleRttValue).toUInt();
        // 空延迟（非存活）排最后
        if (a == 0 && b == 0) return false;
        if (a == 0) return false;
        if (b == 0) return true;
        return a < b;
    }
    if (col == HostTableModel::ColTtl) {
        const quint32 a = left.data(Qt::DisplayRole).toString().toUInt();
        const quint32 b = right.data(Qt::DisplayRole).toString().toUInt();
        if (a == 0 && b == 0) return false;
        if (a == 0) return false;
        if (b == 0) return true;
        return a < b;
    }
    return QSortFilterProxyModel::lessThan(left, right);
}
