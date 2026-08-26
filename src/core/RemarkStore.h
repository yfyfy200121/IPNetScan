#pragma once

#include <QHash>
#include <QString>

// ---------------------------------------------------------------------------
// RemarkStore : 基于 MAC 地址的设备备注存储
//
//   备注以 MAC 为稳定键（MAC 不变则备注跨次扫描、跨 IP 变更保留），
//   持久化到 JSON 文件（如 exe 同目录 remarks.json）。
//   MAC 统一大写存储，查询时大小写不敏感。
//
//   无 MAC 的主机（如防火墙挡 ICMP、ARP 表拿不到的设备）以 IP 兜底：
//   备注按 "ip:<地址>" 键存储（小写前缀），在 MAC 缺省时仍可跨扫描保留。
// ---------------------------------------------------------------------------
class RemarkStore {
public:
    explicit RemarkStore(const QString &path);

    void load();                 // 从文件载入（文件不存在则空）
    bool save() const;          // 写回文件（原子写 QSaveFile）
    QString remark(const QString &mac) const;
    void set(const QString &mac, const QString &text); // text 为空 = 删除该备注
    // MAC 为空时退化为按 IP 存取（ip 形如 "192.168.1.5"）
    QString remark(const QString &mac, const QString &ip) const;
    void set(const QString &mac, const QString &ip, const QString &text);
    bool contains(const QString &mac) const { return m_map.contains(mac.toUpper()); }
    int size() const { return m_map.size(); }

private:
    QString m_path;
    QHash<QString, QString> m_map;
};
