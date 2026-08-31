#pragma once

#include <QHash>
#include <QString>

// ---------------------------------------------------------------------------
// RemarkStore : 基于 MAC 地址的设备备注存储
//
//   备注以 MAC 为唯一键（MAC = 设备身份；IP 会变，不能作为关联依据），
//   持久化到 JSON 文件（如 exe 同目录 remarks.json）。
//   MAC 统一大写存储，查询时大小写不敏感。
//
//   重要：不做 IP 兜底。探测不到 MAC 的主机（禁 ICMP / ARP 表取不到）
//   就没有备注，避免“按表的 IP 硬套备注”造成的错配。
// ---------------------------------------------------------------------------
class RemarkStore {
public:
    explicit RemarkStore(const QString &path);

    void load();                 // 从文件载入（文件不存在则空）
    bool save() const;          // 写回文件（原子写 QSaveFile）
    QString remark(const QString &mac) const;
    void set(const QString &mac, const QString &text); // text 为空 = 删除该备注
    // ip 参数保留仅为兼容旧调用签名，内部忽略（纯 MAC 关联）
    QString remark(const QString &mac, const QString &ip) const;
    void set(const QString &mac, const QString &ip, const QString &text);
    bool contains(const QString &mac) const { return m_map.contains(mac.toUpper()); }
    int size() const { return m_map.size(); }

private:
    QString m_path;
    QHash<QString, QString> m_map;
};
