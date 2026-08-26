#pragma once

#include <QHash>
#include <QString>

// ---------------------------------------------------------------------------
// MacVendor : OUI 厂商数据库（数据来自 nmap 官方 nmap-mac-prefixes，52085 条）
//
// 前缀长度分三档（IEEE 注册体系）：
//   MA-L 9 位（00-00-0C      Cisco）
//   MA-M 7 位（00-1B-C5      ...）
//   MA-S 6 位（00-D0-5D      ...）
// 清洗后的数据文件里三档混存（6~9 位十六进制），统一 "PREFIX\tVendor" 格式。
// 匹配策略：从长到短（9/8/7/6）依次尝试，取第一个命中 —— 长前缀更精确。
// ---------------------------------------------------------------------------
class MacVendor
{
public:
    static MacVendor &instance();

    // mac 形如 "AA:BB:CC:DD:EE:FF" 或 "AA-BB-CC-DD-EE-FF"
    // 返回厂商名；无匹配返回空串
    QString lookup(const QString &mac) const;

    // 已加载条目数（诊断用）
    int size() const { return m_map.size(); }

private:
    MacVendor();
    void load();

    QHash<QString, QString> m_map; // key: 无分隔符大写前缀（6~9 位）
};
