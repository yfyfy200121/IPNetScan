#include "core/RemarkStore.h"

#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QSaveFile>

RemarkStore::RemarkStore(const QString &path)
    : m_path(path)
{
}

void RemarkStore::load()
{
    m_map.clear();
    QFile f(m_path);
    if (!f.open(QIODevice::ReadOnly))
        return; // 文件不存在：空表
    const QByteArray data = f.readAll();
    QJsonParseError err;
    const QJsonDocument doc = QJsonDocument::fromJson(data, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject())
        return;
    const QJsonObject obj = doc.object();
    for (auto it = obj.begin(); it != obj.end(); ++it) {
        const QString k = it.key();
        // "ip:" 前缀的兜底键统一小写；MAC 键统一大写
        if (k.startsWith(QStringLiteral("ip:"), Qt::CaseInsensitive))
            m_map.insert(k.toLower(), it.value().toString());
        else
            m_map.insert(k.toUpper(), it.value().toString());
    }
}

bool RemarkStore::save() const
{
    QJsonObject obj;
    for (auto it = m_map.begin(); it != m_map.end(); ++it)
        obj.insert(it.key(), QJsonValue(it.value()));
    const QByteArray data = QJsonDocument(obj).toJson(QJsonDocument::Indented);

    QSaveFile sf(m_path);
    if (!sf.open(QIODevice::WriteOnly))
        return false;
    sf.write(data);
    return sf.commit();
}

QString RemarkStore::remark(const QString &mac) const
{
    return m_map.value(mac.toUpper());
}

void RemarkStore::set(const QString &mac, const QString &text)
{
    const QString key = mac.toUpper();
    if (text.trimmed().isEmpty())
        m_map.remove(key);
    else
        m_map.insert(key, text.trimmed());
}

QString RemarkStore::remark(const QString &mac, const QString &ip) const
{
    // 纯 MAC 关联：备注只跟随探测到的 MAC 地址。
    // 不做 IP 兜底 —— 用户的 remarks.json 是“设备表”，IP 会变、MAC 才是设备身份；
    // 若按 IP 匹配，换 IP 或 DHCP 变动就会张冠李戴（用户明确要求：不要按表的 IP 匹配）。
    // 探测不到 MAC 的主机（如禁 ICMP / ARP 拿不到）就没有备注，属预期行为。
    Q_UNUSED(ip);
    if (mac.isEmpty()) return QString();
    return m_map.value(mac.toUpper());
}

void RemarkStore::set(const QString &mac, const QString &ip, const QString &text)
{
    // 同上：只以 MAC 为键写入，不再按 IP 存兜底键
    Q_UNUSED(ip);
    if (mac.isEmpty()) return;
    const QString t = text.trimmed();
    const QString key = mac.toUpper();
    if (t.isEmpty()) m_map.remove(key);
    else m_map.insert(key, t);
}
