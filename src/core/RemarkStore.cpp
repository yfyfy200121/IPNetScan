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
    // MAC 优先（跨 IP 稳定关联）；无 MAC 时退化为按 IP 兜底
    if (!mac.isEmpty()) {
        const QString v = m_map.value(mac.toUpper());
        if (!v.isEmpty()) return v;
    }
    if (!ip.isEmpty())
        return m_map.value(QStringLiteral("ip:") + ip.toLower());
    return QString();
}

void RemarkStore::set(const QString &mac, const QString &ip, const QString &text)
{
    const QString t = text.trimmed();
    if (!mac.isEmpty()) {
        const QString key = mac.toUpper();
        if (t.isEmpty()) m_map.remove(key);
        else m_map.insert(key, t);
    } else if (!ip.isEmpty()) {
        const QString key = QStringLiteral("ip:") + ip.toLower();
        if (t.isEmpty()) m_map.remove(key);
        else m_map.insert(key, t);
    }
}
