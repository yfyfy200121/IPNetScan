#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从 Excel 提取 MAC -> 地点+使用人，生成 IPNetScan remarks.json

用法示例:
    python import_remarks.py "C:/path/to/电脑IP及MAC表.xlsx" remarks.json

Excel 约定:
    - 每个工作表第一行为表头
    - 按列顺序: IP | 电脑名 | MAC | 地点 | 使用人
    - MAC 支持 12 位连续十六进制，可自动纠错 O/I/L -> 0/1/1
"""
import argparse
import json
import sys

try:
    import openpyxl
except ImportError as e:  # pragma: no cover
    sys.exit("请先安装 openpyxl: pip install openpyxl")


# 常见录入误符纠错：hex 里不存在 O/I/L，几乎必是 0/1/1 的误录
_TYPO_FIX = str.maketrans({"O": "0", "I": "1", "L": "1"})


def norm_mac(raw):
    """12 位 hex -> 'XX:XX:XX:XX:XX:XX' 大写；可纠错 O/I/L；无法修复返回 None"""
    if raw is None:
        return None
    s = str(raw).strip().upper().replace(":", "").replace("-", "").replace(".", "").replace(" ", "")
    if len(s) != 12 or any(c not in "0123456789ABCDEF" for c in s):
        fixed = s.translate(_TYPO_FIX)
        if len(fixed) != 12 or any(c not in "0123456789ABCDEF" for c in fixed):
            return None
        s = fixed
    return ":".join(s[i:i + 2] for i in range(0, 12, 2))


def build_remarks(xlsx_path, sheet_names):
    wb = openpyxl.load_workbook(xlsx_path, data_only=True)
    merged = {}      # mac -> set of (地点, 使用人)
    invalid = []     # (sheet, row, raw_mac, 地点, 使用人)
    total = 0

    for sheet in sheet_names:
        if sheet not in wb.sheetnames:
            continue
        ws = wb[sheet]
        for row in ws.iter_rows(min_row=2, values_only=True):
            if len(row) < 5:
                continue
            ip, comp, mac, loc, user = row[0], row[1], row[2], row[3], row[4]
            if mac is None and loc is None and user is None:
                continue  # 空行
            total += 1
            m = norm_mac(mac)
            if m is None:
                if mac is not None and str(mac).strip():
                    invalid.append((sheet, ws.max_row, str(mac).strip(), loc, user))
                continue
            loc_s = str(loc).strip() if loc else ""
            user_s = str(user).strip() if user else ""
            if not loc_s and not user_s:
                continue  # 仅有 MAC、无地点无使用人：备注无意义，跳过
            merged.setdefault(m, set()).add((loc_s, user_s))

    entries = {}
    dup = 0
    for mac, pairs in sorted(merged.items()):
        parts = []
        for loc, user in sorted(pairs):
            if loc and user:
                parts.append(f"{loc} · {user}")
            elif loc:
                parts.append(loc)
            elif user:
                parts.append(user)
        entries[mac] = " / ".join(sorted(set(parts)))
        if len(pairs) > 1:
            dup += 1

    return entries, total, dup, invalid


def main():
    parser = argparse.ArgumentParser(description="从 Excel 导入 MAC 备注到 remarks.json")
    parser.add_argument("xlsx", help="来源 Excel 文件路径")
    parser.add_argument("out", default="remarks.json", nargs="?", help="输出 JSON 文件路径（默认 remarks.json）")
    parser.add_argument("--sheets", default="老厂,新厂", help="要读取的工作表名，逗号分隔（默认: 老厂,新厂）")
    args = parser.parse_args()

    sheets = [s.strip() for s in args.sheets.split(",") if s.strip()]
    entries, total, dup, invalid = build_remarks(args.xlsx, sheets)

    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(entries, f, ensure_ascii=False, indent=2)

    print(f"总数据行: {total}")
    print(f"有效 MAC: {len(entries)} 条")
    print(f"重复 MAC 合并: {dup} 个")
    print(f"无效 MAC 跳过: {len(invalid)} 个")
    for s in invalid:
        print("  跳过:", s)
    print("已写入:", args.out)
    print("示例:", json.dumps(dict(list(entries.items())[:5]), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
