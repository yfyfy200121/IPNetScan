# -*- coding: utf-8 -*-
"""清洗 nmap-mac-prefixes: 去注释、统一 PREFIX\tVendor 格式"""
import re

SRC = r"C:/Users/11568/Desktop/ipyf/resources/data/mac-prefixes-raw.txt"
DST = r"C:/Users/11568/Desktop/ipyf/resources/data/mac_prefixes.txt"

pat = re.compile(r"^([0-9A-Fa-f]{6,9})\s+(.+)$")
out = []
with open(SRC, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        line = line.rstrip("\r\n")
        if not line or line.startswith("#"):
            continue
        m = pat.match(line)
        if not m:
            continue
        prefix = m.group(1).upper()
        vendor = m.group(2).strip()
        if not vendor:
            continue
        out.append((prefix, vendor))

with open(DST, "w", encoding="utf-8", newline="\n") as f:
    for prefix, vendor in out:
        f.write("%s\t%s\n" % (prefix, vendor))

print("entries:", len(out))
