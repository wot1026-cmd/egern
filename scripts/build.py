#!/usr/bin/env python3
"""
从 blackmatrix7/ios_rule_script 的 rule/Surge 目录生成 Egern 和 Stash 规则集。
（Surge / Clash / Loon / QuantumultX / Shadowrocket 直接引用上游原生目录，不在此生成。）

用法：python3 build.py <上游 rule/Surge 目录> <本仓库根目录>

输出：
  Rules/<分类>/<名称>.yaml            Egern 完整版
  Rules/<分类>/<名称>_DNS.yaml        Egern DNS 精简版（只含域名类字段）
  Stash/Rules/<分类>/<名称>.list      Stash（classical 规则集）

上游 *_Domain.list 是一行一个裸域名，这里统一补成带类型前缀的写法。
目标客户端不支持的类型会被跳过，数量写进文件头，并在构建日志里汇总。
"""

import re
import shutil
import sys
from collections import Counter
from pathlib import Path

SOURCE = "blackmatrix7/ios_rule_script"

# 排序顺序，同时也是能解析的类型全集
ORDER = [
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
    "IP-CIDR6", "IP-CIDR", "IP-ASN", "URL-REGEX", "USER-AGENT",
    "DEST-PORT", "GEOIP", "PROCESS-NAME", "AND", "OR", "NOT",
]
RANK = {k: i for i, k in enumerate(ORDER)}
LOGICAL = {"AND", "OR", "NOT"}
# 区分大小写的类型，去重时不能转小写
CASE_SENSITIVE = {"USER-AGENT", "URL-REGEX", "PROCESS-NAME"} | LOGICAL

# Stash 不支持、需要过滤的类型
STASH_DROP = {"USER-AGENT", "URL-REGEX"} | LOGICAL
# Stash 里与 Surge 写法不同的类型名。
# 注意：DEST-PORT -> DST-PORT 是按 Clash 系写法推断的，请对照上游 Clash 目录里
# 带端口规则的文件实测确认；如果 Stash 实际接受 DEST-PORT，把这一行删掉即可。
STASH_NAME = {"DEST-PORT": "DST-PORT"}

EGERN_KEY = {
    "DOMAIN": "domain_set",
    "DOMAIN-SUFFIX": "domain_suffix_set",
    "DOMAIN-KEYWORD": "domain_keyword_set",
    "DOMAIN-WILDCARD": "domain_wildcard_set",
    "IP-CIDR6": "ip_cidr6_set",
    "IP-CIDR": "ip_cidr_set",
    "IP-ASN": "asn_set",
    "URL-REGEX": "url_regex_set",
    "USER-AGENT": "user_agent_set",
    "DEST-PORT": "dest_port_set",
    "GEOIP": "geoip_set",
}
DNS_KEYS = {"domain_set", "domain_suffix_set", "domain_keyword_set", "domain_wildcard_set"}
ALWAYS_QUOTE = {"IP-ASN", "URL-REGEX", "USER-AGENT", "DEST-PORT"}

NO_RESOLVE_RE = re.compile(r",\s*no-resolve\s*$", re.I)


def parse(path):
    """读取上游文件，返回排序去重后的 [(类型, 值, 是否 no-resolve)] 和无法识别的行"""
    is_domain_set = path.stem.endswith("_Domain")
    rules = {}
    unknown = []
    for raw in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = re.sub(r"\s//.*", "", raw).strip()
        if not line or line[0] in "#;":
            continue
        if "," not in line:
            if not is_domain_set or " " in line:
                unknown.append(line)
                continue
            if line.startswith(("+.", ".")):
                kind, value = "DOMAIN-SUFFIX", line.split(".", 1)[1]
            else:
                kind, value = "DOMAIN", line
        else:
            kind, value = (p.strip() for p in line.split(",", 1))
            kind = kind.upper()
        if kind not in RANK:
            unknown.append(line)
            continue
        no_resolve = False
        if kind not in LOGICAL:
            m = NO_RESOLVE_RE.search(value)
            if m:
                value, no_resolve = value[: m.start()].strip(), True
        key = (kind, value if kind in CASE_SENSITIVE else value.lower())
        # 同一条规则带/不带 no-resolve 时，保留带 no-resolve 的版本
        if key not in rules or (no_resolve and not rules[key][2]):
            rules[key] = (kind, value, no_resolve)
    ordered = sorted(rules.values(), key=lambda r: (RANK[r[0]], r[1]))
    return ordered, unknown


def fmt_counter(c):
    return "、".join(f"{k} {v}" for k, v in sorted(c.items()))


def header(name, count, extra=()):
    return [f"# 规则名称: {name}", f"# 规则统计: {count}", *extra]


def stash_lines(name, rules):
    """返回 (文件内容, 被跳过的类型计数)"""
    out, dropped = [], Counter()
    for kind, value, no_resolve in rules:
        if kind in STASH_DROP:
            dropped[kind] += 1
            continue
        fields = [STASH_NAME.get(kind, kind), value]
        if no_resolve:
            fields.append("no-resolve")
        out.append(",".join(fields))
    extra = [f"# 来源: {SOURCE}"]
    if dropped:
        extra.append(f"# 未转换(Stash 不支持): {fmt_counter(dropped)}")
    return header(name, len(out), extra + [""]) + out, dropped


def yaml_value(kind, value):
    unsafe = (
        value[:1] in "*&!|>%@`#'\"{}[],"
        or value.startswith(("- ", "? ", ": "))
        or ": " in value or " #" in value or value.endswith(":")
    )
    if kind in ALWAYS_QUOTE or unsafe:
        # 单引号字符串里反斜杠不转义，适合正则
        return "'" + value.replace("'", "''") + "'"
    return value


def looks_like_ip(v):
    """上游有把 IP 段误标成 DOMAIN-KEYWORD 的情况，DNS 版需要剔除"""
    return bool(
        (re.fullmatch(r"[0-9.]+", v) and "." in v)
        or re.fullmatch(r"[0-9.]+/[0-9]+", v)
        or (":" in v and re.fullmatch(r"[0-9a-fA-F:./]+", v))
    )


def egern_groups(rules):
    """返回 (按类型分组的值, Egern 无对应字段而被跳过的类型计数)"""
    groups, dropped = {}, Counter()
    for kind, value, _ in rules:
        if kind in EGERN_KEY:
            groups.setdefault(kind, []).append(value)
        else:
            dropped[kind] += 1
    return groups, dropped


def egern_body(groups):
    out = []
    for kind, values in groups.items():
        out.append(f"{EGERN_KEY[kind]}:")
        out.extend(f"  - {yaml_value(kind, v)}" for v in values)
    return out


def write(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    if len(sys.argv) != 3:
        sys.exit("用法: python3 build.py <上游 rule/Surge 目录> <输出目录>")
    src, root = Path(sys.argv[1]), Path(sys.argv[2])
    lists = sorted(src.rglob("*.list"))
    if len(lists) < 100:
        sys.exit(f"❌ 只找到 {len(lists)} 个上游规则文件，中止以免清空现有产物")

    egern = root / "Rules"
    stash = root / "Stash" / "Rules"
    for d in (egern, stash):
        shutil.rmtree(d, ignore_errors=True)

    # Egern 目录沿用旧行为：附带上游的 README、模块等文件
    for f in src.rglob("*"):
        if f.is_file() and f.suffix != ".list":
            dest = egern / f.relative_to(src)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(f, dest)

    skipped = 0
    egern_dropped_total, stash_dropped_total = Counter(), Counter()
    egern_dropped_files, stash_dropped_files = 0, 0

    for path in lists:
        rel = path.relative_to(src)
        name = path.stem
        rules, unknown = parse(path)
        if unknown:
            skipped += len(unknown)
            print(f"⚠️ {rel}: {len(unknown)} 行无法识别，例如 {unknown[0][:80]}")

        # ---- Stash ----
        lines, s_dropped = stash_lines(name, rules)
        write(stash / rel, lines)
        if s_dropped:
            stash_dropped_total.update(s_dropped)
            stash_dropped_files += 1

        # ---- Egern 完整版 ----
        groups, e_dropped = egern_groups(rules)
        if e_dropped:
            egern_dropped_total.update(e_dropped)
            egern_dropped_files += 1
            print(f"ℹ️ {rel}: Egern 不支持，已跳过 {fmt_counter(e_dropped)}")
        body = egern_body(groups)
        if any(r[2] for r in rules):
            body.insert(0, "no_resolve: true")
        count = sum(map(len, groups.values()))
        # 上游已停止维护的 CGB 用占位内容标记
        if rel.as_posix() == "CGB/CGB.list":
            groups, count, e_dropped = {"DOMAIN": ["FUCK-CGB"]}, 1, Counter()
            body = ["no_resolve: true"] + egern_body(groups)
        extra = [f"# 来源: {SOURCE}"]
        if e_dropped:
            extra.append(f"# 未转换(Egern 不支持): {fmt_counter(e_dropped)}")
        yaml_path = (egern / rel).with_suffix(".yaml")
        write(yaml_path, header(name, count, extra + [""]) + body)

        # ---- Egern DNS 版：取自真实规则（CGB 占位内容只写进完整版）----
        real_groups, _ = egern_groups(rules)
        dns = {
            k: [v for v in vs if not looks_like_ip(v)]
            for k, vs in real_groups.items() if EGERN_KEY[k] in DNS_KEYS
        }
        dns = {k: v for k, v in dns.items() if v}
        if dns:
            dns_extra = [
                "# 用途: 仅供 dns.forward 的 proxy_rule_set 使用",
                f"# 来源: {SOURCE} (与完整版同源)",
                "# 说明: 已剔除内容本质为 IPv4/IPv6 但被上游误标注为域名类型的行",
                "",
            ]
            write(yaml_path.with_name(f"{name}_DNS.yaml"),
                  header(f"{name}_DNS", sum(map(len, dns.values())), dns_extra) + egern_body(dns))

    print(f"✅ 处理 {len(lists)} 个上游规则文件，无法识别并跳过 {skipped} 行")
    print(f"ℹ️ Egern 不支持而跳过：{fmt_counter(egern_dropped_total) or '无'}"
          f"（涉及 {egern_dropped_files} 个文件）")
    print(f"ℹ️ Stash 不支持而跳过：{fmt_counter(stash_dropped_total) or '无'}"
          f"（涉及 {stash_dropped_files} 个文件）")


if __name__ == "__main__":
    main()
