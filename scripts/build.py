#!/usr/bin/env python3
"""
从 blackmatrix7/ios_rule_script 的 rule/Surge 目录生成各客户端规则集。

用法：python3 build.py <上游 rule/Surge 目录> <本仓库根目录>

输出：
  Rules/<分类>/<名称>.yaml            Egern 完整版（路径与旧版一致）
  Rules/<分类>/<名称>_DNS.yaml        Egern DNS 精简版（只含域名类字段）
  <客户端>/Rules/<分类>/<名称>.list   Surge / Clash / Loon / QuantumultX /
                                      Shadowrocket / Stash

上游 *_Domain.list 是一行一个裸域名，这里统一补成带类型前缀的写法，
所以各客户端的所有产物都按普通规则集（Clash/Stash 为 classical）引用。
"""

import re
import shutil
import sys
from pathlib import Path

SOURCE = "blackmatrix7/ios_rule_script"

# 排序顺序，同时也是支持的类型全集
ORDER = [
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
    "IP-CIDR6", "IP-CIDR", "IP-ASN", "URL-REGEX", "USER-AGENT",
    "DEST-PORT", "GEOIP", "PROCESS-NAME", "AND", "OR", "NOT",
]
RANK = {k: i for i, k in enumerate(ORDER)}
LOGICAL = {"AND", "OR", "NOT"}

# 各客户端需要过滤掉的类型
DROP = {
    "Surge": set(),
    "Clash": {"USER-AGENT", "URL-REGEX"},
    "Loon": {"PROCESS-NAME"},
    "Shadowrocket": {"PROCESS-NAME"},
    "Stash": {"USER-AGENT", "URL-REGEX"} | LOGICAL,
    "QuantumultX": {"PROCESS-NAME", "DEST-PORT", "URL-REGEX"} | LOGICAL,
}
QX_NAME = {
    "DOMAIN": "HOST",
    "DOMAIN-SUFFIX": "HOST-SUFFIX",
    "DOMAIN-KEYWORD": "HOST-KEYWORD",
    "DOMAIN-WILDCARD": "HOST-WILDCARD",
    "IP-CIDR6": "IP6-CIDR",
}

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


def parse(path):
    """读取上游文件，返回排序去重后的 [(类型, 值, 是否 no-resolve)]"""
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
        if kind not in LOGICAL and value.endswith(",no-resolve"):
            value, no_resolve = value[: -len(",no-resolve")].strip(), True
        # User-Agent 和正则区分大小写，其余按不区分大小写去重
        key = (kind, value if kind in ("USER-AGENT", "URL-REGEX") else value.lower())
        # 同一条规则带/不带 no-resolve 时，保留带 no-resolve 的版本
        if key not in rules or (no_resolve and not rules[key][2]):
            rules[key] = (kind, value, no_resolve)
    ordered = sorted(rules.values(), key=lambda r: (RANK[r[0]], r[1]))
    return ordered, unknown


def header(name, count, extra=()):
    return [f"# 规则名称: {name}", f"# 规则统计: {count}", *extra]


def plain_lines(name, rules, client):
    out = []
    for kind, value, no_resolve in rules:
        if kind in DROP[client]:
            continue
        if client == "QuantumultX":
            fields = [QX_NAME.get(kind, kind), value]
            if no_resolve:
                fields.append("no-resolve")
            fields.append(name)
        else:
            fields = [kind, value]
            if no_resolve:
                fields.append("no-resolve")
        out.append(",".join(fields))
    return header(name, len(out), [f"# 来源: {SOURCE}", ""]) + out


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
    groups = {}
    for kind, value, _ in rules:
        if kind in EGERN_KEY:
            groups.setdefault(kind, []).append(value)
    return groups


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
    outputs = [egern] + [root / c / "Rules" for c in DROP]
    for d in outputs:
        shutil.rmtree(d, ignore_errors=True)

    # Egern 目录沿用旧行为：附带上游的 README、模块等文件
    for f in src.rglob("*"):
        if f.is_file() and f.suffix != ".list":
            dest = egern / f.relative_to(src)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(f, dest)

    skipped = 0
    for path in lists:
        rel = path.relative_to(src)
        name = path.stem
        rules, unknown = parse(path)
        if unknown:
            skipped += len(unknown)
            print(f"⚠️ {rel}: {len(unknown)} 行无法识别，例如 {unknown[0][:80]}")

        for client in DROP:
            write(root / client / "Rules" / rel, plain_lines(name, rules, client))

        groups = egern_groups(rules)
        body = egern_body(groups)
        if any(r[2] for r in rules):
            body.insert(0, "no_resolve: true")
        count = sum(map(len, groups.values()))
        # 上游已停止维护的 CGB 用占位内容标记
        if rel.as_posix() == "CGB/CGB.list":
            groups, count = {"DOMAIN": ["FUCK-CGB"]}, 1
            body = ["no_resolve: true"] + egern_body(groups)
        yaml_path = (egern / rel).with_suffix(".yaml")
        write(yaml_path, header(name, count, [f"# 来源: {SOURCE}", ""]) + body)

        # DNS 版取自真实规则（CGB 占位内容只写进完整版，与旧版一致）
        dns = {
            k: [v for v in vs if not looks_like_ip(v)]
            for k, vs in egern_groups(rules).items() if EGERN_KEY[k] in DNS_KEYS
        }
        dns = {k: v for k, v in dns.items() if v}
        if dns:
            extra = [
                "# 用途: 仅供 dns.forward 的 proxy_rule_set 使用",
                f"# 来源: {SOURCE} (与完整版同源)",
                "# 说明: 已剔除内容本质为 IPv4/IPv6 但被上游误标注为域名类型的行",
                "",
            ]
            write(yaml_path.with_name(f"{name}_DNS.yaml"),
                  header(f"{name}_DNS", sum(map(len, dns.values())), extra) + egern_body(dns))

    print(f"✅ 处理 {len(lists)} 个上游规则文件，跳过 {skipped} 行")


if __name__ == "__main__":
    main()
