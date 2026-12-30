#!/usr/bin/env python3
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile

UMAMI_LINE = '<script defer src="https://cloud.umami.is/script.js" data-website-id="eaa21cc8-f633-430e-a167-79dd0a1a5f4d"></script>'


def fail(msg):
    print(f"VERIFY_FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="Verify xijinpingvpn static site integrity")
    parser.add_argument("--stage", type=int, choices=[2, 3, 4, 5], default=2)
    args = parser.parse_args()

    # 1. 不可触碰文件检查
    if not os.path.isfile("CNAME"):
        fail("缺少 CNAME 文件")
    cname = open("CNAME", encoding="utf-8").read().strip()
    if cname != "xijinpingvpn.com":
        fail(f"CNAME 内容异常: {cname!r}")

    if not os.path.isfile("clients-source.zip") or os.path.getsize("clients-source.zip") < 1000000:
        fail("clients-source.zip 缺失或文件大小异常")

    if not os.path.isfile("index.html"):
        fail("缺少 index.html")
    html = open("index.html", encoding="utf-8").read()

    for tag in ["<!DOCTYPE html>", "<head>", "</head>", "<body>", "</body>", "</html>"]:
        if tag not in html:
            fail(f"index.html 缺少关键 HTML 标签: {tag}")

    # 2. Umami 统计脚本防丢检查
    if html.count(UMAMI_LINE) != 1:
        fail(f"Umami 统计脚本出现次数必须为 1，当前为 {html.count(UMAMI_LINE)}")
    if not (html.index("</style>") < html.index(UMAMI_LINE) < html.index("</head>")):
        fail("Umami 统计脚本必须位于 </style> 之后、</head> 之前")

    # 3. CSS .container 防覆盖检查
    if html.count("<style") != 1 or html.count("</style>") != 1:
        fail("<style> 标签数量异常")
    style_block = html[html.index("<style"):html.index("</style>")]
    m_cont = re.search(r"\.container\s*\{([^}]*)\}", style_block)
    if not m_cont or "0 16px" not in m_cont.group(1):
        fail(".container 样式缺失或 padding: 0 16px 被破坏")
    for bad_sel in [r"(?m)^\s*\.top-utility-inner\s*\{", r"(?m)^\s*\.header-inner\s*\{"]:
        if re.search(bad_sel, style_block):
            fail("检测到未加父级限定的 .top-utility-inner 或 .header-inner，可能覆盖 .container 左右内边距")

    # 4. 相对路径 404、防缓存参数与 script 加载顺序检查
    if re.search(r'(?:src|href)="/assets/', html):
        fail("禁止使用 /assets/ 根路径（会导致 404），必须使用 ./assets/")

    local_refs = re.findall(r'(?:src|href)="(\./assets/[^"]+)"', html)
    for ref in local_refs:
        if "?v=" not in ref:
            fail(f"静态资源引用缺少防缓存参数 ?v= : {ref}")
        rel_path = ref.split("?", 1)[0][2:]
        if not os.path.isfile(rel_path) or os.path.getsize(rel_path) == 0:
            fail(f"引用的本地资源不存在或为空文件: {rel_path}")
        if rel_path.endswith(".jpg"):
            raw = open(rel_path, "rb").read()
            if raw[:3] != b"\xff\xd8\xff" or raw[-2:] != b"\xff\xd9":
                fail(f"JPEG 文件头尾校验失败: {rel_path}")

    inline_matches = list(re.finditer(r"<script>([\s\S]*?)</script>", html))
    if len(inline_matches) != 1:
        fail(f"内联 <script> 块数量必须为 1，当前为 {len(inline_matches)}")
    inline_pos = inline_matches[0].start()
    inline_js = inline_matches[0].group(1)

    for m_ext in re.finditer(r'<script\b([^>]*\bsrc="\./assets/[^"]+"[^>]*)></script>', html):
        attrs = m_ext.group(1)
        if re.search(r"\b(?:defer|async)\b", attrs) or 'type="module"' in attrs:
            fail(f"本地数据脚本严禁使用 defer/async/type=module（会破坏加载顺序或本地打开）: {attrs}")
        if m_ext.start() > inline_pos:
            fail("外置数据脚本必须位于内联 <script> 之前")

    # 5. JS 语法校验（node --check）
    with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=True) as tf:
        tf.write(inline_js)
        tf.flush()
        res = subprocess.run(["node", "--check", tf.name], capture_output=True, text=True)
        if res.returncode != 0:
            fail(f"index.html 内联 JS 语法错误:\n{res.stderr}")

    site_data_path = "assets/js/site-data.js"
    ext_js = ""
    if os.path.isfile(site_data_path):
        res = subprocess.run(["node", "--check", site_data_path], capture_output=True, text=True)
        if res.returncode != 0:
            fail(f"site-data.js 语法错误:\n{res.stderr}")
        ext_js = open(site_data_path, encoding="utf-8").read()

    # 6. HTML <-> JS 的 id / 锚点 / data-article-id / ARTICLES 对应关系检查
    dom_part = html[:inline_pos]
    html_ids = set(re.findall(r'\bid="([^"]+)"', dom_part))
    anchors = set(re.findall(r'href="#([^"]+)"', dom_part))
    missing_anchors = sorted(anchors - html_ids)
    if missing_anchors:
        fail(f"导航锚点指向了不存在的 id: {missing_anchors}")

    all_js = ext_js + "\n" + inline_js
    js_ids = set(re.findall(r"(?:getElementById|onById)\('([^']+)'\)", all_js))
    missing_js_ids = sorted(js_ids - html_ids)
    if missing_js_ids:
        fail(f"JS 引用了 HTML 中不存在的 id: {missing_js_ids}")

    dom_article_ids = set(re.findall(r'data-article-id="([^"]+)"', dom_part))

    if os.path.isfile(site_data_path):
        probe = (
            "const vm=require('vm'),fs=require('fs');"
            "const ctx={window:{}};"
            "vm.runInNewContext(fs.readFileSync('assets/js/site-data.js','utf8'),ctx);"
            "console.log(JSON.stringify(ctx.window.SITE_DATA));"
        )
        res = subprocess.run(["node", "-e", probe], capture_output=True, text=True)
        if res.returncode != 0:
            fail(f"执行 site-data.js 失败:\n{res.stderr}")
        sd = json.loads(res.stdout)
        articles = sd.get("ARTICLES") or {}
        art_keys = set(articles.keys())
        for k, v in articles.items():
            for req_field in ["category", "org", "serial", "title", "date", "source", "paragraphs"]:
                if req_field not in v:
                    fail(f"文章 {k} 缺少必填字段 {req_field}")
        ref_ids = set()
        for tab_list in (sd.get("NEWS_TABS") or {}).values():
            ref_ids.update(tab_list)
        for list_key in ["NOTICE_IDS", "POLICY_IDS", "DISCIPLINE_IDS"]:
            ref_ids.update(sd.get(list_key) or [])
        if len(sd.get("NODES") or []) < 6:
            fail("NODES 数量异常（少于 6 个）")
        for proto in ["clash", "singbox", "v2ray"]:
            if proto not in (sd.get("SUB_URLS") or {}):
                fail(f"SUB_URLS 缺少协议 {proto}")
    else:
        art_keys = set(re.findall(r"^\s*'([a-z0-9-]+)':\s*\{", all_js, re.M))
        ref_ids = set()
        for arr_name in ["yaowen", "bushu", "yunwei", "NOTICE_IDS", "POLICY_IDS", "DISCIPLINE_IDS"]:
            m = re.search(rf"{arr_name}\s*[:=]\s*\[([^\]]+)\]", all_js)
            if not m:
                fail(f"未找到列表配置 {arr_name}")
            ref_ids.update(re.findall(r"'([^']+)'", m.group(1)))

    if len(art_keys) < 26:
        fail(f"ARTICLES 文章总数异常（期望 >=26，实际 {len(art_keys)}）")
    if dom_article_ids - art_keys:
        fail(f"HTML data-article-id 在 ARTICLES 中不存在: {sorted(dom_article_ids - art_keys)}")
    if ref_ids - art_keys:
        fail(f"列表数组引用的文章 ID 在 ARTICLES 中不存在: {sorted(ref_ids - art_keys)}")

    # 阶段门禁检查
    if args.stage >= 3:
        if "data:image" in html:
            fail("阶段 3 及以后 index.html 中不得残留 data:image Base64 图片")
        for i in range(1, 5):
            p = f"assets/img/slide-{i}.jpg"
            if not os.path.isfile(p):
                fail(f"缺少轮播图文件: {p}")

    if args.stage >= 4:
        if "function on(" not in inline_js or "function onById(" not in inline_js:
            fail("阶段 4 及以后缺少空值保护函数 on / onById")
        if re.search(r"getElementById\([^)]+\)\.addEventListener", inline_js):
            fail("阶段 4 及以后仍残留裸 getElementById(...).addEventListener 调用")

    if args.stage >= 5:
        if not os.path.isfile(site_data_path):
            fail("阶段 5 缺少 assets/js/site-data.js")
        if '<script src="./assets/js/site-data.js?v=' not in html:
            fail("阶段 5 index.html 未正确引入 ./assets/js/site-data.js?v=...")
        if "// ===== 全站官方文章数据库 =====" in inline_js:
            fail("阶段 5 index.html 内联脚本中仍残留未移除的 ARTICLES 原始数据块")

    print(f"VERIFY_OK (stage={args.stage}, articles={len(art_keys)}, html_ids={len(html_ids)})")


if __name__ == "__main__":
    main()
