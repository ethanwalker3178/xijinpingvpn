# AGENTS.md — xijinpingvpn.com 改站防 Bug 强制规范

任何 AI 或开发者修改本仓库前，必须完整阅读并严格遵守本规范。

## 1. 架构与部署红线
- 本站通过 GitHub Pages 从 `main` 分支根目录直接静态托管（零构建步骤）。
- 严禁引入构建工具（`package.json`、Vite、Webpack、Astro 等），严禁把 `index.html` 拆成多个 HTML 碎片或使用 `fetch()` 动态加载模板。
- 严禁整文件重写 `index.html`，严禁从浏览器 DevTools 导出 `outerHTML` 覆盖 `index.html`。只允许最小范围的精确局部修改。

## 2. 不可触碰的文件与统计代码
- `CNAME`：保持 `xijinpingvpn.com`，严禁删除或修改。
- `clients-source.zip`：严禁删除或修改。
- `index.html` 的 `</head>` 之前必须原样保留且仅出现 1 次以下 Umami Cloud 统计代码：
  `<script defer src="https://cloud.umami.is/script.js" data-website-id="eaa21cc8-f633-430e-a167-79dd0a1a5f4d"></script>`

## 3. 目录职责边界
- `index.html`：全站唯一 HTML 结构骨架、`<style>` 样式表、以及底部交互控制逻辑。
- `assets/img/slide-1.jpg` ~ `slide-4.jpg`：首屏焦点轮播图（禁止再把图片转成 Base64 塞回 `index.html`）。
- `assets/js/site-data.js`：全站静态数据中心（`window.SITE_DATA`，含 `ARTICLES`、`NEWS_TABS`、`NOTICE_IDS`、`POLICY_IDS`、`DISCIPLINE_IDS`、`NODES`、`SUB_URLS`）。日常增删改文章、公告、节点、订阅地址时，优先只改此文件。
- `scripts/verify.py`：提交前必跑的一键静态契约与语法检查脚本。

## 4. 严防 6 类常见 Bug
1. **ID / 锚点 / 文章 Key 契约同步**：
   - 修改导航 `href="#xxx"` 或区块 `id="xxx"` 时必须成对检查。
   - HTML 中的 `data-article-id="xxx"` 与 `site-data.js` 中 `NEWS_TABS`、`NOTICE_IDS`、`POLICY_IDS`、`DISCIPLINE_IDS` 引用的每个 ID，必须在 `ARTICLES` 中有完整定义（含 `category`、`org`、`serial`、`title`、`date`、`source`、`paragraphs`）。
   - 若某篇文章在首页首屏（头条、轮播、政策精选）也有静态摘要标题，改标题时须同时更新 `index.html` 对应摘要与 `site-data.js` 中的 `ARTICLES` 正文标题。
2. **CSS 防覆盖 `.container`**：
   - 严禁删除 `.container` 的 `padding: 0 16px;`。
   - 给同时带有 `class="container xxx-inner"` 的元素写样式时，严禁直接用单类 `.xxx-inner { padding: 10px 0; }` 把左右 `16px` 抹掉；必须加父级选择器并显式保留左右 `16px`（或只写 `padding-top` / `padding-bottom`）。
3. **相对路径与防缓存**：
   - 所有本地资源引用必须使用 `./assets/...` 相对路径，严禁使用 `/assets/...` 根路径。
   - 更新图片或 `assets/js/site-data.js` 后，同步递增 `index.html` 引用处的 `?v=YYYYMMDD` 版本号。
4. **Script 加载顺序**：
   - `<body>` 底部的 `<script src="./assets/js/site-data.js?v=..."></script>` 必须紧邻在内联 `<script>` 之前，且**严禁**添加 `defer`、`async` 或 `type="module"`。
5. **JS 空值保护**：
   - 新增事件绑定一律使用 `on(el, event, handler)` 或 `onById(id, event, handler)`，严禁写裸 `document.getElementById('...').addEventListener(...)`。

## 5. 每次改站提交前必跑流程
1. 运行 `python3 scripts/verify.py --stage 5`（或无参数默认模式，阶段 5 完成后须使用 `--stage 5`），必须看到 `VERIFY_OK`。
2. 运行 `git diff` 逐行核对：确认除了本次预期改动外，没有任何多余删改。
3. 小步提交，不要把多个无关改动混进同一个 commit。
