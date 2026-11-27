# KNOWLEDGE_GUIDE · Obsidian 知识库四阶协同指引

> 原则：每次任务仅按需抽读 1–3 篇相关锚点（单次读取 `≤ 150` 行），优先通过 `obsidian-kb` MCP 检索，严禁整库盲扫。
> **专项调研代理**：通过 `opencode` CLI `oc/hy4-flash-free#high`（`role_launcher.py launch --role researcher`）执行。

1. **方案前必查**：调用 `kb_search` 定向检索 `程序开发`（含 `D:\Obsidian\程序开发\moneymoney\` 项目知识区）/ `设计库` / `产品经理`。
2. **排障深读**：命中路径后调 `kb_read` 分段精读，提取适用边界与版本差异。
3. **新坑与文档同步**：新环境踩坑先写入工作区 `MEMORY.md`；工作区核心文档更新后执行 `python -X utf8 scripts/sync_to_kb.py` 增量写入 `D:\Obsidian\程序开发\moneymoney\`。
4. **向量索引刷新**：落盘后调用 `obsidian-kb` MCP `kb_sync(lib="程序开发")` 刷新检索索引。
