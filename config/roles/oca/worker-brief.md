# 子代理通用项目速查卡（派 `task` 时必附）

- **工作树铁律**：所有读写与命令必须闭合在当前派发工作树内，禁止跨目录修改其他 worktree 或工作区外路径。
- **Anchor Vault 硬红线**：严禁引入任何外连依赖（`reqwest`/`fetch`/CDN）、严禁引入 SQLite、严禁 `localStorage` 存业务数据、严禁侧边栏/居中弹窗/空表单/顶栏超 5 控件。
- **Windows UTF-8 铁律**：运行 Python 测试或门禁脚本必须显式使用 `python -X utf8`。
- **首轮必载技能**：动手读改代码前，调用 `skill` 加载允许列表中最匹配的技能（如 `anti-pathology-execution-guard` / `ponytail` / `ux-ui-design-spec` / `code-verify`）。
- **反造假与熔断**：禁止吞异常空成功或用假 Mock 冒充联调；同一根因连修 2 次未过立即停手回退并报「我以为 / 实际是 / 差在哪」。
