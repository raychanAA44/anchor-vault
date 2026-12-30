<!-- ARCHIVE_NOTICE_20261229 -->
> **已归档历史交接包说明（非现行 · 2026-12-29）**：本文件为早期 `v0.7`（`master @ 5ab3df8`）前端 UX 重构交接说明，所引用之 `docs/01_VISUAL_AND_UX_SPEC_V07.md` 已退役，**严禁作为现行开发依据**。当前权威入口请查阅 [AGENTS.md](AGENTS.md)、[src/AGENTS.md](src/AGENTS.md) 与 `D:\Obsidian\程序开发\moneymoney\00-AnchorVault现行真源\SPEC.md`（`v7.7`）。

# Anchor Vault · 前端 UX 重构打包（交付 Gemini 重塑界面与交互）

## 一、包内结构（零 node_modules / 零二进制 / 零敏感数据）
- `src/`：当前 Svelte 5 (Runes) + TypeScript + Tailwind v4 前端完整源码（基线 `master @ 5ab3df8`）
  - `src/lib/components/`：所有视图、顶栏、底栏、抽屉与弹窗（**UX 可大胆重写区**）
  - `src/app.css`：全局主题变量（深渊墨金 Dark / 宣纸亮色 Light）与字体/缩放断点
  - `src/lib/i18n.ts` & `src/lib/i18nVisual.ts`：中英双语字典
  - `src/lib/stores/vaultStore.svelte.ts` & `src/lib/types.ts`：**后端 Tauri IPC 契约层（请保持函数签名与 DTO 字段名不变，便于拿回本地一键接线）**
  - `src/lib/stores/appState.svelte.ts` & `navigationStore.svelte.ts`：全局 UI 状态与抽屉互斥栈
- `docs/01_VISUAL_AND_UX_SPEC_V07.md`：v0.7 视觉、字体、矢量图标、命名与开机/锁屏仪式总规范（SSOT）
- `docs/02_REBUILD_PLAN_V07.md`：v0.7 全量改造清单与 Phase 0–4 分阶段路线
- `schemas/ch02/`：Rust SQLCipher 后端不可变数据契约
- `AGENTS.md`：项目红线（零外连、零渐变、零 Emoji、0 明文存储）
- `ux_reference_v4.4/`：原版视觉参照骨架（`mm4.4..html` / `注册区.html` / `邮件区.html`）

## 二、拿回本地无痛接线的 4 条契约铁律
1. **保持 `src/lib/types.ts` 与 `src/lib/stores/vaultStore.svelte.ts` 导出签名不变**：所有页面组件只需调用 store 暴露的现有函数，不要改写底层 IPC 命令名或 CH-02 字段结构。
2. **严禁外连与明文存储**：不得在 `src/` 中引入 `fetch` / `XHR` / `WebSocket` / 外部 CDN 字体脚本 / `localStorage` 存业务数据。
3. **技术栈锁死**：Svelte 5 Runes（`$state` / `$derived` / `$effect`，禁 Svelte 4 `$:`）+ TypeScript strict + Tailwind v4 + `1.5px` 线性 SVG 矢量图标。
4. **近期必须根治的 7 项 UX 痛点**：
   - 启动/锁屏为「小窗（~480×560）+ 真开机徽标流光动画 + 紧贴解锁框的无背景矢量代码流 → 解锁丝滑展开大窗」；
   - 资产库详情头不重复堆砌标题/类型/地区/分组，中栏列表状态点垂直齐平，「更多」菜单不堆积不遮挡；
   - 设置「常规」不重复堆放顶栏/底栏已有开关；快照列表去掉后台文件名/版本号/密文块废话；
   - 导入向导收敛为极简 2 步（选文件自动识别 → 一键确认导入，隐藏高级映射）；
   - 注册台支持左拖右生成、复刻已有账号、明文密码眼睛、去掉反常识注册回执占位；
   - 总览卡包居中去下方黑洞、真实贝塞尔弦流；关联图谱加快速关联检索与侧滑明细；
   - 邮箱接入抽屉改 3×2 紧凑图标选卡；底栏数字助手默认收起并随页联动。
