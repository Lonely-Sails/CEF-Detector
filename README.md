# CEF Detector

跨平台 CEF 应用检测工具。扫描系统安装目录，快速识别基于 Chromium Embedded Framework（包括 Electron、Mini Electron、Mini Blink 等）的应用程序，并统计磁盘占用。

---

## 功能

- **多引擎识别** — 检测 libcef、Electron Framework、Mini Electron、Mini Blink 等所有主流 CEF 变体
- **真实应用名** — 自动关联 `.app` / 根目录，显示用户友好的应用名称而非框架路径
- **应用图标** — macOS 上自动提取 `.app` 包内的 `.icns` 图标并展示（[lib.rs:401](src-tauri/src/lib.rs#L401)）
- **磁盘占用统计** — 递归计算每个应用的完整目录大小
- **跨平台** — macOS / Windows / Linux 三端支持

## 工作原理

### 扫描策略

遍历常见安装目录（macOS: `/Applications`、Windows: `Program Files`、Linux: `/opt`），通过 `walkdir` 递归扫描，最大深度 12 层。

- [should_visit](src-tauri/src/lib.rs#L332) 控制目录剪枝：深度 ≤ 2 全量通入，更深路径按关键词（cef、electron、framework 等）判断，避免扫描无关目录
- [detect_cef_candidate](src-tauri/src/lib.rs#L146) 逐文件检测，4 种检测途径：

| 途径 | 描述 |
| - | - |
| 固定文件名 | `libcef.*`、`icudtl.dat`、`cef.pak` 等 CEF 特征文件 |
| 缩放包 | `*_100_*.pak`、`*_200_*.pak` 等 Chromium 资源包 |
| 内容签名 | 读取文件头 512KB 匹配 `Chromium Embedded Framework`、`libcef` 等字节特征 |
| 目录名 | 识别 `Electron Framework.framework`、`QQNT.framework` 等框架目录 |

### 应用归并

[app_root](src-tauri/src/lib.rs#L281) 负责从检测到的特征文件/目录向上追溯找到真实应用根：

```
Electron Framework.framework/Resources/cef.pak
  → 跳过 Resources
  → 跳过 Electron Framework.framework (.framework)
  → 跳过 Frameworks
  → 跳过 Contents
```

支持 macOS Framework 标准 `Versions/A` / `Versions/Current` 路径结构。

### 图标提取（macOS）

[get_app_icon](src-tauri/src/lib.rs#L401) 读取 `.app/Contents/Resources/*.icns`，解析 icns 容器格式提取最大内嵌 PNG，Base64 编码后返回前端。无额外依赖。

## 支持检测的软件

- **Electron 应用** — VS Code、Slack、Discord、Notion、Obsidian、Figma、Spotify 等
- **腾讯系** — QQ (NT)、WeChat、DingTalk
- **其他** — 所有使用 CEF / Mini Electron / Mini Blink 的应用

## 构建

```bash
# 安装依赖
pnpm install

# 开发模式运行
pnpm run tauri dev

# 生产构建
pnpm run tauri build
```

要求：[Rust](https://rustup.rs/)、[Node.js](https://nodejs.org/)

## 技术栈

| 层 | 技术 |
| - | - |
| 桌面框架 | [Tauri 2](https://v2.tauri.app/) |
| 后端 | Rust |
| 前端 | Vanilla JS + CSS |
| 文件扫描 | [walkdir](https://crates.io/crates/walkdir) |
