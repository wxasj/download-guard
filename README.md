# Download Guard

Windows download security prototype: browser extension + Native Messaging bridge + local C# agent + static risk analysis.

> **Status: development prototype, not production-ready.** Binaries are unsigned; the analyzer is not sandboxed; cloud rule sync is not implemented. Do not rely on it as your only line of defense.

这是根据 [系统设计说明书](docs/design/DownloadGuard_系统设计说明书_v1.0.pdf) 实现的 Windows 下载安全防护原型。

![风险提示卡片](docs/ui-preview.png)

核心链路已经可运行：

```
Chrome / Edge / Firefox 扩展
        │  Native Messaging（stdio，4 字节长度前缀 + JSON）
        ▼
DlGuard.NativeHost.exe  ── 固定扩展 ID + 一次性令牌 ──▶  DlGuard.Agent.exe
                                                          │
                                        ┌─────────────────┼──────────────────┐
                                        ▼                 ▼                  ▼
                                  规则/哈希库        WinForms 风险卡片     文件路径关联
                                  (JSON)            三选项 + 详情          (FileId/重命名)
                                        │
                                        ▼
                              PE / MSI / 脚本静态分析
                              Authenticode + SHA-256 + 规则评分
```

## 已实现功能

- **下载开始时介入**：扩展监听 `downloads.onCreated/onChanged/onCompleted/onErased`，在 t0 即上报；Agent 先做 URL/文件名/MIME 预检，文件出现后进行流式静态分析，完整后收尾 SHA-256、签名验证和终局判定。
- **Chrome / Edge / Firefox**：Chromium MV3 扩展（固定扩展 ID `phcpljiafjbkfmmmlkkhpnhoifdkeifa`）和 Firefox MV3 扩展，共用后台逻辑与 Native Host。
- **重点文件类型**：`.exe/.msi/.scr/.bat/.cmd/.ps1/.vbs/.js/.hta` 等；MSI 通过 Windows Installer 只读 API 查询 Property、CustomAction、Shortcut、ServiceInstall、Binary 等表。
- **多维检测**：
  - Authenticode（`WinVerifyTrust`，离线缓存验证；签名者证书提取）
  - 完整文件 SHA-256 与本地已知 PUP 哈希库比对
  - PE 头/节/导入表/熵/overlay/嵌入 PE 检查
  - 脚本与安装器的静默安装、捆绑组件、自启动、广告模块、浏览器劫持、下载执行等静态特征
  - URL 黑名单、诱导关键词、HTTP/IP/MIME/双扩展名
  - 数据驱动 `rules.json`：硬规则 + 加权规则 + 族上限 + 可信签名抑制
- **四级判定**：安全 / 可疑 / 高风险 / 已知流氓软件；每条结论带 Top 3 理由和证据明细。
- **三选项原生提示**：系统托盘锚定的 WinForms 风险卡片，包含“查看详情 / 仍然保留 / 拦截并删除”，默认焦点在查看详情，不自动处置。
- **处理中心与详情**：历史记录、证据、签名、哈希、来源、打开文件夹、复制指纹。
- **安全删除**：只有原生卡片按钮能触发删除；校验 FileId、拒绝目录/重解析点，删除失败保持原文件并显示原因。
- **离线数据**：`config/rules.json`、`hashes.json`、`urls.json`；`DlGuard.Cli.exe update <dir>` 可导入离线更新包到 `%LocalAppData%\DownloadGuard\data\config`，Agent 重启后加载。
- **自身干净**：无广告、无捆绑、无浏览器主页修改；安装脚本只写本产品注册表键。
- **测试**：CLI 检测回归、Native Host ↔ Agent IPC、MSI 解析、签名 PE、FileId 删除安全测试；UI 可通过 `--render-ui` 生成预览图。

## 目录

| 路径 | 说明 |
|---|---|
| `src/Core/` | 模型、JSON、签名验证、PE/MSI/脚本分析、规则引擎 |
| `src/Agent/` | Agent、命名管道兼容/回环主传输、下载记录、路径关联、风险卡片/详情/历史 |
| `src/NativeHost/` | 浏览器 Native Messaging 桥接 |
| `src/Cli/` | 分析/哈希/信息/离线更新 CLI |
| `extension/chromium/` | Chrome/Edge MV3 扩展（含固定 key） |
| `extension/firefox/` | Firefox MV3 扩展 |
| `native-host/` | Native Host 清单模板 |
| `config/` | 规则、哈希库、URL 指标 |
| `tests/` | 测试夹具、CLI/IPC/删除测试 |
| `demo/` | 本地演示下载页与 HTTP 服务 |
| `dist/` | `build.ps1` 生成的可运行目录 |

## 构建

要求：Windows 10/11，.NET Framework 4.8（Windows 自带），无需安装 .NET SDK。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

产物：

- `dist\DlGuard.Agent.exe`
- `dist\DlGuard.NativeHost.exe`
- `dist\DlGuard.Cli.exe`
- `dist\extension\chromium\`
- `dist\extension\firefox\`
- `dist\config\`

## 安装与加载扩展

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

安装器会：

1. 把 `dist` 复制到 `%LocalAppData%\DownloadGuard\app`；
2. 写入 HKCU 下 Chrome/Edge/Firefox 的 Native Host 注册项；
3. 生成带当前绝对路径和固定扩展 ID 的 Native Host 清单；
4. 启动 Agent（`-NoStart` 可跳过）。

然后手动加载扩展：

- **Chrome**：`chrome://extensions` → 开发者模式 → 加载已解压的扩展程序 → `%LocalAppData%\DownloadGuard\app\extension\chromium`
- **Edge**：`edge://extensions` → 开发人员模式 → 加载解压缩的扩展 → 同一目录
- **Firefox**：`about:debugging#/runtime/this-firefox` → 临时载入附加组件 → `...\extension\firefox\manifest.json`

Chrome/Edge 的扩展 ID 已通过 manifest `key` 固定为 `phcpljiafjbkfmmmlkkhpnhoifdkeifa`；Native Host 清单只允许这个来源。如果扩展 ID 不一致，Native Messaging 会被浏览器拒绝。

## 运行演示

1. 启动本地演示下载页：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\demo\serve.ps1
```

2. 浏览器打开 `http://127.0.0.1:8765/`，分别下载三个 fixture：
   - `high-risk-demo.cmd` → 预期“高风险”
   - `known-pup-demo.cmd` → 预期“已知流氓软件”
   - `benign-demo.cmd` → 预期“可疑”（脚本无签名）

3. 风险卡片出现在系统通知区域（右下角）。点击“查看详情”查看证据；点击“拦截并删除”后才会请求浏览器取消并校验 FileId 后删除。

> fixture 是**无害的文本脚本**，其中包含用于检测的静态特征字符串；不会安装或修改任何东西。不要把它当作真实恶意样本。`config/hashes.json` 中的 `PUP.Demo.Bundle` 条目也只是本地测试夹具；生产发布前应移除该演示条目。

## 命令行测试

```powershell
# 分析一个文件
.\dist\DlGuard.Cli.exe analyze .\tests\fixtures\high-risk-demo.cmd --json

# 查看特征库版本与当前配置目录
.\dist\DlGuard.Cli.exe info

# 完整回归（CLI + IPC）
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\test.ps1

# 删除安全测试（单独编译运行）
# 参见 tests\delete_smoke.cs；已验证安全删除与 FileId 不匹配拒绝。
```

测试结果示例：

```
PASS  high-risk behavior -> high (75)
PASS  known PUP hash -> known_pup (100)
PASS  unsigned benign script -> suspicious (20)
PASS  URL campaign hard rule -> high (20)
PASS  signed Edge binary -> safe (0)
PASS  MSI parser -> safe (0)
IPC OK: ... high
```

本机安装验证（Windows 11 / Edge 158）：

- 已从安装目录加载扩展，Native Host 完成认证并连接到 Agent。
- 真实下载 `high-risk-demo.exe` 触发 `high/100` 判定，原生风险卡片显示。
- 删除操作产生 `decision.delete.request` / `decision.delete.done` 审计记录；未点击卡片时不会自动处置。
- 测试结束后已关闭隔离测试浏览器和本地演示服务。

## 常见问题

### 扩展详情页显示“服务进程（不活动）”

这是 Manifest V3 的正常行为：Service Worker 空闲时会被浏览器挂起，收到 `downloads` 事件时自动唤醒，不是故障，也不需要手动启动。只要扩展没有红色错误，扩展弹窗显示“本地服务已连接”，下载时 Agent 能收到事件即可。

### 加载扩展后仍收不到下载

1. 确认扩展 ID 为 `phcpljiafjbkfmmmlkkhpnhoifdkeifa`。
2. 确认桌面 Agent 正在托盘运行；Native Messaging 注册指向
   `<安装目录>\native-host\com.downloadguard.host.chromium.json`。
3. 打开扩展弹窗点“重新连接”，或重启浏览器。
4. 先用普通 `.zip` 下载验证事件；高风险 `.exe` 可能先被 Edge SmartScreen 拦截，导致浏览器不产生正常的完成事件。
5. 查看 `%LocalAppData%\DownloadGuard\logs\agent.log` 是否出现 `download.created`。

## 关键安全边界

- **不自动处置**：代码中没有自动取消/删除路径；删除只在 `DownloadManager.DeleteAsync` 中被原生卡片调用，且需要 FileId 校验。
- **扩展不接触文件**：扩展只发送 `downloads` API 元数据，不读取文件、不注入下载页面、不申请 `<all_urls>`/`webRequest`/`cookies`/`history`。
- **原生提示**：浏览器原生下载气泡不可注入，所以主提示是 Agent 的系统托盘卡片；扩展徽标/弹窗是次级入口。
- **IPC 认证**：Native Host → Agent 使用固定扩展 ID 清单 + 每用户随机令牌。原型以仅绑定 `127.0.0.1` 的带令牌 TCP 为主传输路径（不是 HTTP，不监听外网），以规避命名管道在部分桌面/受限环境中的阻塞；命名管道保留为兼容路径。生产版本应优先使用带严格 ACL 的命名管道，并做独立安全审查。
- **签名验证**：PE/MSI 使用 Windows Authenticode；离线时只使用本地证书缓存。当前原型**不识别仅通过 catalog 签名的系统文件**（如部分 Windows 系统 exe 可能显示未签名），下载的第三方安装包通常为内嵌 Authenticode。
- **分析隔离**：原型在 Agent 进程内进行只读解析（带大小/超时上限），尚未实现设计文档中的独立 AppContainer 沙箱进程；解析器不执行样本、不联网。生产版应拆出受限工作进程。
- **应用签名**：本原型二进制**未签名**，仅用于开发测试；生产发布必须使用 EV 代码签名证书 + RFC 3161 时间戳，并对安装器、Agent、Native Host、Analyzer、Updater 全部签名。启用签名后还需通过 SmartScreen 信誉积累。
- **云端同步**：当前已实现离线配置导入；`config/update.json` 未启用，云端签名清单同步是后续工作，不能把未接入的接口当作已完成能力。
- **无内核驱动**：不承诺阻止所有执行路径；用户可能在看到卡片前运行已落地文件。产品设计明确不静默拦截。
- **Firefox**：临时加载的扩展在重启后需要重新加载；长期分发需 AMO 签名或企业分发。
- **Windows 10**：系统已结束常规支持；优先在 Windows 11 上验收。

## 生产化 TODO

1. 给 Agent/NativeHost/分析器/安装器做 EV 代码签名和时间戳；做 MSIX/WiX 安装器。
2. 将文件解析拆到独立 AppContainer/低权限 Job Object 工作进程，传递只读句柄，禁用网络。
3. 接入云端签名清单（Ed25519/RSA）与防回滚状态；规则库/哈希库灰度与回滚。
4. 浏览器商店上架与固定 ID 审核；Firefox AMO 签名。
5. 路径关联增强：目录监听 + 浏览器 PID + 文件大小/时间相关性 + FileId 重命名跟踪。
6. 企业策略、自动更新、崩溃报告、遥测（默认关闭）与误报申诉后台。
7. 更多真实安装器语料、fuzz 测试、误报率基准和删除竞态测试。

## 相关文档

- [系统设计说明书 PDF](docs/design/DownloadGuard_系统设计说明书_v1.0.pdf)
- [风险判定流程图](docs/design/assets/risk-flow.png)
- [总体架构图](docs/design/assets/architecture.png)
- [交互时序图](docs/design/assets/sequence.png)
- [界面设计图](docs/design/assets/ui-prompt.png)

## 贡献与安全

- 提交代码前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)。
- 安全问题请通过 [SECURITY.md](SECURITY.md) 中的私密渠道报告，不要先公开细节。

## 许可证

代码与文档以 [MIT License](LICENSE) 发布，版权归 **Download Guard contributors** 所有。
项目按“现状”提供，不附带任何担保；这是一个开发原型，不是生产级安全产品。
