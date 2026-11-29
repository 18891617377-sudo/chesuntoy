# CHESUN Uninstaller · 深度卸载与内核驱动清理

> **官方来源与校验（先读这一条）**
> 只信任两种来源：**① 本项目的 GitHub 仓库 Releases**（`https://github.com/18891617377-sudo/chesuntoy/releases`）；**② 由我本人 QQ 亲自发送的文件**。
> 其他任何网盘、群文件、第三方站点、转载包、所谓“加速下载”都不要运行——即使文件名一样也可能是被替换/捆绑的版本。
> 下载后请先核对下方 **SHA256**（或发行版里的 `SHA256SUMS.txt`）；哈希不一致就立即删除，不要运行。

Windows 8 Modern UI（Metro 磁贴）风格的深度卸载工具。核心是两件事：把普通软件的**全量残留**清干净，同时只移除**明确归属于目标软件**的内核驱动，系统原生 / WHQL / 其他软件驱动一律锁定。

> **主动防御与安全声明（重要）**
> 本程序不是杀毒软件，也不是恶意软件；**不联网、不上传、程序自身不注册常驻服务/驱动/计划任务、不开机自启、不常驻后台**（仅在卸载时可能创建临时 SYSTEM 卸载任务，完成后删除）。主动防御只在用户执行“卸载/清理”的会话内启用，结束即停止；它会在删除期间冻结/终止/隔离攻击本程序的进程，并记录可审计日志。完整行为、代码位置、误报原因和能力边界见 [SECURITY.md](SECURITY.md)。
>
> **误伤风险（必读）**：主动防御只针对“持有本程序危险句柄”的进程，但在删除期间，安全软件、任务管理器、同步/更新器也可能因短暂持有句柄被冻结或终止；攻击者 exe 会进入隔离区。残留/驱动清理和 WDAC 拉黑也存在误删、误隔离、误拦风险。程序会先备份并保留日志；**这些声明不降低清理强度，高危提示只做告知，不改变实际卸载/删除能力**。详见 SECURITY.md 的“误伤声明”。

- 语言 / 技术栈：C#（.NET Framework 4.8）+ WinForms 自绘 Metro 控件，无第三方依赖
- 编译产物：`CHESUNUninstaller.exe`（单文件）
- 编译状态：**通过，0 错误 0 警告**
- 真机运行状态：已在 LightWin11 虚拟机和云端沙箱测试；宿主仍可能因 WDAC 策略拦截未签名 exe（详见第 5 节）
- **v1.6.0 新增**：全局持久化扫描（启动项/服务/驱动/计划任务/右键菜单/文件关联/输入法/浏览器扩展）、可编辑 PUP 规则库、普通静默卸载以 SYSTEM 运行、暴力清除模式（警告 + 预览 + 二次确认 + 还原点/备份）
- **v1.7.0 新增**：独立「流氓清理」页（已知名单 → 卸载 + 深度回扫，强度介于普通卸载与暴力清除之间）；Geek/IObit 风格卸载后二次扫描、孤立卸载项、`Program Files` 同目录残留、`App Paths` / 幽灵 `Uninstall` 反查；接入 SoftCNKiller `folder.txt` 外置名单（现合并为 1146 个目录关键词）与 `name.txt / publisher.txt` 兼容目录；签名关键词改用 Malware-Patch MIT 证书库。
- **v1.8.0 新增**：启动项管理（全量 Run/服务/驱动/计划任务，系统驱动也列出）、右键菜单管理（备份后移除 Shell 扩展/动词）、磁盘图标管理（恢复 `DriveIcons\<盘符>` 默认）、卸载后询问「永久 WDAC 拉黑」、独立 `CHESUN-WdacRecovery.exe` 与 WinPE 离线脚本；卸载占用自动结束占用进程 + TrustedInstaller 改名解绑；签名名单改用 MIT 许可的 Malware-Patch 证书库（不再内置 SoftCNKiller 的 `sign.txt`）。
- **v1.8.1 新增**：删除期间主动防御（仅卸载/清理会话内启用，结束即停止）；检测持有本进程危险句柄的进程，先冻结再终止并隔离 exe；删除目标被占用时先冻结占用进程；隐藏 `--shield` 守护进程在主程序被强杀时重新拉起；程序目录影子副本检测删改后恢复。

---

## 1. 功能实现

### 1.1 普通软件超净卸载

- 软件清单来自三处 `Uninstall` 注册表位置（HKLM 64 位 / HKLM WOW6432Node / HKCU），过滤 `SystemComponent=1`、补丁与子项。
- 深度扫描并清理：
  - 安装目录内全部文件与子目录（超过上限会截断并提示）
  - `%AppData%` / `%LocalAppData%` / `%ProgramData%` / 用户目录 / 文档 下的同名目录
  - 注册表：软件主键、卸载信息键、`Run`/`RunOnce`、`Services`、`Environment`、`SharedDLLs`、`App Paths`
  - 环境变量只移除指向安装目录的**片段**（例如从 PATH 中删掉该目录），不会清空整条变量
  - 计划任务（读取 `C:\Windows\System32\Tasks` 的 XML，命中则 `schtasks /delete`）
  - 桌面 / 公共桌面 / 开始菜单 / 快速启动中的快捷方式（解析 `.lnk` 目标路径）
  - COM 组件与右键菜单扩展（`CLSID` / `shellex\ContextMenuHandlers` 的 `InprocServer32` 路径匹配）
- 强制终止：WMI `Win32_Process` 枚举（含隐藏会话进程），按安装路径 / 主程序路径 / 命令行匹配，含递归子进程树。
- 占用文件：`MoveFileEx(MOVEFILE_DELAY_UNTIL_REBOOT)` 登记重启删除，目录则逐个登记剩余文件。

### 1.2 流氓软件全局持久化扫描

- 保留「持久化扫描」页，覆盖
  - `HKCU/HKLM` 的 `Run / RunOnce / RunServices / Policies\Explorer\Run`（含 WOW6432Node）
  - 用户启动文件夹 / 公共启动文件夹的 `.lnk`（解析目标路径）
  - 非 Microsoft 的用户态服务（Type=16/32）与无签名/签名无效的驱动
  - `C:\Windows\System32\Tasks` 计划任务 XML 的 `Exec/Command/Arguments`
  - `ContextMenuHandlers`、`Shell` 动词、`OpenWithProgids` 文件关联
  - `IME` 输入法注册项、Chrome/Edge/Brave 扩展注册表
  - 可疑进程与 Uninstall 卸载项（含 Geek/IObit 风格“卸载器缺失”的孤立项）
- 新增「流氓清理」页：从已安装软件中筛出命中已知 PUP 名单的项，执行“官方卸载器（若存在）→ 深度残留回扫 → SoftCNKiller folder 标签目录清理”；不进入暴力模式的同目录未签名 PE 扩展。
- 判定：`sign.txt` 风格的「签名主体 / 安装目录 / 显示名 / 发布者」关键词库 +
  「无签名 / 签名无效 / 用户可写目录 / 持久化自启动」组合评分；规则在
  `%LOCALAPPDATA%\CHESUN Uninstaller\pup-blacklist.txt`，可自行增删。
- 外置名单：程序目录 `blacklists\folder.txt` 现为 1146 条目录关键词（合并官方 `folder.txt` 与社区标签）；`sign.txt` 使用 MIT 许可的 Malware-Patch 证书主题（当前 157 条）；
  用户也可把 `sign.txt` / `folder.txt` / `name.txt` / `publisher.txt` 放入
  `%LOCALAPPDATA%\CHESUN Uninstaller\Blacklists`，下一轮扫描自动合并。
- 名单来源：目录/软件名关键词来自 SoftCnKiller 公开名单（`https://gitee.com/softcnkiller/data`，目录清单镜像见
  `https://www.landiannews.com/download/96213.html`）；签名关键词来自 Malware-Patch（MIT）。SoftCNKiller 官方仓库没有 LICENSE，
  因此不内置其 `sign.txt`，只保留事实性目录/软件名关键词。
- UI 按类别 Chip 展示，支持搜索、单条清理、批量高危清理；软件页也会给已知 PUP 标「疑似流氓」，孤立项标「孤立项」。

### 1.3 普通卸载也以 SYSTEM 运行

- 静默卸载（`QuietUninstallString` / `msiexec /qn`）统一通过临时计划任务 `/ru SYSTEM` 执行，
  避免当前管理员令牌卸载后 SYSTEM 仍能访问残留。
- 交互式卸载没有可靠静默参数，仍以当前管理员会话运行，保证用户能看到卸载界面；
  卸载后的文件/服务/注册表清理由 SYSTEM / TrustedInstaller 分级兜底。
- 失败回退：SYSTEM 任务未完成时回退管理员令牌执行，不把“未执行”伪装成成功。

### 1.4 暴力清除模式（严重流氓软件专用）

- 入口：首页「流氓清理」→「持久化扫描」页 →「暴力清除模式」；必须经过**警告页 + 计划预览 + 两次确认**才执行。
- 警告明确写出：可能误删重要软件组件、造成系统功能缺失；执行前创建还原点，小文件复制到备份目录，
  建议用户另行备份重要资料。
- 白名单：Microsoft / Windows Publisher / Google / Mozilla / Apple / Adobe / NVIDIA / AMD / Intel /
  Realtek / Valve / Oracle / JetBrains / GitHub / Discord 等可信签名；Windows 系统目录、系统关键服务、
  `SafetyGuard` 保护路径、用户 `whitelist.txt` 永不进入计划。
- 目标：扫描命中的无签名 / 签名无效 / 已知 PUP 的 `EXE/DLL/SYS/OCX`，以及同名或相似文件夹；
  同一用户可写目录下的未签名 PE 可扩展；不遍历整盘、不按盘符全删。
- 注册表流向：扫描 Uninstall、Services、Run、App Paths、CLSID/Shell 等常见位置，删除指向计划路径的值/键；
  删除走 `Reg` → TrustedInstaller 令牌 → SYSTEM `reg delete` 分级回退。
- 文件删除：管理员接管 → TrustedInstaller 令牌 → SYSTEM `takeown/icacls/del` → 登记重启删除；
  受保护路径/关键服务始终跳过。
- 报告：`%LOCALAPPDATA%\CHESUN Uninstaller\Reports\brutal-*.txt`，记录成功/失败/跳过原因。

### 1.5 内核驱动精准清理（核心约束）

- 枚举 `HKLM\SYSTEM\CurrentControlSet\Services` 中 `Type=1/2` 的驱动，解析 `ImagePath`（含 `\SystemRoot\`、`\??\`、相对路径），用 WMI `Win32_SystemDriver` 取运行状态。
- 签名：`WinVerifyTrust` 校验嵌入签名 + 提取签署者 CN；区分 `valid / unsigned / invalid / missing`。
- **四维归属打分（0–100）**
  | 维度 | 分值 |
  |---|---|
  | 驱动文件位于 `InstallLocation` 内 | +55 |
  | 位于主程序目录 | +40 |
  | 服务名 / 描述包含软件名 | +18 |
  | 签名主体与发布者一致 | +20 |
  | 服务 `Parameters` 引用安装目录 | +15 |
  | 服务名包含软件名 | +8 |
- 只有 **归属 ≥ 45 且未被保护** 的驱动才进入可删除列表；30–44 只展示为「疑似」。
- **安全红线（硬编码，优先于一切）**
  - Windows 目录下的驱动默认受保护；但 `unsigned` / `invalid` / `missing` 的可疑驱动经“可疑驱动”显式确认后可清理（仍不会碰关键服务名、Microsoft 签名、非可疑 Boot/System 级、用户白名单）
  - 关键系统驱动服务名清单（disk / ntfs / tcpip / fltmgr / volsnap / wdf01000 …）
  - Microsoft 签名、Boot/System 级驱动、用户白名单
  - 安装目录过于宽泛（盘符根、`Program Files`、`Windows`、用户目录）时，直接跳过文件扫描与「服务程序位于安装目录」判定
  - 厂商公共根（`Microsoft` / `Google` / `Adobe` / `Intel` / `NVIDIA` / `Valve` …）的注册表键与数据目录**只允许向下一层匹配具体产品**，永不会整根删除
- 删除前：备份 `.sys` 文件与 `Services` 注册表项 → 禁用启动（`Start=4`）→ 多轮 `sc stop` → `sc delete` → 删文件（占用则 SYSTEM 计划任务接管 → 仍失败登记重启删除）→ `pnputil` 清 DriverStore 驱动包。
- 二次确认：确认清单 → 「永久删除」第二次确认才真正执行。

### 1.6 反 Rootkit / 反 Bootkit

- **Rootkit 启发式扫描**：服务存在但驱动文件缺失、无签名/签名无效且不在可信目录、`Start=4` 却仍在运行（隐藏服务）、文件位于 Temp / Downloads / AppData、非 Microsoft 签名的 Boot/System 级驱动；输出高危 / 可疑分级清单。
- **签名校验含目录签名**：除 `WinVerifyTrust(WTD_CHOICE_FILE)` 外，新增 `CryptCATAdmin*` 查询 catalog（cat）签名。Windows 自带驱动大量是目录签名，只查嵌入签名会误判为 unsigned；无权限查 cat 时状态为 `unknown`，不误报。
- **已加载内核模块枚举**：`NtQuerySystemInformation(SystemModuleInformation)` 取全部已加载内核模块（含完整路径），与 `Services` 注册表比对；已加载但无服务注册、且签名不可信或位于 Windows 目录外的模块单独标记，用于发现删了服务键但仍在内存里的隐藏驱动。无服务注册的隐藏模块也可以直接进入“可疑驱动”清理。
- **独立反 Rootkit 驱动（可选）**：`driver\chesunark.c` 是一个独立签名的内核驱动，只调用 `ZwUnloadDriver` / `ZwDeleteKey` / `ZwDeleteFile`；设备对象用 `IoCreateDeviceSecure` 限制为 SYSTEM/Administrators 可打开。安装后，程序优先通过它热卸载有 `DriverUnload` 的 rootkit 驱动；没有 `DriverUnload` 的驱动仍转“禁用服务 + 重启删除”。
- **TrustedInstaller 令牌兜底**：文件/目录在 `takeown` + `icacls` 后仍被拒绝时，复制正在运行的 `TrustedInstaller.exe` 令牌并冒充删除；不“凭空铸造”SYSTEM，只对非保护路径生效。
- **Bootkit 扫描**：读取 Secure Boot 状态，解析 `bcdedit /enum all` 中的非标准 `.efi` 加载路径（带启动项 GUID；中英文 BCD 字段都解析）；`mountvol S: /S` 挂载 ESP 后遍历整块 ESP 的 `.efi/.exe/.dll`，逐个校验签名，非 Microsoft 签名项标红，并统计非标准路径项，`finally` 卸载 ESP。
- **WinPE 离线清理包**：一键生成 `clean-driver.cmd` + `clean-efi.cmd` +（有非标准 BCD 项时）`clean-bcd.cmd` + `README.txt`。离线挂载 SYSTEM 注册表 → 备份 → 禁用并删除服务键 → 删除 `System32\drivers\*.sys` → 删除 DriverStore 包；`clean-efi.cmd D:\` 先备份再删除可疑引导组件；BCD 部分先 `/export` 备份，再按 GUID 删除非标准启动项，并提示用 `bcdboot` 修复引导。无服务名的隐藏模块不会误删整个 `Services` 键。在 WinPE / 微 PE 下原系统内核不运行，可彻底绕过运行中驱动无法卸载的限制。
- **WDAC 按哈希拉黑**：调用系统自带 ConfigCI（`New-CIPolicyRule -Level Hash -DriverFilePath ... -Deny`），以 `AllowAll.xml` 为底合并，生成 `policy.cip` + `deploy-wdac.cmd`。部署后该驱动文件哈希被内核拒绝加载，重启即失效；脚本不自动部署，避免误拦导致无法启动。

### 1.7 一键全流程

`终止进程 → 卸载主程序（QuietUninstallString / msiexec /qn）→ 深度扫描 → 匹配驱动 → 备份 → 删除 → 报告`，全程日志实时显示在覆盖层。

### 1.8 安全保障

- 卸载前调用 WMI `SystemRestore.CreateRestorePoint`（系统保护未开启时告警并继续）
- 删除前备份：文件复制 + `reg export`，默认保留 7 天，可在「还原点管理」页一键恢复
- 备份上限：单文件 256 MB、单次 2 GB，超出则记录「跳过备份」并继续
- 待重启删除项统计（`PendingFileRenameOperations`）
- **缓存不登记重启删除**：Edge / WebView2 这类系统组件的缓存清理用 `BestEffort`，删不掉就跳过，不写 `PendingFileRenameOperations`，避免再次产生 900+ 待重启项
- **TrustedInstaller 删除兜底**：`takeown` + `icacls` 仍失败时，尝试复制正在运行的 `TrustedInstaller.exe` 令牌并冒充删除；不碰 `SafetyGuard` 保护路径
- 白名单：`%LOCALAPPDATA%\CHESUN Uninstaller\whitelist.txt` + 内置规则双层
- 清理报告：Metro 风格 HTML（概览磁贴、步骤日志、明细表）+ `.txt` 摘要供历史页读取

### 1.9 签名 / 测试签名助手

- 启动时用 `WinVerifyTrust` 检查自身 Authenticode 签名；未签名或证书链不可信时自动弹窗，不阻止继续使用。
- 弹窗说明四种路径：本机自签名副本、购买正式证书、WinPE/测试签名、Windows Sandbox。
- **生成签名工具包**：`make-test-sign.ps1`（自签名 + 导入当前用户受信任根/受信任发布者 + 签出 `CHESUNUninstaller-signed.exe` + verify）、`check-signature.ps1`、`run-signed.cmd`、`enable-testsigning.cmd`、`disable-testsigning.cmd`、`README.txt`。
- 脚本自动请求 UAC；缺 `signtool.exe` 时给出 Windows SDK 下载地址，不自动安装任何东西。
- 设置页可随时重开「代码签名 / 测试签名」，并可直接启用/关闭 `testsigning`（红色按钮、明确警告）。
- **独立反 Rootkit 驱动签名**：设置页新增「反 Rootkit 驱动签名」。点开后选择 `chesunark.sys`，生成 `DriverKits\<名字>_<时间>\`：
  - `make-test-sign-driver.ps1` 自动 UAC、建本机测试证书、导入 `LocalMachine\Root` / `TrustedPublisher`、`signtool sign` + `verify`；
  - `enable-testsigning.cmd` / `disable-testsigning.cmd` / `install-driver.cmd` / `uninstall-driver.cmd`；
  - `chesunark-unsigned.sys`、驱动源码（若发布包带 `driver\`）、`README.txt`。
  - 明确写明：这不是给 `CHESUNUninstaller.exe` 签名，是给独立的内核驱动签名；自签名只在本机测试有效。

**边界**：`testsigning` 只放宽内核驱动签名校验，不能让未签名的用户态 exe 绕过 WDAC / SmartScreen；自签名证书只在本机可信，不能用于公开发行版。

---

## 2. 界面

严格按提示词的 Metro 规范：纯色、无圆角、无渐变、无阴影、Segoe UI Light 标题、内容优先。

| 页面 | 内容 |
|---|---|
| 起始页 | 磁贴网格：310×310（软件卸载 / 驱动管理）、310×150（扫描历史 / 系统状态）、150×150（设置 / 还原点 / 白名单）；磁贴实时显示软件数、可疑驱动数 |
| 软件卸载 | 搜索栏 + 「一键深度扫描」方形按钮 + 长条磁贴列表（选中项强调色填充）+ 右侧滑入详情面板（基本信息 / 残留统计 / 关联驱动 / 一键卸载） |
| 驱动管理 | 全部 / 可疑无签名 / 可归属 三种筛选；行内色块标签（无签名红、受保护灰、归属百分比橙）；详情展示签名、路径、加载级别、状态、四维证据；顶部「反 Rootkit / Bootkit 扫描」，详情底部「卸载该驱动 / WDAC 拉黑 / 离线清理包」 |
| 扫描历史 | 报告归档，点击用默认浏览器打开 HTML |
| 系统状态 | 操作系统、权限、还原点状态、备份占用、待重启项 |
| 设置 | 还原点、备份、保留天数、深度扫描、卸载程序超时、文件数上限、代码签名 / 测试签名（点击切换） |
| 还原点管理 | 创建系统还原点 + 备份列表一键恢复 |
| 白名单 | 添加 / 移除自定义保护项 |

确认弹窗为全屏半透明覆盖层（先截取页面位图再压暗，保证背景内容可见），按钮横向排列。

---

## 3. 目录结构

```
MetroUninstaller/
├─ app.manifest                   # 兼容性 / DPI / asInvoker
├─ build.ps1                      # csc 一键编译
├─ CHESUNUninstaller.exe           # 已编译产物
├─ README.md
├─ SECURITY.md                     # 主动防御与安全声明（误报审计用）
├─ driver/
│  ├─ chesunark.c                 # 独立反 Rootkit 驱动源码
│  ├─ chesunark.inf               # INF
│  ├─ build-driver.ps1            # WDK 构建脚本
│  └─ README.md
└─ src/
   ├─ Program.cs                  # 入口、DPI、单实例、全局异常
   ├─ Theme.cs                    # Metro 色板、字体缓存、几何图标、DPI 缩放
   ├─ Core.cs                     # 路径、配置、日志、数据模型、提权
   ├─ Services/
   │  ├─ SoftwareInventory.cs     # 已安装软件清单
   │  ├─ ProcessTools.cs          # 关联进程与进程树终止
   │  ├─ ResidueScanner.cs        # 文件/注册表/服务/任务/快捷方式/COM 扫描
   │  ├─ SignatureVerifier.cs     # WinVerifyTrust + 目录签名 + 证书主体
   │  ├─ DriverInventory.cs       # 驱动枚举、四维归属、可删判定
   │  ├─ SafetyGuard.cs           # 系统保护、厂商根、白名单、安全目录判定
   │  ├─ BackupService.cs         # 备份清单/恢复/过期清理（含 RestorePointService 还原点）
   │  ├─ Executor.cs              # 外部命令、注册表操作、重启删除
   │  ├─ UninstallPipeline.cs     # 一键流程 / 驱动强制清理
   │  ├─ SystemRunner.cs          # SYSTEM 计划任务 / TrustedInstaller 令牌兜底删除
   │  ├─ KernelDriverClient.cs    # 与 chesunark.sys 的 IOCTL 通信
   │  ├─ AntiRootkit.cs           # Rootkit/Bootkit 扫描、WinPE 离线包、WDAC 策略
   │  ├─ SigningHelper.cs         # 签名检测、自签名工具包、驱动签名工具包、testsigning 开关
   │  ├─ ReportWriter.cs          # HTML 报告 + 历史摘要
   │  └─ HistoryStore.cs（同文件）
   └─ UI/
      ├─ MetroControls.cs         # MetroTile / MetroButton / MetroRow / MetroSearch / ScrollPanel / Overlay
      ├─ SidePanel.cs             # 右侧滑入详情面板
      ├─ MainForm.cs              # 顶栏、导航、启动时后台加载清单
      ├─ PagesSoftware.cs         # 软件卸载页
      ├─ PagesDriver.cs           # 驱动管理页
      └─ PagesMisc.cs             # 历史 / 状态 / 设置 / 还原点 / 白名单
```

---

## 4. 编译与运行

```powershell
# 编译（需要 Windows 自带的 .NET Framework 4.x，无需 VS / dotnet SDK）
pwsh -File .\build.ps1

# 运行
.\CHESUNUninstaller.exe
```

- 程序启动时检测权限，非管理员会自动弹 UAC 重新拉起（`runas`）；因此驱动清理与还原点按钮开箱即用。
- `app.manifest` 仍声明 `asInvoker`，提权由程序自身完成，兼容从沙盒 / 受限环境启动。
- 运行数据：`%LOCALAPPDATA%\CHESUN Uninstaller\`（`Backups` / `Reports` / `Logs` / `settings.ini` / `whitelist.txt`）。

---

## 5. 运行验证（Windows Sandbox）

宿主启用了 WDAC 企业策略，直接运行未签名 exe 会被「应用程序控制策略已阻止此文件」拦截（CodeIntegrity `3033`/`3077`，Policy ID `{e060f2f6-d742-4729-8cdb-c2…}`）。因此改为在 **Windows Sandbox** 内验证，宿主策略在沙盒内不生效。

```powershell
# 只读映射工程目录，登录后自动启动程序
WindowsSandbox.exe .\run-in-sandbox.wsb
```

沙盒内实测结果（截图见 `sandbox-shots\`）：

- 启动页：310×310 / 310×150 / 150×150 磁贴按 Metro 网格排列，软件数与可疑驱动数实时回填
- 软件卸载页（`software.png`）：读取到沙盒内 3 个卸载项（Microsoft Edge / Edge Update / WebView2），搜索栏、「一键深度扫描」、刷新、长条磁贴行、右侧滑入详情均正常；行内含图标、名称、发布者、版本、安装日期、路径、体积
- 驱动管理页（`driver.png`）：读取 394 个内核驱动，可疑 0、可清理 0；每行展示 `ImagePath`、加载级别、运行状态、`受保护` 色块与签名状态（Microsoft 签名 / 无签名）；筛选与「清理可归属驱动」按钮可用

实机验证中发现并修复的两个问题：

1. **首屏空白**——`MainForm` 只在 `OnResize` 排版，而构造函数先设窗口尺寸、后加控件，`_header`/`_content`/`_status` 停在默认 200×100。已抽出 `LayoutUi()`，构造函数末尾与 `OnShown` 各调用一次。
2. **中文标题显示方框**——`Segoe UI Light` 无 CJK 字形，`TextRenderer` 不回退。`Theme.Display()` 改用 `Microsoft YaHei UI Light`。

当前构建 SHA256（`CHESUNUninstaller.exe`，473088 B；发布包与单文件 exe 的完整哈希见 GitHub 发行版 `SHA256SUMS.txt`）：

```
764786AD179CDE6C92009A53D16A77D35C91E88DC0C30003F660A1128BB091F2
```

v1.5.1 构建（`build157`，244224 B）：

```
BCF889AA2C26917B81B7EE35B09E7D11A98ED89EB5E73A6A583359A8BEA5D31F
```

宿主直接运行仍需签名或 WDAC 补充策略放行；沙盒 / 虚拟机内无需放行。

---

## 6. 已知边界

- 不处理 MSIX / AppX 商店应用（只覆盖 Win32 卸载项）。
- WHQL 目录签名（catalog 签名）已在管理员进程下用 `CryptCATAdmin*` 查询；非管理员查询返回 Access Denied 时状态为 `unknown`，不会被误报成无签名。
- 卸载程序若是交互式 GUI 且无静默参数，会等待用户操作，默认 600 秒超时后强制结束并继续清理。
- 计划任务按 `Tasks` 目录中的相对名称调用 `schtasks /delete`，个别系统任务可能受权限限制。
- 系统还原点依赖「系统保护」开启与 VSS 服务可用；不可用时会在流程中告警并继续（仍保留文件/注册表备份）。
- Office 等共享型产品键被列为受保护根，不会整根删除，因此这类软件的残留清理偏保守。
- 驱动归属是启发式打分，阈值 45 分；不确定时宁可漏删，不可误删。
- **已映射进内核且没有 `DriverUnload` 的驱动，运行期无法安全 unlink**：工具走「禁用启动 + 删服务 + 删文件 + 重启删除」，重启后不再加载；要立即从内存移除只能进 WinPE 离线清理（本工具可生成脚本）。
- **独立驱动 `chesunark.sys` 只做文档化 API**：`ZwUnloadDriver` / `ZwDeleteKey` / `ZwDeleteFile`；不摘内核对象、不改 SSDT/回调、不绕 PatchGuard。它不能热卸载没有 `DriverUnload` 的 rootkit，也不能删 ESP 里的 bootkit。
- `TrustedInstaller` 令牌删除依赖系统里有一个可复制的 `TrustedInstaller.exe` 进程；若被策略阻止或进程无法启动，会退回 SYSTEM / 重启删除。非管理员无法验证这条路径。
- ESP 扫描依赖 `mountvol S: /S`（需管理员且可能与其他卷冲突）；Legacy/BIOS 机器会返回「EFI 系统分区未挂载」。
- `clean-efi.cmd` 删除 `bootmgfw.efi` 后需手动 `bcdboot` 修复引导，脚本只提示不自动执行。
- WDAC 策略只生成不自动部署：部署前需在测试机确认，避免误拦导致无法启动。
- SPI 固件 / UEFI 变量级植入（真正 Bootkit）不在工具范围，需刷固件或厂商修复。
- 当前发布包未做 Authenticode 签名：宿主 WDAC 可能直接拦截。程序只能弹窗并提供自签名工具包，不代替用户签系统级证书，也不会自动安装 Windows SDK。
- `testsigning` 只用于未签名内核驱动的测试，不能让未签名 exe 过 WDAC；启用后内核签名强制被放宽，测试完应关闭并重启。







---

## 7. v1.1 变更（2026-11-26）

- 产品更名为 **CHESUN Uninstaller**（可执行文件 `CHESUNUninstaller.exe`，用户数据目录 `%LOCALAPPDATA%\CHESUN Uninstaller\`）。
- 卸载流程健壮性：
  - MSI 卸载项统一归一化为 `msiexec.exe /x {ProductCode} /qn /norestart`，兼容只写 `/I` 或只给 GUID 的注册表项。
  - 没有 `QuietUninstallString` 的程序改为**可见窗口**启动卸载程序，给足用户点击时间（默认至少 300 秒），不再因隐藏窗口等待而"假死"超时。
  - 明确处理退出码：`0` / `3010` / `1641` 视为成功（后两者需重启），`1605` / `1614` 视为"已不存在"，`1602` 视为用户取消，均继续清理残留而不是中止。
  - 卸载程序路径不存在时直接跳过并在日志说明，不再卡在启动失败。
  - 残留清理顺序改为 **服务 → 注册表/任务/环境变量 → 文件 → 目录**，避免目录先删导致子项被锁。
  - 文件/目录删除被拒绝时，自动 `takeown` + `icacls` 接管所有权后重试一次，仍失败才登记"重启后删除"。
- 首屏自绘控件未排版（空白窗口）与中文标题方框（Segoe UI Light 缺字）两处修复。

---

## 7.1 v1.2 变更（2026-11-26，强制驱动移除）

- **启动即提权**：非管理员启动时自动 `runas` 重新拉起自己，避免“驱动清理不可用”。
- **运行中驱动强制移除流程**：`sc config start= disabled` → 轮询 `sc stop`（最多约 60 秒）→ `sc delete`（接受 1072 已标记删除）→ 删文件 → 仍失败则登记 `PendingFileRenameOperations` 重启删除 → 清理 Services 键。
- **SYSTEM 权限兜底**（新增 `src/Services/SystemRunner.cs`）：通过临时计划任务以 `LocalSystem` 运行 `takeown /f` + `icacls /grant *S-1-5-32-544:F` + `del`，处理 TrustedInstaller / SYSTEM ACL 拒绝；不伪造令牌，走 Windows 原生 SYSTEM 账户。
- **DriverStore 驱动包清理**：从 `FileRepository\<oemXX.inf>_amd64_*` 解析 INF 名，执行 `pnputil /delete-driver <inf> /uninstall /force`，避免设备管理器再自动装回。
- **内核占用是硬限制**：已映射进内核的驱动镜像无法在运行期 unlink，必须重启；工具保证重启前服务已被禁用/删除，重启时文件被删除，之后不再加载。
- 仍保留安全红线：系统原生、Microsoft 签名、Boot/System 级、关键服务名驱动不进入删除队列。

---

## 7.2 v1.3 变更（2026-11-26，反 Rootkit / 反 Bootkit）

- 新增 `src/Services/AntiRootkit.cs`：
  - `ScanRootkit`：隐藏服务（Start=4 仍运行）、文件缺失、无签名且不在系统目录、位于 Temp/AppData、非微软签名的 Boot/System 级驱动。
  - `ScanBootkit`：Secure Boot 状态、`bcdedit /enum all` 非标准 EFI 路径、ESP `\EFI` 下二进制签名校验。
  - `BuildOfflinePack`：生成 WinPE 离线清理包（服务键备份/禁用/删除、sys 与 DriverStore 删除、EFI 可疑文件备份删除、`bcdboot` 修复提示）。
  - `BuildWadcDeny`：调用 ConfigCI 生成按哈希 Deny 的 `policy.cip` 与 `deploy-wdac.cmd`。
- 驱动页新增「反 Rootkit / Bootkit 扫描」入口，详情面板新增「卸载该驱动 / WDAC 拉黑 / 离线清理包」三个按钮。
- WDAC 生成修正：先把 `AllowAll.xml` 复制到输出目录再 `Merge-CIPolicy`，避免直接读写 `%WINDIR%\schemas` 被拒绝。
- 离线脚本修正：从离线 SYSTEM 的 `Select\Current` 推导 `ControlSet00N`，不再硬编码 `ControlSet001`；EFI 清理同时纳入「高 / 中」级 ESP 命中项。
- README 补齐反 Rootkit / Bootkit 能力、已知边界与 v1.3 说明。

---

## 7.3 v1.4 变更（2026-11-26，签名 / 测试签名助手）

- 新增 `src/Services/SigningHelper.cs`：签名状态描述、`BuildKit` 生成签名工具包、读取与设置 `testsigning`。
- 启动检测自身签名；未签名 / 证书链不可信时弹出 Metro 覆盖层，列出本机自签名、正式证书、测试签名、沙盒四条路径。
- 签名工具包：`make-test-sign.ps1` 自动请求 UAC、创建自签名代码签名证书、导入当前用户受信任根/受信任发布者、签出签名副本并 `signtool verify`；同时提供 `check-signature.ps1`、`run-signed.cmd`、`enable-testsigning.cmd`、`disable-testsigning.cmd`、`README.txt`。
- 设置页新增「代码签名 / 测试签名」与「测试签名（仅内核驱动）」两行；后者可直接启用/关闭 `testsigning`，启用按钮为红色并写明副作用。
- 明确边界：`testsigning` 只影响内核驱动，不能放行未签名用户态 exe；自签名证书只在本机可信。

---

## 7.4 v1.5 变更（2026-11-26，内核模块枚举与 BCD 清理）

- `ScanLoadedModules`：用 `NtQuerySystemInformation(SystemModuleInformation)` 枚举已加载内核模块（含完整路径），与驱动服务表交叉比对，发现“服务键已删但仍在内存运行”的隐藏驱动；非可信签名标红，Windows 目录外的有效签名驱动标为待确认。
- `ScanBootkit`：ESP 改为遍历整块分区（不再只看 `\EFI`）；BCD 非标准 `.efi` 路径带上启动项 GUID。
- `BuildOfflinePack`：新增 `clean-bcd.cmd`（有非标准 BCD 项时生成），先 `bcdedit /export` 备份，再按 GUID 删除，最后提示 `bcdboot` 修复；EFI 路径解析改为按 `ESP:` 标记截取，支持带空格的路径。
- 仍不实现：运行期无 `DriverUnload` 驱动的安全 unlink、内核回调/SSDT 摘除、BYOVD、伪造/凭空铸造 SYSTEM 令牌。TrustedInstaller 只复用系统中正在运行的官方进程令牌，不创建新令牌；上述内核 rootkit 手法会被 HVCI/PatchGuard/签名策略拦截，且蓝屏风险极高。

---

## 7.5 v1.5.1 变更（2026-11-26，系统组件保护 / 反 Rootkit 驱动）

- **Edge / EdgeUpdate / WebView2 识别为系统组件**：软件清单加载后按名称与路径标记 `SystemComponent`，列表显示“系统组件”，选中后按钮变为“查看缓存 / 仅清理缓存”，不再走整包卸载。
- **只清可再生缓存**：`%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\{Cache,Code Cache,GPUCache,ShaderCache,GrShaderCache,Service Worker\CacheStorage,ScriptCache}`、`EdgeUpdate\{Download,Install}`、漫游 `Cache`；不碰安装目录、书签、密码、WebView2。
- **932 项待重启修复**：缓存项标 `BestEffort`，删除失败只记“缓存仍被占用，已跳过”，不写 `PendingFileRenameOperations`；备份也跳过缓存项，避免把上百 MB 缓存复制进备份。
- **签名校验修复**：新增 cat 目录签名查询。此前 `Null.SYS` / `portcls.sys` / `win32kbase.sys` 被误判 `unsigned`；现在管理员下能识别 Microsoft 目录签名，非管理员无权限时回退 `unknown`，不再产生 14 条系统文件高危误报。
- **可疑驱动清理**：`DriverInventory` 全量标记 unsigned/invalid/missing；`SafetyGuard.IsDriverProtected` 允许可疑驱动显式清理；`PagesDriver` 的“卸载该驱动”按钮对可疑驱动启用；无服务注册的隐藏模块也有独立清理路径，且不会误删整个 `Services` 键。
- **独立反 Rootkit 驱动**：新增 `driver\chesunark.c` / `chesunark.inf` / `build-driver.ps1`，以及 `src\Services\KernelDriverClient.cs`（设备 `\\.\ChesunArk`，IOCTL 0x800/0x801/0x802）。驱动只做 `ZwUnloadDriver` / `ZwDeleteKey` / `ZwDeleteFile`。
- **驱动签名工具包**：设置页“反 Rootkit 驱动签名”选择 `.sys` 后生成 `DriverKits\...`，含自动测试签名脚本、testsigning 开关、`sc create` 安装/卸载脚本；不是给主程序 exe 签名。
- **TrustedInstaller 令牌兜底**：`SystemRunner` 复制 `TrustedInstaller.exe` 令牌并冒充，`takeown`/`icacls` 仍删不掉时使用；只对非保护路径生效。
- **验证记录**：
  - Edge 扫描实测只产生 6 个缓存目录、0 个安装目录项，全部 `BestEffort=True`。
  - 非管理员反 Rootkit 基线：450 个驱动、261 个已加载模块、隐藏模块 51 个、命中可疑 0 个；系统目录签名误报从 14 降到 0。
  - 本机无 WDK，`chesunark.sys` 只提供源码与构建脚本，未预编译；驱动实际热卸载需在装有 WDK + 测试签名的机器上验证。
  - 宿主 WDAC 拦截未签名 exe，沙盒本轮持续“远程环境正在注销”，GUI 与提权令牌路径未完成实测。

---

## 7.6 v1.8 变更（2026-11-29，启动项 / 右键菜单 / 磁盘图标 / WDAC）

### 7.6.1 启动项管理

- 首页新增「启动项管理」磁贴，独立 `StartupPage`。
- 使用 `PersistenceScanner.ScanStartupAll`：**不按可疑过滤**，全量列出
  - `Run / RunOnce / RunServices / Policies\Explorer\Run`（HKLM/HKCU/WOW6432Node）
  - 用户启动文件夹 / 公共启动文件夹 `.lnk`
  - 用户态服务与内核驱动（**包括 Microsoft/WHQL/系统驱动**）
  - 计划任务 `C:\Windows\System32\Tasks` 的 `Exec/Command`
- 风险分只用于排序；Microsoft、关键系统服务标「保护」，只展示不可删。
- 「禁用选中」：Run 值删除、服务/驱动 `sc config start= disabled`、计划任务 `/change /disable`、启动快捷方式改名；
  「删除选中」：走 `JunkCleaner.Clean` 的注册表/服务/任务/TI 回退。
- 说明：列出的系统驱动很多，这是刻意设计；用户自己判断，不要整页全删。

### 7.6.2 右键菜单管理

- 首页新增「右键菜单」磁贴，独立 `ContextMenuPage`。
- `ShellMenuManager.Scan` 枚举：
  - `*\shellex\ContextMenuHandlers`、`Directory`、`Directory\Background`、`Folder`、`Drive`、`AllFilesystemObjects`
  - `*\shell`、`Directory\shell`、`Directory\Background\shell`、`Folder\shell`、`Drive\shell`、`DesktopBackground\shell`
- 显示名称、Root、CLSID、DLL/EXE、签名状态、风险；System32/SystemWOW64 标保护。
- 「备份并移除」先 `reg export` 到 `Backups\ShellMenu-*`，再 `Reg.DeleteKey` → TrustedInstaller 回退。
- 移除后重启资源管理器（或重新登录）生效；可在备份目录手工 `reg import` 恢复。

### 7.6.3 磁盘图标管理

- 首页新增「磁盘图标」磁贴，独立 `DriveIconPage`。
- `DriveIconManager` 扫描 26 个盘符的：
  - `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\<盘符>\DefaultIcon`
  - `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\<盘符>\DefaultIcon`
  - 只读展示 `HKCR\Drive\DefaultIcon` 全局项，不提供删除。
- 显示图标路径、解析后的文件是否存在、签名风险；「恢复默认」删除盘符专属 `DriveIcons\<盘符>` 键，回落到系统默认图标。
- 删除前自动 `reg export` 备份；重启资源管理器或重新登录后生效。

### 7.6.4 卸载占用自动解绑（TrustedInstaller）

- `UninstallPipeline.DeleteItem` / `JunkCleaner.DeletePath` 在普通删除失败后：
  1. `ProcessTools.FindProcessesUsingPath` 用 WMI 找从目标路径运行/命令行引用目标的进程；
  2. `KillAll` 结束占用进程（Watchdog、更新器、托盘进程）；
  3. `SystemRunner.RenameAsTrustedInstaller` 用 TrustedInstaller 令牌把文件/目录改名为 `*.CHESUN_UNBOUND_<时间>`；
  4. 旧路径立即消失，后台 Watchdog 无法按原路径重建；新路径登记 `PendingDelete` / 目录逐个登记，重启删除。
- 只对非保护路径生效；受保护路径/关键服务仍走原安全跳过逻辑。

### 7.6.5 永久 WDAC 拉黑（卸载后询问）

- `WdacBlocker` 在卸载前（文件还在时）用 `New-CIPolicyRule -Level Hash -FilePath <exe> -Deny` 预生成策略；
  合并 `AllowAll.xml`，输出 `policy.xml` / `policy.cip` 到 `%LOCALAPPDATA%\CHESUN Uninstaller\WdacPolicies\`。
- 卸载完成后弹「永久拉黑这个应用？」：
  - 是 → `Deploy` 把 `.cip` 写入 `%windir%\System32\CodeIntegrity\CiPolicies\Active\<PolicyID>.cip`，重启后按哈希拒绝；
  - 否 → 只保留策略文件，不部署。
- 只拒绝该主程序哈希，不影响其他程序；误判可在「WDAC 策略救援」页恢复最近备份。
- 找不到主程序 exe 时预生成失败，UI 明确提示，不伪造成功。

### 7.6.6 独立程序：CHESUN-WdacRecovery

- 单独目录 `WdacRecovery\`，单独编译产物 `CHESUN-WdacRecovery.exe`，不依赖主程序。
- 能力：扫描 Active `.cip`/`SiPolicy.p7b`、备份并清除全部、恢复最近备份、生成离线脚本。
- 主程序自身被恶意 WDAC 拦住时，双击 `CHESUN-WdacRecovery.cmd`（WinPE/WinRE 或正常系统管理员）运行
  `CHESUN-WdacRecovery.ps1`；它先备份到脚本同目录，再删除策略，重启解除拦截。
- 注意：清除 WDAC 会降低系统应用控制强度；只在自己的机器、确认是恶意策略时使用。企业/学校管理设备可能违反组织策略。

### 7.6.7 名单许可与来源声明

- `blacklists\sign.txt` 来源：**Malware-Patch（MIT License）**，由 `certificate-map.json`、`display-names.json` 和 253 个 `.cer` 证书主题派生；再分发保留其版权与 MIT 声明。
- `blacklists\folder.txt` 当前 1146 条（合并 SoftCNKiller 官方 `folder.txt` 与社区标签），`name.txt` 572 条，`sign.txt` 157 条。
- **SoftCNKiller 官方 Gitee 仓库当前没有 LICENSE 文件**，默认按“保留所有权利”处理；本项目**不内置其 `sign.txt` / `AppdataInfo.txt`**，只保留事实性目录/软件名关键词并在 `blacklists\README.txt` 声明来源。
- 因此“3000+ 签名”没有用无许可名单硬凑；当前可用签名关键词 157 条，目录 1146 条，名称 572 条。要扩到 3000，需要用户提供有明确再分发许可的名单，或自行维护。

### 7.7 删除期主动防御（v1.8.1）

**只在执行删除时启用，不常驻。** `UninstallPipeline.Run` 和 `JunkCleaner.Clean` 会调用 `SelfDefense.BeginSession`，结束调用 `EndSession` 并终止守护进程、清理影子副本。

- **危险句柄监控**：每 1 秒枚举系统句柄，只处理其他进程打开本进程的 `TERMINATE`、`CREATE_THREAD`、`VM_WRITE`、`VM_OPERATION`、`DUP_HANDLE`、`CREATE_PROCESS`、`SET_INFORMATION`、`SUSPEND_RESUME` 等危险权限。
- **判定**：进程名/路径命中 2345、360、QHSafe、QQPCMgr 等，或确实持有写内存/注入句柄，才动手；只持有 `TERMINATE` 的未知进程只记录，不贸然杀任务管理器/杀毒软件。系统关键进程（lsass、csrss、services、MsMpEng、SecurityHealthService 等）永不处理。
- **反制流程**：先 `NtSuspendProcess` 冻结，再终止进程树，最后把攻击者 exe 移入 `%LOCALAPPDATA%\CHESUN Uninstaller\Quarantine\`，避免其 Watchdog 立即从原路径重启。隔离文件可手动还原。
- **占用解除**：`ProcessTools.KillAll` 在杀进程前先冻结全部占用者，再杀进程树；目标文件仍被锁时，继续走 TrustedInstaller 改名解绑。攻击者 exe 的隔离由 `SelfDefense` 单独执行，避免误搬目标软件自身文件。
- **守护进程**：`CHESUNUninstaller.exe --shield <父PID>` 是隐藏子进程，父进程被强杀后重新拉起主程序；正常 `EndSession` 会先杀掉它，不会误拉起。
- **程序自保**：删除会话开始时把程序目录复制到 `%LOCALAPPDATA%\CHESUN Uninstaller\SelfDefense\shadow-*`，每秒比对；发现主程序/依赖被删改时从影子副本恢复。
- **误伤重点（必须知道）**：删除期间主动防御不是“精确到只杀 2345/360”的杀毒引擎。2345/360 的安全组件、任务管理器、同步/更新器、备份工具如果在这几秒内持有本程序危险句柄，也可能被冻结/终止；攻击者 exe 会被搬进 `Quarantine\`。残留/驱动清理还可能误删共享目录、同名文件，WDAC 拉黑可能误拦正常程序。**这些是声明，不是削弱清理：程序不会因为告警而降低卸载/删除强度**；请在有备份/快照的机器上执行，误伤后从备份、回收站或 `Quarantine\` 恢复。
- **边界**：这是用户态主动防御，能显著提高 2345/360 一类“删不掉、杀了又复活”的成本；但**不能承诺对抗内核级 Rootkit、带签名驱动或同等管理员权限的对手**。那类对手需要签名内核驱动/ELAM，不能靠一个未签名用户态程序解决。只有删除会话期间启用，平时不监控、不常驻。
- **注意**：启用期间若 2345/360 等进程确实以危险句柄攻击本程序，会被冻结、终止，exe 被隔离到 `Quarantine\`；这是删除期间的临时对抗，不是常驻杀毒。需要保留的证据/文件请从隔离目录取回。

### 7.8 v1.8.1 代码审查修复

- `Process` / `ManagementObjectSearcher` / `ManagementObjectCollection` 统一释放，修掉 WMI 子进程查询和进程对象句柄泄漏。
- `SelfDefense --shield` 增加父进程镜像校验，避免被任意进程用 `--shield <PID>` 拉起；`StopShield` 等待退出，减少正常结束后的误重启窗口。
- 句柄目标匹配改用“当前进程对象指针”，不再依赖 `DuplicateHandle + GetProcessId` 的查询权限；拿不到自身对象指针时才退回旧方式。
- 关键进程按名字直接放行，并补上 `TrustedInstaller / TiWorker / DismHost / WUSA / msiexec`，防止删除期间误杀系统组件。
- 隔离前检查 Windows 目录，系统文件只终止不搬走；影子副本跳过 reparse point，避免目录环。
- `KillAll` / `KillProcessTree` 现在会确认根进程是否真的退出，不再把“受保护没杀掉”伪报成“已终止”；杀进程树包含子进程 Watchdog。
- `SelfDefense` 增加 `_active` 二次检查、启动失败清理、旧影子副本清理；`Admin` 的 `WindowsIdentity` 与提权重启的 `Process` 句柄已释放。
- 完整安全声明见 [SECURITY.md](SECURITY.md)。

---

## 8. 许可证

本项目采用 **BSD 3-Clause License**，全文见仓库根目录 [LICENSE](LICENSE)。

Copyright (c) 2026 CHESUN。允许在保留版权声明、条件列表与免责声明的前提下自由使用、修改与再分发（含商业用途）；未经书面许可不得使用版权人或贡献者的名义为衍生产品背书。软件按“现状”提供，不附带任何明示或默示担保。

### 第三方名单

- **Malware-Patch**：MIT License，Copyright (c) 2020 Grant Howard。本项目只使用其 `certificate-map.json`、`display-names.json` 与 `.cer` 证书主题派生出的签名关键词；再分发时保留其 MIT 版权与许可文本。
- **SoftCNKiller**：官方 Gitee 仓库当前没有 LICENSE 文件，按默认“保留所有权利”处理。本项目不内置其 `sign.txt` / `AppdataInfo.txt`；`folder.txt` / `name.txt` 只保留事实性短目录名/软件名并声明来源，若权利人要求可立即移除。
