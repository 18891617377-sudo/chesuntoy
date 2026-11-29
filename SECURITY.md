# CHESUN Uninstaller 安全声明 / Active Defense Disclosure

本文是 CHESUN Uninstaller 的**主动防御行为声明**，用于说明它是什么、在什么条件下运行、会做什么、不会做什么。它不是杀毒软件，也不是恶意软件；源码和编译产物都可以对照本文审计。

## 1. 这不是恶意软件

CHESUN Uninstaller 是一个 Windows 深度卸载/残留清理工具。它：

- **不联网**：没有 HTTP、DNS、远控、回传、遥测或“云查杀”代码；不会上传文件、进程列表或用户信息。
- **不持久化**：程序自身不注册常驻 Windows 服务、不加载内核驱动、不创建常驻计划任务、不写 `Run/RunOnce`、不开机自启。仅在用户主动卸载时，`SystemRunner` 可能创建**临时 SYSTEM 卸载任务**来执行官方卸载器，任务完成后删除；这是删除流程的一部分，不是常驻后门。
- **不常驻**：主程序关闭后不保留后台进程；主动防御只在一次卸载/清理会话内启用。
- **不劫持**：不修改浏览器主页/搜索、不弹广告、不锁定文件、不加密用户文件。
- **不隐藏**：主动防御的守护进程只存在于删除会话期间；日志和隔离目录对用户可见。

## 2. 主动防御到底做什么

### 2.1 触发条件

只有用户主动执行以下操作时才会启动：

- 软件页“卸载/一键清理” → `UninstallPipeline.Run`
- 流氓清理页“清理选中项” → `JunkCleaner.Clean`

代码入口会调用 `SelfDefense.BeginSession`，结束调用 `EndSession`。**平时打开程序、只扫描不删除时不会启动。**

### 2.2 删除期间的行为

| 行为 | 说明 | 代码位置 |
|---|---|---|
| 监视危险句柄 | 每秒枚举系统句柄，只处理其他进程打开本进程的 `TERMINATE`、`CREATE_THREAD`、`VM_WRITE`、`VM_OPERATION`、`DUP_HANDLE`、`CREATE_PROCESS`、`SET_QUOTA` 等权限 | `SelfDefense.ScanHandleAttackers` |
| 冻结攻击者 | 先 `NtSuspendProcess`，避免 Watchdog 在被杀前拉起子进程 | `SelfDefense.NeutralizeProcess` |
| 终止攻击者 | 连子进程树一起终止 | `ProcessTools.KillProcessTree` |
| 隔离 exe | 攻击者 exe 移入 `%LOCALAPPDATA%\CHESUN Uninstaller\Quarantine\`，防止从原路径复活；Windows 系统目录文件只终止、不搬走 | `SelfDefense.QuarantineImage` |
| 解除占用 | 删除目标被占用时，先冻结占用进程，再杀进程树 | `ProcessTools.KillAll` |
| 被杀后重启 | 隐藏的 `CHESUNUninstaller.exe --shield <父PID>` 只在父进程异常退出时重新拉起主程序；启动前会校验父进程镜像路径必须等于自身 exe，避免被任意进程用 `--shield` 拉起；正常结束会先终止它 | `SelfDefense.RunShield` |
| 程序文件自保 | 删除会话开始时复制程序目录影子副本，检测主程序/依赖被删改后恢复 | `SelfDefense.ProtectSelfFiles` |

### 2.3 关键安全边界

- **只处理指向本进程的句柄**：不会扫描或枚举其他程序的隐私内存；只读取系统句柄表中的对象指针和权限位。
- **关键进程永不处理**：`lsass`、`csrss`、`services`、`svchost`、`winlogon`、`MsMpEng`、`SecurityHealthService`、`TrustedInstaller`、`msiexec` 等按名字直接放行，避免误杀 Defender/系统组件。
- **只杀有强证据的进程**：已知 2345/360/QHSafe/QQPCMgr 等，或确实持有写内存/注入句柄；只有 `PROCESS_TERMINATE` 的未知进程只记日志，不贸然杀任务管理器/杀毒软件。
- **不写内核**：没有驱动、没有 SSDT/内核回调、没有 BYOVD；纯用户态。
- **不持久化**：`--shield` 是本次删除会话的临时子进程，`EndSession` 会终止；没有服务/计划任务/启动项。

## 3. 为什么安全软件可能误报

主动防御会做以下“敏感但仅在删除会话内”的动作，EDR/HIPS 可能因此提高评分：

- 打开 `SeDebugPrivilege`（仅当前进程令牌，用于枚举句柄/结束占用）。
- 枚举系统句柄表（`NtQuerySystemInformation(SystemExtendedHandleInformation)`）。
- 挂起/终止进程、移动 exe 到隔离目录。
- 启动一个隐藏的自身副本 `--shield`。

这些都是**删除期间**的行为，不是常驻行为；日志会记录 `SESSION BEGIN` / `SUSPEND` / `KILL` / `QUARANTINE` / `SESSION END`，可逐条审计：

```
%LOCALAPPDATA%\CHESUN Uninstaller\Logs\self-defense-YYYYMMDD.log
%LOCALAPPDATA%\CHESUN Uninstaller\Quarantine\
```

## 4. 用户控制与可审计性

- 不删除时主动防御不运行；如果不需要，直接关闭程序即可，不存在后台服务。
- 隔离文件不自动删除；用户可自行取回或清理。
- 所有行为可在源码 `src\Services\SelfDefense.cs`、`src\Services\ProcessTools.cs` 中核对。
- 发布包中的 `CHESUNUninstaller.exe` 为未签名构建；建议先校验 README 中的 SHA256，再在虚拟机/测试机运行。

## 5. 能力边界与免责声明

- 本程序是**用户态**工具，不能承诺对抗内核级 Rootkit、带签名驱动、PPL 保护进程或同等管理员权限的对手。
- “主动防御”只提高 2345/360 一类“删不掉、杀了又复活”的成本，不是杀毒引擎，不提供实时防护。
- 请在**自己有权管理的设备**上使用；企业/学校设备可能受组织策略限制。
- 软件按“现状”提供，不附带任何明示或默示担保；因误删、策略冲突或系统损坏造成的风险由使用者承担。

## 6. 源码与构建

- 主动防御源码：`src\Services\SelfDefense.cs`
- 进程/占用处理：`src\Services\ProcessTools.cs`
- 删除入口：`src\Services\UninstallPipeline.cs`、`src\Services\JunkCleaner.cs`
- 构建脚本：`build.ps1`（csc / .NET Framework 4.x，无第三方依赖）
- 许可证：BSD 3-Clause（见 `LICENSE`）；第三方名单许可见 `THIRD-PARTY-LICENSES.txt`。

---

如果你在安全软件/沙箱中看到本程序触发上述行为，请结合删除会话的日志判断；**它不是常驻监控程序**。有误报样本欢迎附日志提 issue。
