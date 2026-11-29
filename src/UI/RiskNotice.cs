using System.Collections.Generic;

namespace MetroUninstaller
{
    /// <summary>
    /// 高危操作统一声明。只增加可见告警文本，不改变删除/卸载的执行路径，
    /// 避免用“多一层确认”削弱清理能力。
    /// </summary>
    public static class RiskNotice
    {
        public static readonly string ActiveDefenseText =
            "高危声明：本次操作会启用删除期主动防御，仅本次会话生效，结束即停止。\n" +
            "可能误伤：2345/360 等安全软件、任务管理器、同步/更新器如果在删除期间持有本程序的危险句柄，可能被冻结或终止；攻击者 exe 会移入隔离区，可在“%LOCALAPPDATA%\\CHESUN Uninstaller\\Quarantine”手动恢复。\n" +
            "请确认当前不是在处理不可替代的系统组件。";

        public static readonly string WdacText =
            "误伤声明：WDAC 按哈希/规则拒绝，部署或清空策略都可能让被拦的程序、驱动或系统组件无法加载。\n" +
            "部署前会先备份；误判请用“WDAC 策略救援”恢复最近备份并重启。";

        public static void AddActiveDefense(List<string> lines)
        {
            if (lines == null) return;
            lines.Add("!高危：本次操作会启用删除期主动防御（仅本次会话，结束即停止）");
            lines.Add("!可能误伤：安全软件/任务管理器/更新器若在删除期间持有本程序危险句柄，可能被冻结或终止；攻击者 exe 进隔离区，可手动恢复");
            lines.Add("~主动防御只处理有强证据的进程，不常驻、不联网；完整声明见 SECURITY.md");
        }

        public static void AddWdac(List<string> lines)
        {
            if (lines == null) return;
            lines.Add("!误伤：WDAC 按哈希拒绝，误判会让应用/驱动无法加载");
            lines.Add("~部署前已备份；重启后可在“WDAC 策略救援”里恢复最近备份");
        }

        public static void AddDriverRisk(List<string> lines)
        {
            if (lines == null) return;
            lines.Add("!高危：强制停止/删除内核驱动可能让依赖该驱动的设备或软件暂时不可用");
            lines.Add("!误伤：共享驱动/仍被其他设备使用的驱动如果归属判断错误，可能影响其他软件；系统原生/WHQL 驱动已锁定");
            lines.Add("~删除前备份 .sys 与 Services 键；内核仍占用时登记重启删除，不会强行破坏内核");
        }
    }
}
