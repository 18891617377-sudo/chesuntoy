using System;
using System.Management;

namespace MetroUninstaller
{
    /// <summary>
    /// WMI 查询统一入口：固定超时，并在每行回收 ManagementObject。
    /// 服务/接口被破坏时，调用方仍可捕获异常并降级，不会无限等待。
    /// </summary>
    internal static class Wmi
    {
        private static readonly TimeSpan QueryTimeout = TimeSpan.FromSeconds(8);

        public static void ForEach(string query, Action<ManagementObject> action)
        {
            if (action == null) return;
            using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(query))
            {
                searcher.Options.Timeout = QueryTimeout;
                using (ManagementObjectCollection rows = searcher.Get())
                {
                    foreach (ManagementObject row in rows)
                    {
                        try { action(row); }
                        catch { }
                        finally { row.Dispose(); }
                    }
                }
            }
        }
    }
}
