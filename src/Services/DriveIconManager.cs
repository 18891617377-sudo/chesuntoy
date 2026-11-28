using System;
using System.Collections.Generic;
using System.IO;
using Microsoft.Win32;

namespace MetroUninstaller
{
    public class DriveIconInfo
    {
        public string Letter = "";
        public string Hive = "";
        public string Key = "";
        public string Icon = "";
        public string Resolved = "";
        public bool Exists;
        public bool Protected;
        public int Risk;
        public string RiskText { get { return Risk >= 45 ? "可疑 " + Risk : "普通 " + Risk; } }
    }

    /// <summary>
    /// 磁盘图标管理：检查 Explorer\DriveIcons\&lt;盘符&gt;\DefaultIcon 是否被第三方写入自定义图标。
    /// 只删除 DriveIcons 下的盘符键，不动全局 Drive\DefaultIcon；删除前 reg export 备份。
    /// </summary>
    public static class DriveIconManager
    {
        public static List<DriveIconInfo> Scan(Action<string> log)
        {
            List<DriveIconInfo> result = new List<DriveIconInfo>();
            string[] letters = new string[] { "A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M",
                "N", "O", "P", "Q", "R", "S", "T", "U", "V", "W", "X", "Y", "Z" };
            foreach (string letter in letters)
            {
                Add(result, "HKEY_LOCAL_MACHINE", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\" + letter, letter);
                Add(result, "HKEY_CURRENT_USER", @"Software\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\" + letter, letter);
            }
            AddGlobal(result);
            result.Sort(delegate (DriveIconInfo a, DriveIconInfo b)
            {
                if (a.Hive != b.Hive) return string.Compare(a.Hive, b.Hive, StringComparison.Ordinal);
                return string.Compare(a.Letter, b.Letter, StringComparison.Ordinal);
            });
            return result;
        }

        private static void Add(List<DriveIconInfo> list, string hive, string sub, string letter)
        {
            string full = hive + "\\" + sub + @"\DefaultIcon";
            try
            {
                string subPath;
                RegistryKey root = Reg.Hive(full, out subPath);
                using (RegistryKey k = root.OpenSubKey(subPath))
                {
                    if (k == null) return;
                    string icon = Convert.ToString(k.GetValue("", "")).Trim();
                    if (icon.Length == 0) return;
                    DriveIconInfo it = new DriveIconInfo();
                    it.Letter = letter + ":";
                    it.Hive = hive;
                    it.Key = hive + "\\" + sub;
                    it.Icon = icon;
                    it.Resolved = Resolve(icon);
                    it.Exists = File.Exists(it.Resolved);
                    // 盘符图标是用户级外观设置，不存在也允许恢复默认，不当作受保护项。
                    it.Protected = false;
                    it.Risk = it.Exists ? SignatureRisk(it.Resolved) : 50;
                    list.Add(it);
                }
            }
            catch (Exception ex) { Log.Warn("读取磁盘图标失败：" + full + " — " + ex.Message); }
        }

        private static void AddGlobal(List<DriveIconInfo> list)
        {
            try
            {
                using (RegistryKey k = Registry.ClassesRoot.OpenSubKey(@"Drive\DefaultIcon"))
                {
                    if (k == null) return;
                    string icon = Convert.ToString(k.GetValue("", "")).Trim();
                    if (icon.Length == 0) return;
                    DriveIconInfo it = new DriveIconInfo();
                    it.Letter = "所有盘符";
                    it.Hive = "HKEY_CLASSES_ROOT";
                    it.Key = @"HKEY_CLASSES_ROOT\Drive\DefaultIcon";
                    it.Icon = icon;
                    it.Resolved = Resolve(icon);
                    it.Exists = File.Exists(it.Resolved);
                    it.Protected = true;
                    it.Risk = it.Exists ? SignatureRisk(it.Resolved) : 50;
                    list.Add(it);
                }
            }
            catch { }
        }

        private static string Resolve(string icon)
        {
            string t = Environment.ExpandEnvironmentVariables((icon ?? "").Trim().Trim('"'));
            int comma = t.LastIndexOf(',');
            if (comma > 2) t = t.Substring(0, comma).Trim().Trim('"');
            if (t.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase))
                t = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), t);
            return t;
        }

        private static int SignatureRisk(string path)
        {
            try
            {
                SignatureInfo sig = SignatureVerifier.Check(path);
                return sig.MicrosoftSigned ? 10 : (sig.State == "valid" ? 20 : 45);
            }
            catch { return 30; }
        }

        public static bool RestoreDefault(DriveIconInfo item, Action<string> log)
        {
            if (item == null || string.IsNullOrEmpty(item.Key) || item.Hive == "HKEY_CLASSES_ROOT") return false;
            try
            {
                BackupSession s = BackupService.Begin("DriveIcon-" + (item.Letter ?? ""));
                ResidueItem ri = new ResidueItem();
                ri.Kind = "regkey";
                ri.Target = item.Key;
                BackupService.BackupItem(s, ri, log);
                if (Reg.DeleteKey(item.Key, log)) return true;
                if (SystemRunner.DeleteRegistryAsTrustedInstaller(item.Key)) return true;
                return false;
            }
            catch (Exception ex)
            {
                Log.Warn("恢复磁盘图标失败：" + item.Key + " — " + ex.Message);
                return false;
            }
        }
    }
}
