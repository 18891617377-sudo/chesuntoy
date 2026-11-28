using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace MetroUninstaller
{
    /// <summary>
    /// 流氓软件启发式数据库。不是只抄 SoftCNKiller 的固定列表，而是把
    /// “签名主体 / 安装目录 / 显示名 / 发布者”四类规则做成可编辑文本，
    /// 用户可以在数据目录的 pup-blacklist.txt 里继续补充。
    /// </summary>
    public static class PupDatabase
    {
        private class Rule
        {
            public string Kind;
            public string Value;
            public int Weight;
        }

        private static readonly object Gate = new object();
        private static List<Rule> _rules;
        private static DateTime _stamp = DateTime.MinValue;

        // 这些是常见捆绑/推广组件的签名主体、目录名和显示名。
        // 只写“足够具体”的词，避免把普通压缩/输入法软件一网打尽。
        private static readonly string[] DefaultSignerRules = new string[]
        {
            "2345", "上海二三四五", "北京鸿腾", "上海展盟", "上海布丁", "布丁网络",
            "耀光网络", "圣峰网络", "卓易网络", "快压", "小黑记事本", "驱动人生",
            "鲁大师", "金山毒霸", "猎豹移动", "风云压缩", "万能压缩", "极速输入法",
            "智能云输入法", "小鸟壁纸", "海螺桌面", "值购助手", "手机模拟大师",
            "豌豆搜索", "迷你新闻", "热点新闻", "新毒霸", "上网导航", "网址导航",
            "PDF转换器", "PDF编辑器", "百度卫士", "百度杀毒", "百度浏览器",
            "360安全卫士", "360杀毒", "360浏览器", "奇虎科技", "北京奇虎"
        };

        private static readonly string[] DefaultFolderRules = new string[]
        {
            "\\2345", "\\2345soft", "\\2345explorer", "\\2345pic", "\\2345browser",
            "\\2345pinyin", "\\2345security", "\\2345acceleration", "\\hao123",
            "\\kuaizip", "\\kuaiZip", "\\buding", "\\henote", "\\finder", "\\wpnpic",
            "\\dandelion", "\\shd", "\\smartsafe", "\\xiaojin", "\\xiaoyu", "\\shuangying",
            "\\pdfconverter", "\\drivergenius", "\\ludashi", "\\kingsoft", "\\liebao",
            "\\fengyun", "\\wanneng", "\\360safe", "\\360se", "\\360chrome", "\\360antivirus",
            "\\baidusafe", "\\baiduantivirus", "\\baidubrowser", "\\qdesk", "\\qqupdate"
        };

        private static readonly string[] DefaultNameRules = new string[]
        {
            "2345", "快压", "布丁", "小黑记事本", "小鱼便签", "小鸟壁纸", "海螺桌面",
            "万能压缩", "极速输入法", "智能云输入法", "值购助手", "手机模拟大师",
            "豌豆搜索", "迷你新闻", "热点新闻", "风云压缩", "新毒霸", "上网导航",
            "网址导航", "驱动人生", "鲁大师", "金山毒霸", "猎豹", "PDF转换器",
            "百度卫士", "百度杀毒", "百度浏览器", "360安全卫士", "360杀毒", "360浏览器"
        };

        private static readonly string[] DefaultPublisherRules = new string[]
        {
            "上海二三四五", "北京鸿腾", "上海展盟", "上海布丁", "耀光网络", "圣峰网络",
            "卓易网络", "北京奇虎", "奇虎科技", "百度在线", "北京百度"
        };

        private static readonly string[] TrustedSignerRules = new string[]
        {
            "microsoft", "windows publisher", "google", "mozilla", "apple", "adobe",
            "nvidia", "amd", "intel", "realtek", "valve", "oracle", "jetbrains",
            "github", "discord", "python software foundation", "huawei", "samsung"
        };

        public static string FilePath { get { return AppPaths.PupDatabaseFile; } }

        private static void EnsureFile()
        {
            try
            {
                AppPaths.EnsureDirs();
                if (File.Exists(AppPaths.PupDatabaseFile)) return;
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("# CHESUN Uninstaller · PUP 启发式黑名单");
                sb.AppendLine("# 语法：signer=签名主体关键字 / folder=路径片段 / name=显示名关键字 / publisher=发布者关键字");
                sb.AppendLine("# 每行一个；以 # 开头为注释；用户可自行增删，保存后下一次扫描生效。");
                sb.AppendLine();
                foreach (string s in DefaultSignerRules) sb.AppendLine("signer=" + s);
                foreach (string s in DefaultFolderRules) sb.AppendLine("folder=" + s);
                foreach (string s in DefaultNameRules) sb.AppendLine("name=" + s);
                foreach (string s in DefaultPublisherRules) sb.AppendLine("publisher=" + s);
                sb.AppendLine();
                sb.AppendLine("# 兼容 SoftCNKiller / Geek / IObit 的“外置名单”：");
                sb.AppendLine("# 把 sign.txt / folder.txt 放进 " + AppPaths.BlacklistDir + "，下一次扫描会自动合并。");
                File.WriteAllText(AppPaths.PupDatabaseFile, sb.ToString(), new UTF8Encoding(false));
            }
            catch (Exception ex) { Log.Warn("写入 PUP 数据库失败：" + ex.Message); }
        }

        private static List<Rule> Rules()
        {
            lock (Gate)
            {
                try
                {
                    EnsureFile();
                    DateTime stamp = LatestRuleStamp();
                    if (_rules != null && stamp == _stamp) return _rules;

                    List<Rule> list = new List<Rule>();
                    AddDefaults(list);
                    LoadRuleFile(AppPaths.PupDatabaseFile, list);
                    LoadSoftCnKillerStyleLists(list);
                    _rules = list;
                    _stamp = stamp;
                }
                catch (Exception ex) { Log.Warn("读取 PUP 数据库失败：" + ex.Message); _rules = new List<Rule>(); }
                return _rules;
            }
        }

        private static DateTime LatestRuleStamp()
        {
            DateTime stamp = DateTime.MinValue;
            if (File.Exists(AppPaths.PupDatabaseFile))
                stamp = File.GetLastWriteTime(AppPaths.PupDatabaseFile);
            foreach (string dir in ExternalDirs())
            {
                try
                {
                    if (!Directory.Exists(dir)) continue;
                    foreach (string f in Directory.GetFiles(dir, "*.txt"))
                    {
                        DateTime t = File.GetLastWriteTime(f);
                        if (t > stamp) stamp = t;
                    }
                }
                catch { }
            }
            return stamp;
        }

        private static string[] ExternalDirs()
        {
            return new string[]
            {
                AppPaths.BlacklistDir,
                Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "blacklists"),
                Path.Combine(Environment.CurrentDirectory, "blacklists")
            };
        }

        private static void AddDefaults(List<Rule> list)
        {
            foreach (string s in DefaultSignerRules) AddRule(list, "signer", s, 55);
            foreach (string s in DefaultFolderRules) AddRule(list, "folder", s, 45);
            foreach (string s in DefaultNameRules) AddRule(list, "name", s, 38);
            foreach (string s in DefaultPublisherRules) AddRule(list, "publisher", s, 40);
        }

        private static void AddRule(List<Rule> list, string kind, string value, int weight)
        {
            string v = (value ?? "").Trim().ToLowerInvariant();
            if (v.Length == 0) return;
            foreach (Rule existing in list)
                if (existing.Kind == kind && existing.Value == v) return;
            Rule r = new Rule();
            r.Kind = kind;
            r.Value = v;
            r.Weight = weight;
            list.Add(r);
        }

        private static void LoadRuleFile(string path, List<Rule> list)
        {
            if (!File.Exists(path)) return;
            foreach (string raw in File.ReadAllLines(path))
            {
                string t = raw.Trim();
                if (t.Length == 0 || t.StartsWith("#")) continue;
                int eq = t.IndexOf('=');
                if (eq <= 0) continue;
                string kind = t.Substring(0, eq).Trim().ToLowerInvariant();
                string val = t.Substring(eq + 1).Trim();
                if (kind != "signer" && kind != "folder" && kind != "name" && kind != "publisher") continue;
                AddRule(list, kind, val, kind == "signer" ? 55 : (kind == "folder" ? 45 : (kind == "publisher" ? 40 : 38)));
            }
        }

        /// <summary>
        /// 直接吞下 SoftCNKiller 的 sign.txt / folder.txt：
        /// 每行一个签名主体或目录片段，文件名决定类别；也接受 name.txt / publisher.txt。
        /// </summary>
        private static void LoadSoftCnKillerStyleLists(List<Rule> list)
        {
            foreach (string dir in ExternalDirs())
            {
                string[] files;
                try
                {
                    if (!Directory.Exists(dir)) continue;
                    files = Directory.GetFiles(dir, "*.txt");
                }
                catch { continue; }

                foreach (string f in files)
                {
                    string baseName = Path.GetFileNameWithoutExtension(f).ToLowerInvariant();
                    string kind;
                    int weight;
                    if (baseName.IndexOf("sign", StringComparison.Ordinal) >= 0) { kind = "signer"; weight = 55; }
                    else if (baseName.IndexOf("folder", StringComparison.Ordinal) >= 0 ||
                             baseName.IndexOf("dir", StringComparison.Ordinal) >= 0) { kind = "folder"; weight = 45; }
                    else if (baseName.IndexOf("publisher", StringComparison.Ordinal) >= 0 ||
                             baseName.IndexOf("pub", StringComparison.Ordinal) >= 0) { kind = "publisher"; weight = 40; }
                    else { kind = "name"; weight = 38; }

                    try
                    {
                        foreach (string raw in File.ReadAllLines(f))
                        {
                            string t = raw.Trim();
                            if (t.Length == 0 || t.StartsWith("#") || t.StartsWith(";")) continue;
                            int eq = t.IndexOf('=');
                            if (eq > 0)
                            {
                                string k2 = t.Substring(0, eq).Trim().ToLowerInvariant();
                                if (k2 == "signer" || k2 == "folder" || k2 == "name" || k2 == "publisher")
                                {
                                    AddRule(list, k2, t.Substring(eq + 1).Trim(), weight);
                                    continue;
                                }
                            }

                            // SoftCnKiller folder.txt 常见格式：\BDZipper\    布丁压缩
                            // 只取目录路径，后面的中文名单独交给 name 规则。
                            if (kind == "folder")
                            {
                                int tab = t.IndexOf('\t');
                                if (tab > 0) t = t.Substring(0, tab).Trim();
                                int twoSpace = t.IndexOf("  ");
                                if (twoSpace > 0) t = t.Substring(0, twoSpace).Trim();
                            }
                            AddRule(list, kind, t, weight);
                        }
                        Log.Info("已合并外置黑名单：" + f);
                    }
                    catch (Exception ex) { Log.Warn("读取外置黑名单失败：" + f + " — " + ex.Message); }
                }
            }
        }

        /// <summary>
        /// 从 SoftCNKiller folder.txt 的“路径 + 中文名”行反查目录提示。
        /// 用于处理显示名（布丁压缩）与目录名（BDZipper）不一致的流氓软件。
        /// </summary>
        public static List<string> KnownFolderHints(string appName)
        {
            List<string> hints = new List<string>();
            string n = SoftwareInventory.Normalize(appName);
            if (n.Length < 2) return hints;
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (string dir in ExternalDirs())
            {
                string[] files;
                try
                {
                    if (!Directory.Exists(dir)) continue;
                    files = Directory.GetFiles(dir, "folder*.txt");
                }
                catch { continue; }

                foreach (string f in files)
                {
                    try
                    {
                        foreach (string raw in File.ReadAllLines(f))
                        {
                            string t = raw.Trim();
                            if (t.Length == 0 || t.StartsWith("#") || t.StartsWith(";") || t[0] != '\\') continue;
                            string path;
                            string label = "";
                            int tab = t.IndexOf('\t');
                            if (tab > 0) { path = t.Substring(0, tab).Trim(); label = t.Substring(tab + 1).Trim(); }
                            else
                            {
                                int sp = t.IndexOf("  ", StringComparison.Ordinal);
                                if (sp > 0) { path = t.Substring(0, sp).Trim(); label = t.Substring(sp).Trim(); }
                                else { path = t; }
                            }
                            if (path.Length < 3 || !path.EndsWith("\\", StringComparison.Ordinal)) path += "\\";
                            string ln = SoftwareInventory.Normalize(label);
                            if (ln.Length < 2) continue;
                            if (ln.IndexOf(n, StringComparison.Ordinal) < 0 &&
                                n.IndexOf(ln, StringComparison.Ordinal) < 0) continue;
                            if (seen.Add(path)) hints.Add(path);
                        }
                    }
                    catch (Exception ex) { Log.Warn("读取 folder 提示失败：" + f + " — " + ex.Message); }
                }
            }
            return hints;
        }

        /// <summary>返回 0-100 的已知 PUP 评分；0 表示没有命中已知规则。</summary>
        public static int KnownScore(string name, string publisher, string path, string signer, out string evidence)
        {
            evidence = "";
            string n = (name ?? "").ToLowerInvariant();
            string p = (publisher ?? "").ToLowerInvariant();
            string f = (path ?? "").Replace('/', '\\').ToLowerInvariant();
            string s = (signer ?? "").ToLowerInvariant();
            int best = 0;
            string bestText = "";

            foreach (Rule r in Rules())
            {
                bool hit = false;
                switch (r.Kind)
                {
                    case "signer": hit = s.Length > 0 && s.IndexOf(r.Value, StringComparison.Ordinal) >= 0; break;
                    case "publisher": hit = p.Length > 0 && p.IndexOf(r.Value, StringComparison.Ordinal) >= 0; break;
                    case "name": hit = n.Length > 0 && n.IndexOf(r.Value, StringComparison.Ordinal) >= 0; break;
                    case "folder": hit = f.Length > 0 && f.IndexOf(r.Value, StringComparison.Ordinal) >= 0; break;
                }
                if (!hit) continue;
                if (r.Weight > best)
                {
                    best = r.Weight;
                    bestText = (r.Kind == "signer" ? "签名主体" : r.Kind == "folder" ? "安装目录" :
                        r.Kind == "publisher" ? "发布者" : "显示名") + "命中“" + r.Value + "”";
                }
            }

            if (best > 0)
            {
                int score = Math.Min(100, best + 15);
                evidence = bestText;
                return score;
            }
            return 0;
        }

        public static bool IsTrustedSigner(string signer)
        {
            string s = (signer ?? "").ToLowerInvariant();
            if (s.Length == 0) return false;
            foreach (string t in TrustedSignerRules)
                if (s.IndexOf(t, StringComparison.Ordinal) >= 0) return true;
            return false;
        }

        /// <summary>用于“暴力模式”的信任名单说明，展示在警告里。</summary>
        public static string TrustedSignerSummary()
        {
            return "Microsoft / Windows Publisher / Google / Mozilla / Apple / Adobe / NVIDIA / AMD / Intel / Realtek / Valve / Oracle / JetBrains / GitHub / Discord 等系统与主流厂商签名";
        }
    }
}

