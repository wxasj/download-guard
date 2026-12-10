using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using DlGuard.Core;

namespace DlGuard.Cli
{
    internal static class Program
    {
        private static int Main(string[] args)
        {
            try
            {
                if (args.Length == 0 || args[0] == "--help" || args[0] == "help")
                {
                    PrintHelp();
                    return 0;
                }
                if (args[0] == "--version" || args[0] == "version")
                {
                    Console.WriteLine("Download Guard CLI 1.0.0");
                    return 0;
                }
                if (args[0] == "hash" && args.Length >= 2)
                {
                    Console.WriteLine(Tool.Sha256File(Path.GetFullPath(args[1])));
                    return 0;
                }
                if (args[0] == "features" && args.Length >= 2)
                {
                    FileInspection inspection = FileInspector.Inspect(Path.GetFullPath(args[1]), Path.GetFileName(args[1]));
                    Console.WriteLine("kind=" + inspection.Kind + " parseOk=" + inspection.ParseOk + " product=" + inspection.ProductName);
                    foreach (KeyValuePair<string, object> kv in inspection.Features.ToDictionary())
                        Console.WriteLine(kv.Key + "=" + kv.Value);
                    return 0;
                }
                if (args[0] == "info")
                {
                    Analyzer a = new Analyzer(Tool.ConfigDir());
                    Console.WriteLine("rules=" + a.RulesVersion);
                    Console.WriteLine("hashes=" + a.HashVersion);
                    Console.WriteLine("urls=" + a.UrlVersion);
                    Console.WriteLine("config=" + Tool.ConfigDir());
                    return 0;
                }
                if (args[0] == "update" && args.Length >= 2)
                {
                    return ImportUpdate(Path.GetFullPath(args[1]));
                }
                if (args[0] != "analyze" || args.Length < 2)
                {
                    PrintHelp();
                    return 1;
                }

                string path = Path.GetFullPath(args[1]);
                if (!File.Exists(path))
                {
                    Console.Error.WriteLine("File not found: " + path);
                    return 2;
                }
                string name = Path.GetFileName(path);
                string url = "https://local.test/" + Uri.EscapeDataString(name);
                bool json = args.Contains("--json");
                for (int i = 2; i < args.Length; i++)
                {
                    if (args[i] == "--name" && i + 1 < args.Length) name = args[++i];
                    else if (args[i] == "--url" && i + 1 < args.Length) url = args[++i];
                }

                DownloadRecord record = new DownloadRecord();
                record.Browser = "cli";
                record.DownloadId = 1;
                record.Url = url;
                record.FinalUrl = url;
                record.FileName = name;
                record.SuggestedPath = path;
                record.CurrentPath = path;
                record.PathAttached = true;
                record.Complete = true;
                record.Final = false;
                record.TotalBytes = new FileInfo(path).Length;
                record.BytesReceived = record.TotalBytes;
                record.BrowserState = "complete";

                Analyzer analyzer = new Analyzer(Tool.ConfigDir());
                AnalysisResult result = analyzer.Analyze(record, true);
                Verdict v = result.Verdict;
                if (json)
                {
                    Dictionary<string, object> output = new Dictionary<string, object>();
                    output["level"] = RiskText.Wire(v.Level);
                    output["levelText"] = RiskText.Of(v.Level);
                    output["score"] = v.Score;
                    output["confidence"] = v.Confidence;
                    output["final"] = v.Final;
                    output["hash"] = v.Hash;
                    output["signature"] = v.Signature.ToString();
                    output["signatureDetail"] = v.SignatureDetail;
                    output["reasons"] = v.Reasons.ToArray();
                    output["productName"] = result.ProductName;
                    output["parseOk"] = result.ParseOk;
                    output["error"] = result.Error;
                    List<object> ev = new List<object>();
                    foreach (Evidence e in v.Evidences)
                    {
                        Dictionary<string, object> item = new Dictionary<string, object>();
                        item["rule"] = e.RuleId;
                        item["title"] = e.Title;
                        item["family"] = e.Family;
                        item["weight"] = e.Weight;
                        ev.Add(item);
                    }
                    output["evidence"] = ev;
                    Console.WriteLine(Json.Serialize(output));
                }
                else
                {
                    Console.WriteLine("文件: " + path);
                    Console.WriteLine("产品名: " + (string.IsNullOrEmpty(result.ProductName) ? "—" : result.ProductName));
                    Console.WriteLine("等级: " + RiskText.Of(v.Level) + " (" + RiskText.Wire(v.Level) + ")");
                    Console.WriteLine("评分: " + v.Score + "  置信度: " + v.Confidence + "  终局: " + v.Final);
                    Console.WriteLine("SHA-256: " + (string.IsNullOrEmpty(v.Hash) ? "—" : v.Hash));
                    Console.WriteLine("签名: " + v.Signature + "  " + v.SignatureDetail);
                    Console.WriteLine("解析: " + (result.ParseOk ? "OK" : "FAILED") + " " + result.Error);
                    Console.WriteLine("依据:");
                    foreach (string r in v.Reasons) Console.WriteLine("  - " + r);
                    Console.WriteLine("证据:");
                    foreach (Evidence e in v.Evidences)
                        Console.WriteLine("  [" + e.RuleId + "] " + e.Title + " (" + e.Weight + ")");
                }
                if (v.Level == RiskLevel.Failed) return 3;
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("error: " + ex);
                return 4;
            }
        }

        private static int ImportUpdate(string source)
        {
            try
            {
                if (!Directory.Exists(source))
                {
                    Console.Error.WriteLine("Update directory not found: " + source);
                    return 2;
                }
                string[] files = { "rules.json", "hashes.json", "urls.json" };
                foreach (string file in files)
                {
                    string src = Path.Combine(source, file);
                    if (!File.Exists(src))
                    {
                        Console.Error.WriteLine("Missing update component: " + file);
                        return 2;
                    }
                    Json.ToObject(File.ReadAllText(src, System.Text.Encoding.UTF8)); // structural validation
                }
                string target = Path.Combine(Tool.DataDir(), "config");
                Directory.CreateDirectory(target);
                foreach (string file in files)
                {
                    string text = File.ReadAllText(Path.Combine(source, file), System.Text.Encoding.UTF8);
                    File.WriteAllText(Path.Combine(target, file), text, Tool.Utf8NoBom);
                }
                Console.WriteLine("Offline database imported to " + target);
                Console.WriteLine("Restart DlGuard.Agent.exe to load the new rules and hashes.");
                Console.WriteLine("Note: this development build validates JSON structure but not a release signature.");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Update import failed: " + ex.Message);
                return 4;
            }
        }

        private static void PrintHelp()
        {
            Console.WriteLine("Download Guard CLI");
            Console.WriteLine("  DlGuard.Cli.exe analyze <file> [--name <name>] [--url <url>] [--json]");
            Console.WriteLine("  DlGuard.Cli.exe hash <file>");
            Console.WriteLine("  DlGuard.Cli.exe features <file>");
            Console.WriteLine("  DlGuard.Cli.exe info");
            Console.WriteLine("  DlGuard.Cli.exe update <directory>   import a rules/hashes/urls offline bundle");
            Console.WriteLine("  DlGuard.Cli.exe --version");
        }
    }
}
