using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace DlGuard.Core
{
    public class AnalysisResult
    {
        public Verdict Verdict { get; set; }
        public string ProductName { get; set; }
        public string Path { get; set; }
        public bool ParseOk { get; set; }
        public bool FileExists { get; set; }
        public string Error { get; set; }

        public AnalysisResult()
        {
            Verdict = new Verdict();
            ProductName = "";
            Path = "";
            Error = "";
        }
    }

    public class Analyzer
    {
        private readonly RuleSet _rules;
        private readonly HashDatabase _hashes;
        private readonly UrlIntel _urls;

        public string RulesVersion { get { return _rules.Version; } }
        public string HashVersion { get { return _hashes.Version; } }
        public string UrlVersion { get { return _urls.Version; } }

        public Analyzer(string configDir)
        {
            _rules = RuleSet.Load(Path.Combine(configDir, "rules.json"));
            _hashes = HashDatabase.Load(Path.Combine(configDir, "hashes.json"));
            _urls = UrlIntel.Load(Path.Combine(configDir, "urls.json"));
        }

        public AnalysisResult Analyze(DownloadRecord record, bool final)
        {
            AnalysisResult result = new AnalysisResult();
            FeatureSet features = _urls.Analyze(
                string.IsNullOrEmpty(record.FinalUrl) ? record.Url : record.FinalUrl,
                record.FileName,
                record.Mime);
            features.Set("file.high_priority", Tool.IsHighPriority(record.FileName));
            features.Set("signature.status", "not_checked");
            features.Set("signature.checked", false);

            string product = "";
            string path = record.CurrentPath;
            result.Path = path ?? "";

            if (!string.IsNullOrEmpty(path) && File.Exists(path))
            {
                result.FileExists = true;
                try
                {
                    FileInspection inspection = FileInspector.Inspect(path, record.FileName);
                    result.ParseOk = inspection.ParseOk;
                    result.ProductName = inspection.ProductName;
                    product = inspection.ProductName;
                    Merge(features, inspection.Features);

                    if (final)
                    {
                        string sha = Tool.Sha256File(path);
                        result.Verdict.Hash = sha;
                        HashEntry hit = _hashes.Lookup(sha);
                        if (hit != null)
                        {
                            Verdict known = new Verdict();
                            known.Level = RiskLevel.KnownPup;
                            known.Score = 100;
                            known.Confidence = "high";
                            known.Final = true;
                            known.Hash = sha;
                            known.ProductName = product;
                            known.Signature = SignatureState.NotChecked;
                            string reason = "文件哈希与已知流氓软件库匹配（" + hit.Name + "）";
                            if (!string.IsNullOrEmpty(hit.Reason)) reason += "：" + hit.Reason;
                            known.Reasons.Add(reason);
                            known.Evidences.Add(new Evidence(reason, "HASH.KNOWN_PUP", "intel", 100, hit.Category));
                            result.Verdict = known;
                            return result;
                        }

                        SignatureInfo sig = SignatureVerifier.Verify(path);
                        ApplySignature(features, sig, known: false);
                        result.Verdict.Signature = sig.State;
                        result.Verdict.Signer = sig.Signer;
                        result.Verdict.CertThumbprint = sig.Thumbprint;
                        result.Verdict.SignatureDetail = sig.Detail;
                    }
                    else
                    {
                        // During download we can inspect the partial container but
                        // must not claim a full-file signature or hash.
                        result.Verdict.Signature = SignatureState.NotChecked;
                        result.Verdict.SignatureDetail = "文件尚未下载完成，签名与完整哈希暂不可用";
                    }
                }
                catch (Exception ex)
                {
                    result.Error = ex.Message;
                    features.Set("file.read_error", true);
                }
            }
            else
            {
                result.Error = "未定位到本地文件";
            }

            RuleResult rules = _rules.Evaluate(features);
            Verdict v = new Verdict();
            v.Score = rules.Score;
            v.Hash = result.Verdict.Hash ?? "";
            v.ProductName = product;
            v.Signature = result.Verdict.Signature;
            v.Signer = result.Verdict.Signer ?? "";
            v.CertThumbprint = result.Verdict.CertThumbprint ?? "";
            v.SignatureDetail = result.Verdict.SignatureDetail ?? "";
            v.Final = final && result.FileExists;

            RiskLevel level = RiskLevel.Analyzing;
            if (rules.HasHard)
            {
                level = rules.HardLevel;
            }
            else if (rules.Score >= 55)
            {
                level = RiskLevel.High;
            }
            else if (rules.Score >= 20)
            {
                level = RiskLevel.Suspicious;
            }
            else
            {
                level = RiskLevel.Safe;
            }

            if (!final)
            {
                // Provisional high is allowed only when there is already strong
                // evidence; otherwise stay in "analyzing".
                if (rules.HasHard && level >= RiskLevel.High)
                {
                    v.Level = level;
                    v.Confidence = "medium";
                }
                else if (level >= RiskLevel.High && rules.StrongCount >= 2)
                {
                    v.Level = RiskLevel.High;
                    v.Confidence = "medium";
                }
                else
                {
                    v.Level = RiskLevel.Analyzing;
                    v.Confidence = "low";
                }
                v.Final = false;
            }
            else
            {
                if (!result.ParseOk && level < RiskLevel.Suspicious)
                {
                    level = RiskLevel.Suspicious;
                    rules.Reasons.Add("文件结构未完整解析，证据不足，不能判定为安全");
                }
                if (level == RiskLevel.Safe && !result.FileExists)
                {
                    level = RiskLevel.Analyzing;
                }
                v.Level = level;
                v.Confidence = Confidence(level, rules, result);
            }

            List<string> reasons = CleanReasons(rules.Reasons, v.Level);
            if (reasons.Count == 0)
            {
                if (v.Level == RiskLevel.Safe) reasons.Add("未发现已知高风险特征（数字签名与安装包行为规则均未触发）");
                else if (v.Level == RiskLevel.Analyzing) reasons.Add("正在分析下载来源与文件内容");
                else reasons.Add("证据不足，建议查看详情");
            }
            v.Reasons = reasons.Take(3).ToList();
            v.Evidences = rules.Evidences.OrderByDescending(x => x.Weight).ThenBy(x => x.RuleId).Take(12).ToList();
            result.Verdict = v;
            return result;
        }

        private static void ApplySignature(FeatureSet f, SignatureInfo sig, bool known)
        {
            f.Set("signature.checked", true);
            f.Set("signature.status", sig.State.ToString().ToLowerInvariant());
            f.Set("signature.publisher", sig.Signer ?? "");
            f.Set("signature.thumbprint", sig.Thumbprint ?? "");
            f.Set("signature.unsigned", sig.State == SignatureState.Unsigned);
            f.Set("signature.invalid", sig.State == SignatureState.Invalid);
            f.Set("signature.revoked", sig.State == SignatureState.Revoked);
            f.Set("signature.trusted", sig.State == SignatureState.ValidTrusted);
            f.Set("signature.untrusted", sig.State == SignatureState.Untrusted);
            f.Set("signature.unknown", sig.State == SignatureState.Unknown);
        }

        private static void Merge(FeatureSet target, FeatureSet source)
        {
            foreach (KeyValuePair<string, object> kv in source.ToDictionary())
                target.Set(kv.Key, kv.Value);
        }

        private static List<string> CleanReasons(List<string> reasons, RiskLevel level)
        {
            List<string> result = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string r in reasons)
            {
                if (string.IsNullOrWhiteSpace(r)) continue;
                if (!seen.Add(r)) continue;
                result.Add(r);
            }
            // Suppression rules have no user-visible "risk"; they only lower score.
            return result;
        }

        private static string Confidence(RiskLevel level, RuleResult rules, AnalysisResult result)
        {
            if (level == RiskLevel.KnownPup) return "high";
            if (rules.HasHard && rules.HardLevel >= RiskLevel.High) return "high";
            if (level >= RiskLevel.High && rules.StrongCount >= 2) return "high";
            if (level >= RiskLevel.Suspicious) return "medium";
            if (result.ParseOk) return "high";
            return "low";
        }

        public HashEntry LookupHash(string sha)
        {
            return _hashes.Lookup(sha);
        }
    }
}
