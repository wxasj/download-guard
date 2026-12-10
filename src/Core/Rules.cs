using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace DlGuard.Core
{
    public class RuleCondition
    {
        public string Feature { get; set; }
        public string Op { get; set; }
        public object Value { get; set; }
        public List<RuleCondition> All { get; set; }
        public List<RuleCondition> Any { get; set; }
        public RuleCondition Not { get; set; }

        public RuleCondition()
        {
            All = new List<RuleCondition>();
            Any = new List<RuleCondition>();
        }

        public static RuleCondition From(Dictionary<string, object> dict)
        {
            RuleCondition c = new RuleCondition();
            c.Feature = Json.GetString(dict, "feature", "");
            c.Op = Json.GetString(dict, "op", "eq");
            c.Value = Json.Get(dict, "value");
            object all = Json.Get(dict, "all");
            object any = Json.Get(dict, "any");
            object not = Json.Get(dict, "not");
            IList allList = all as IList;
            IList anyList = any as IList;
            if (allList != null)
            {
                foreach (object o in allList)
                {
                    Dictionary<string, object> d = o as Dictionary<string, object>;
                    if (d != null) c.All.Add(From(d));
                }
            }
            if (anyList != null)
            {
                foreach (object o in anyList)
                {
                    Dictionary<string, object> d = o as Dictionary<string, object>;
                    if (d != null) c.Any.Add(From(d));
                }
            }
            if (not is Dictionary<string, object>) c.Not = From((Dictionary<string, object>)not);
            return c;
        }

        public bool Match(FeatureSet features)
        {
            if (All.Count > 0)
            {
                foreach (RuleCondition c in All) if (!c.Match(features)) return false;
                return true;
            }
            if (Any.Count > 0)
            {
                foreach (RuleCondition c in Any) if (c.Match(features)) return true;
                return false;
            }
            if (Not != null) return !Not.Match(features);

            if (string.IsNullOrEmpty(Feature)) return false;
            object actual = features.Get(Feature);
            if (actual == null) return false;

            string op = (Op ?? "eq").ToLowerInvariant();
            if (op == "eq") return Equal(actual, Value);
            if (op == "ne") return !Equal(actual, Value);
            if (op == "contains")
            {
                return Convert.ToString(actual, CultureInfo.InvariantCulture).IndexOf(
                    Convert.ToString(Value, CultureInfo.InvariantCulture), StringComparison.OrdinalIgnoreCase) >= 0;
            }
            if (op == "in")
            {
                IList list = Value as IList;
                if (list == null) return false;
                string a = Convert.ToString(actual, CultureInfo.InvariantCulture);
                foreach (object o in list)
                {
                    if (string.Equals(a, Convert.ToString(o, CultureInfo.InvariantCulture), StringComparison.OrdinalIgnoreCase)) return true;
                }
                return false;
            }
            if (op == "gte" || op == "lte")
            {
                double a, b;
                if (!TryNumber(actual, out a) || !TryNumber(Value, out b)) return false;
                return op == "gte" ? a >= b : a <= b;
            }
            return false;
        }

        private static bool Equal(object a, object b)
        {
            if (a is bool || b is bool)
            {
                return Convert.ToBoolean(a, CultureInfo.InvariantCulture) == Convert.ToBoolean(b, CultureInfo.InvariantCulture);
            }
            double na, nb;
            if (TryNumber(a, out na) && TryNumber(b, out nb)) return Math.Abs(na - nb) < 0.00001;
            return string.Equals(Convert.ToString(a, CultureInfo.InvariantCulture),
                                 Convert.ToString(b, CultureInfo.InvariantCulture),
                                 StringComparison.OrdinalIgnoreCase);
        }

        private static bool TryNumber(object value, out double result)
        {
            result = 0;
            if (value == null) return false;
            if (value is bool) return false;
            return double.TryParse(Convert.ToString(value, CultureInfo.InvariantCulture),
                                   NumberStyles.Any, CultureInfo.InvariantCulture, out result);
        }
    }

    public class Rule
    {
        public string Id { get; set; }
        public string Kind { get; set; }
        public RiskLevel Level { get; set; }
        public double Weight { get; set; }
        public string Family { get; set; }
        public double Confidence { get; set; }
        public string Reason { get; set; }
        public RuleCondition Condition { get; set; }
        public string Version { get; set; }
    }

    public class RuleResult
    {
        public bool HasHard { get; set; }
        public RiskLevel HardLevel { get; set; }
        public int Score { get; set; }
        public int StrongCount { get; set; }
        public List<Evidence> Evidences { get; set; }
        public List<string> Reasons { get; set; }

        public RuleResult()
        {
            Evidences = new List<Evidence>();
            Reasons = new List<string>();
        }
    }

    public class RuleSet
    {
        public string Version { get; private set; }
        public List<Rule> Rules { get; private set; }
        private readonly Dictionary<string, double> _familyCaps;

        private RuleSet()
        {
            Rules = new List<Rule>();
            Version = "unknown";
            _familyCaps = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
            _familyCaps["trust"] = 40;
            _familyCaps["behavior"] = 55;
            _familyCaps["source"] = 25;
            _familyCaps["structure"] = 25;
        }

        public static RuleSet Load(string path)
        {
            RuleSet set = new RuleSet();
            if (!File.Exists(path)) return set;
            Dictionary<string, object> root = Json.ToObject(File.ReadAllText(path, Encoding.UTF8));
            set.Version = Json.GetString(root, "version", "unknown");
            object caps = Json.Get(root, "familyCaps");
            if (caps is Dictionary<string, object>)
            {
                foreach (KeyValuePair<string, object> kv in (Dictionary<string, object>)caps)
                {
                    double cap;
                    if (double.TryParse(Convert.ToString(kv.Value, CultureInfo.InvariantCulture), out cap))
                        set._familyCaps[kv.Key] = cap;
                }
            }
            AddRules(set, Json.Get(root, "hard"), "hard");
            AddRules(set, Json.Get(root, "score"), "score");
            AddRules(set, Json.Get(root, "suppress"), "suppress");
            return set;
        }

        private static void AddRules(RuleSet set, object raw, string kind)
        {
            IList list = raw as IList;
            if (list == null) return;
            foreach (object o in list)
            {
                Dictionary<string, object> d = o as Dictionary<string, object>;
                if (d == null) continue;
                Rule r = new Rule();
                r.Id = Json.GetString(d, "id", "rule." + set.Rules.Count);
                r.Kind = kind;
                r.Level = RiskText.Parse(Json.GetString(d, "level", "high"));
                r.Weight = Json.GetLong(d, "weight", 0);
                r.Family = Json.GetString(d, "family", "structure");
                r.Confidence = 1.0;
                object conf = Json.Get(d, "confidence");
                if (conf != null)
                {
                    double v;
                    if (double.TryParse(Convert.ToString(conf, CultureInfo.InvariantCulture), NumberStyles.Any, CultureInfo.InvariantCulture, out v)) r.Confidence = v;
                }
                r.Reason = Json.GetString(d, "reason", r.Id);
                r.Version = Json.GetString(d, "version", set.Version);
                r.Condition = RuleCondition.From(d);
                set.Rules.Add(r);
            }
        }

        public RuleResult Evaluate(FeatureSet features)
        {
            RuleResult result = new RuleResult();
            result.StrongCount = CountStrong(features);
            features.Set("behavior.strong_count", result.StrongCount);
            features.Set("behavior.any", result.StrongCount > 0);

            // Hard rules first. Highest severity wins, but all matching hard rules are kept.
            foreach (Rule rule in Rules.Where(x => x.Kind == "hard"))
            {
                if (rule.Condition.Match(features))
                {
                    if (!result.HasHard || rule.Level > result.HardLevel) result.HardLevel = rule.Level;
                    result.HasHard = true;
                    string reason = Expand(rule.Reason, features);
                    result.Reasons.Add(reason);
                    result.Evidences.Add(new Evidence(reason, rule.Id, rule.Family, 100, reason));
                }
            }

            Dictionary<string, double> familyUsed = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            double score = 0;
            foreach (Rule rule in Rules.Where(x => x.Kind == "score" || x.Kind == "suppress"))
            {
                if (!rule.Condition.Match(features)) continue;
                if (seen.Contains(rule.Id)) continue;
                seen.Add(rule.Id);

                double cap = 100;
                _familyCaps.TryGetValue(rule.Family ?? "structure", out cap);
                double used;
                familyUsed.TryGetValue(rule.Family ?? "structure", out used);

                double points = rule.Weight * rule.Confidence;
                if (rule.Kind == "score" && points > 0)
                {
                    points = Math.Min(points, Math.Max(0, cap - used));
                }
                familyUsed[rule.Family ?? "structure"] = used + points;
                score += points;

                if (rule.Kind == "score" && points != 0)
                {
                    string reason = Expand(rule.Reason, features);
                    result.Reasons.Add(reason);
                    result.Evidences.Add(new Evidence(reason, rule.Id, rule.Family, points, reason));
                }
            }
            result.Score = score < 0 ? 0 : (score > 100 ? 100 : (int)Math.Round(score));
            return result;
        }

        private static int CountStrong(FeatureSet f)
        {
            int n = 0;
            if (f.GetBool("behavior.silent_install")) n++;
            if (f.GetLong("behavior.bundle_count", 0) >= 2) n++;
            if (f.GetBool("behavior.startup")) n++;
            if (f.GetBool("behavior.ad_module")) n++;
            if (f.GetBool("behavior.browser_hijack")) n++;
            if (f.GetBool("behavior.service")) n++;
            return n;
        }

        private static string Expand(string text, FeatureSet features)
        {
            if (string.IsNullOrEmpty(text) || text.IndexOf('{') < 0) return text;
            return Regex.Replace(text, @"\{([a-zA-Z0-9_.]+)\}", delegate(Match m)
            {
                object value = features.Get(m.Groups[1].Value);
                return value == null ? "" : Convert.ToString(value, CultureInfo.InvariantCulture);
            });
        }
    }

    public class HashEntry
    {
        public string Sha256 { get; set; }
        public string Name { get; set; }
        public string Category { get; set; }
        public string Reason { get; set; }
        public string FirstSeen { get; set; }
        public string Source { get; set; }
    }

    public class HashDatabase
    {
        public string Version { get; private set; }
        private readonly Dictionary<string, HashEntry> _bySha;

        private HashDatabase()
        {
            Version = "empty";
            _bySha = new Dictionary<string, HashEntry>(StringComparer.OrdinalIgnoreCase);
        }

        public static HashDatabase Load(string path)
        {
            HashDatabase db = new HashDatabase();
            if (!File.Exists(path)) return db;
            Dictionary<string, object> root = Json.ToObject(File.ReadAllText(path, Encoding.UTF8));
            db.Version = Json.GetString(root, "version", "unknown");
            IList entries = Json.Get(root, "entries") as IList;
            if (entries != null)
            {
                foreach (object o in entries)
                {
                    Dictionary<string, object> d = o as Dictionary<string, object>;
                    if (d == null) continue;
                    HashEntry e = new HashEntry();
                    e.Sha256 = Json.GetString(d, "sha256", "").ToLowerInvariant();
                    e.Name = Json.GetString(d, "name", "Unknown");
                    e.Category = Json.GetString(d, "category", "pup");
                    e.Reason = Json.GetString(d, "reason", "完整文件哈希命中本地已知流氓软件库");
                    e.FirstSeen = Json.GetString(d, "firstSeen", "");
                    e.Source = Json.GetString(d, "source", "");
                    if (e.Sha256.Length == 64) db._bySha[e.Sha256] = e;
                }
            }
            return db;
        }

        public HashEntry Lookup(string sha256)
        {
            if (string.IsNullOrEmpty(sha256)) return null;
            HashEntry e;
            return _bySha.TryGetValue(sha256, out e) ? e : null;
        }
    }

    public class UrlIntel
    {
        private readonly List<string> _badDomains = new List<string>();
        private readonly List<string> _keywords = new List<string>();
        public string Version { get; private set; }

        private UrlIntel() { Version = "unknown"; }

        public static UrlIntel Load(string path)
        {
            UrlIntel intel = new UrlIntel();
            if (!File.Exists(path)) return intel;
            Dictionary<string, object> root = Json.ToObject(File.ReadAllText(path, Encoding.UTF8));
            intel.Version = Json.GetString(root, "version", "unknown");
            AddStrings(intel._badDomains, Json.Get(root, "badDomains"));
            AddStrings(intel._keywords, Json.Get(root, "suspiciousKeywords"));
            return intel;
        }

        private static void AddStrings(List<string> target, object raw)
        {
            IList list = raw as IList;
            if (list == null) return;
            foreach (object o in list)
            {
                string s = Convert.ToString(o, CultureInfo.InvariantCulture);
                if (!string.IsNullOrWhiteSpace(s)) target.Add(s.Trim().ToLowerInvariant());
            }
        }

        public FeatureSet Analyze(string url, string fileName, string mime)
        {
            FeatureSet f = new FeatureSet();
            Uri uri;
            bool valid = Uri.TryCreate(url ?? "", UriKind.Absolute, out uri);
            f.Set("url.valid", valid);
            f.Set("url.bad_campaign", false);
            f.Set("url.ip_literal", false);
            f.Set("url.suspicious_keyword", false);
            f.Set("url.https", false);
            f.Set("url.punycode", false);
            f.Set("source.domain", "");
            if (valid)
            {
                string host = uri.Host.ToLowerInvariant();
                f.Set("url.https", uri.Scheme == Uri.UriSchemeHttps);
                f.Set("source.domain", host);
                IPAddress ip;
                f.Set("url.ip_literal", IPAddress.TryParse(host, out ip));
                f.Set("url.punycode", host.StartsWith("xn--", StringComparison.OrdinalIgnoreCase) ||
                                      host.Contains(".xn--"));
                foreach (string domain in _badDomains)
                {
                    if (host == domain || host.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase))
                    {
                        f.Set("url.bad_campaign", true);
                        f.Set("url.bad_domain", domain);
                        break;
                    }
                }
            }

            string lower = ((url ?? "") + " " + (fileName ?? "")).ToLowerInvariant();
            foreach (string kw in _keywords)
            {
                if (lower.Contains(kw))
                {
                    f.Set("url.suspicious_keyword", true);
                    f.Set("url.keyword", kw);
                    break;
                }
            }

            string ext = Path.GetExtension(fileName ?? "").ToLowerInvariant();
            f.Set("file.extension", ext);
            f.Set("file.high_priority", Tool.IsHighPriority(fileName));
            f.Set("file.double_extension", Regex.IsMatch(fileName ?? "",
                @"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp4|zip|rar)\s*\.(exe|scr|bat|cmd|msi|com|pif|hta|js|vbs)$",
                RegexOptions.IgnoreCase));
            bool mimeMismatch = false;
            string ml = (mime ?? "").ToLowerInvariant();
            if ((ext == ".exe" || ext == ".msi" || ext == ".scr" || ext == ".bat" || ext == ".cmd" || ext == ".hta")
                && (ml.StartsWith("text/") || ml.StartsWith("image/") || ml.Contains("html"))) mimeMismatch = true;
            f.Set("file.mime_mismatch", mimeMismatch);
            return f;
        }
    }
}
