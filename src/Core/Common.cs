using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Web.Script.Serialization;

namespace DlGuard.Core
{
    public enum RiskLevel
    {
        Analyzing = 0,
        Safe = 1,
        Suspicious = 2,
        High = 3,
        KnownPup = 4,
        Failed = 5
    }

    public enum SignatureState
    {
        NotChecked = 0,
        Unsigned = 1,
        ValidTrusted = 2,
        Untrusted = 3,
        Invalid = 4,
        Revoked = 5,
        Unknown = 6
    }

    public static class RiskText
    {
        public static string Of(RiskLevel level)
        {
            switch (level)
            {
                case RiskLevel.Safe: return "安全";
                case RiskLevel.Suspicious: return "可疑";
                case RiskLevel.High: return "高风险";
                case RiskLevel.KnownPup: return "已知流氓软件";
                case RiskLevel.Failed: return "分析失败";
                default: return "分析中";
            }
        }

        public static string Wire(RiskLevel level)
        {
            switch (level)
            {
                case RiskLevel.Safe: return "safe";
                case RiskLevel.Suspicious: return "suspicious";
                case RiskLevel.High: return "high";
                case RiskLevel.KnownPup: return "known_pup";
                case RiskLevel.Failed: return "failed";
                default: return "analyzing";
            }
        }

        public static RiskLevel Parse(string value)
        {
            if (string.IsNullOrEmpty(value)) return RiskLevel.Analyzing;
            switch (value.ToLowerInvariant())
            {
                case "safe": return RiskLevel.Safe;
                case "suspicious": return RiskLevel.Suspicious;
                case "high": return RiskLevel.High;
                case "known_pup": return RiskLevel.KnownPup;
                case "failed": return RiskLevel.Failed;
                default: return RiskLevel.Analyzing;
            }
        }

        public static string Signature(SignatureState state)
        {
            switch (state)
            {
                case SignatureState.ValidTrusted: return "有效且受信任";
                case SignatureState.Untrusted: return "证书链不受信任";
                case SignatureState.Invalid: return "签名无效";
                case SignatureState.Revoked: return "证书已吊销";
                case SignatureState.Unsigned: return "未签名";
                case SignatureState.Unknown: return "无法判定";
                default: return "未检查";
            }
        }
    }

    public class Evidence
    {
        public string Id { get; set; }
        public string Title { get; set; }
        public string RuleId { get; set; }
        public string Family { get; set; }
        public double Weight { get; set; }
        public string Detail { get; set; }

        public Evidence()
        {
            Id = "";
            Title = "";
            RuleId = "";
            Family = "";
            Detail = "";
        }

        public Evidence(string title, string ruleId, string family, double weight, string detail)
        {
            Id = Guid.NewGuid().ToString("N");
            Title = title;
            RuleId = ruleId;
            Family = family;
            Weight = weight;
            Detail = detail ?? "";
        }
    }

    public class Verdict
    {
        public RiskLevel Level { get; set; }
        public int Score { get; set; }
        public string Confidence { get; set; }
        public bool Final { get; set; }
        public string Hash { get; set; }
        public string ProductName { get; set; }
        public SignatureState Signature { get; set; }
        public string Signer { get; set; }
        public string CertThumbprint { get; set; }
        public string SignatureDetail { get; set; }
        public List<string> Reasons { get; set; }
        public List<Evidence> Evidences { get; set; }

        public Verdict()
        {
            Level = RiskLevel.Analyzing;
            Confidence = "low";
            Final = false;
            Hash = "";
            ProductName = "";
            Signer = "";
            CertThumbprint = "";
            SignatureDetail = "";
            Reasons = new List<string>();
            Evidences = new List<Evidence>();
        }
    }

    public class DownloadRecord
    {
        public string Id { get; set; }
        public string Browser { get; set; }
        public string Profile { get; set; }
        public long DownloadId { get; set; }
        public string Url { get; set; }
        public string FinalUrl { get; set; }
        public string Referrer { get; set; }
        public string FileName { get; set; }
        public string SuggestedPath { get; set; }
        public string Mime { get; set; }
        public long TotalBytes { get; set; }
        public long BytesReceived { get; set; }
        public string BrowserState { get; set; }
        public bool Complete { get; set; }
        public bool PathAttached { get; set; }
        public string CurrentPath { get; set; }
        public string FileId { get; set; }
        public string Decision { get; set; }
        public string Level { get; set; }
        public int Score { get; set; }
        public string Confidence { get; set; }
        public bool Final { get; set; }
        public string Hash { get; set; }
        public string ProductName { get; set; }
        public string Signer { get; set; }
        public string SignatureStatus { get; set; }
        public string SignatureDetail { get; set; }
        public string CertThumbprint { get; set; }
        public List<string> Reasons { get; set; }
        public List<Evidence> Evidences { get; set; }
        public string CreatedAt { get; set; }
        public string UpdatedAt { get; set; }
        public bool Prompted { get; set; }
        public bool RePrompted { get; set; }
        public bool Deleted { get; set; }
        public bool HasPreflightHard { get; set; }
        public bool AnalysisFailed { get; set; }
        public string Error { get; set; }

        public DownloadRecord()
        {
            Id = "dg_" + DateTime.UtcNow.ToString("yyyyMMddHHmmss") + "_" + Guid.NewGuid().ToString("N").Substring(0, 8);
            Browser = "";
            Profile = "";
            Url = "";
            FinalUrl = "";
            Referrer = "";
            FileName = "";
            SuggestedPath = "";
            Mime = "";
            BrowserState = "in_progress";
            Decision = "none";
            Level = "analyzing";
            Confidence = "low";
            Hash = "";
            ProductName = "";
            Signer = "";
            SignatureStatus = "not_checked";
            SignatureDetail = "";
            CertThumbprint = "";
            Reasons = new List<string>();
            Evidences = new List<Evidence>();
            CreatedAt = Tool.UtcNow();
            UpdatedAt = CreatedAt;
            Error = "";
        }

        public RiskLevel Risk
        {
            get { return RiskText.Parse(Level); }
        }

        public bool Pending
        {
            get { return Decision == "none" || Decision == "dismissed"; }
        }
    }

    public static class Tool
    {
        public static readonly Encoding Utf8NoBom = new UTF8Encoding(false);

        public static string UtcNow()
        {
            return DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
        }

        public static string LocalTime(string iso)
        {
            DateTime dt;
            if (DateTime.TryParse(iso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out dt))
            {
                return dt.ToLocalTime().ToString("MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
            }
            return iso ?? "";
        }

        public static string SanitizeFileName(string name)
        {
            if (string.IsNullOrEmpty(name)) return "";
            StringBuilder sb = new StringBuilder();
            foreach (char c in name)
            {
                if (c == '\r' || c == '\n' || c == '\t' || c == '\0') continue;
                if (char.IsControl(c)) continue;
                if (c == '\u202a' || c == '\u202b' || c == '\u202c' || c == '\u202d' ||
                    c == '\u202e' || c == '\u2066' || c == '\u2067' || c == '\u2068' ||
                    c == '\u2069' || c == '\u200e' || c == '\u200f' || c == '\u200b') continue;
                sb.Append(c);
            }
            string cleaned = sb.ToString().Trim();
            if (cleaned.Length > 160) cleaned = cleaned.Substring(0, 157) + "...";
            return cleaned;
        }

        public static string ShortPath(string path, int max)
        {
            if (string.IsNullOrEmpty(path)) return "";
            if (path.Length <= max) return path;
            int keep = Math.Max(8, (max - 3) / 2);
            return path.Substring(0, keep) + "..." + path.Substring(path.Length - keep);
        }

        public static string AppDataDir()
        {
            string overrideDir = Environment.GetEnvironmentVariable("DLGUARD_DATA_DIR");
            string dir = !string.IsNullOrEmpty(overrideDir)
                ? overrideDir
                : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DownloadGuard");
            Directory.CreateDirectory(dir);
            return dir;
        }

        public static string DataDir()
        {
            string dir = Path.Combine(AppDataDir(), "data");
            Directory.CreateDirectory(dir);
            return dir;
        }

        public static string LogDir()
        {
            string dir = Path.Combine(AppDataDir(), "logs");
            Directory.CreateDirectory(dir);
            return dir;
        }

        public static string ConfigPath(string name)
        {
            string local = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "config", name);
            if (File.Exists(local)) return local;
            string data = Path.Combine(DataDir(), name);
            if (File.Exists(data)) return data;
            return local;
        }

        public static string ConfigDir()
        {
            string updated = Path.Combine(DataDir(), "config");
            if (File.Exists(Path.Combine(updated, "rules.json"))) return updated;
            return Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "config");
        }

        public static string BaseDir()
        {
            return AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
        }

        public static bool IsHighPriority(string fileName)
        {
            string ext = Path.GetExtension(fileName ?? "").ToLowerInvariant();
            switch (ext)
            {
                case ".exe":
                case ".msi":
                case ".scr":
                case ".com":
                case ".pif":
                case ".bat":
                case ".cmd":
                case ".ps1":
                case ".vbs":
                case ".vbe":
                case ".js":
                case ".jse":
                case ".wsf":
                case ".wsh":
                case ".hta":
                    return true;
                default:
                    return false;
            }
        }

        public static bool IsScript(string fileName)
        {
            string ext = Path.GetExtension(fileName ?? "").ToLowerInvariant();
            switch (ext)
            {
                case ".bat":
                case ".cmd":
                case ".ps1":
                case ".vbs":
                case ".vbe":
                case ".js":
                case ".jse":
                case ".wsf":
                case ".wsh":
                case ".hta":
                case ".reg":
                    return true;
                default:
                    return false;
            }
        }

        public static string Sha256File(string path)
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(fs);
                StringBuilder sb = new StringBuilder(hash.Length * 2);
                foreach (byte b in hash) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
        }

        public static string FileId(string path)
        {
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    return Win32FileId.Get(fs.SafeFileHandle);
                }
            }
            catch
            {
                return "";
            }
        }
    }

    public static class Json
    {        private static readonly JavaScriptSerializer Serializer = Create();

        private static JavaScriptSerializer Create()
        {
            JavaScriptSerializer s = new JavaScriptSerializer();
            s.MaxJsonLength = 8 * 1024 * 1024;
            s.RecursionLimit = 64;
            return s;
        }

        public static string Serialize(object value)
        {
            return Serializer.Serialize(value);
        }

        public static T Deserialize<T>(string json)
        {
            return Serializer.Deserialize<T>(json);
        }

        public static Dictionary<string, object> ToObject(string json)
        {
            if (string.IsNullOrEmpty(json)) return new Dictionary<string, object>();
            return Serializer.Deserialize<Dictionary<string, object>>(json);
        }

        public static object Get(Dictionary<string, object> obj, string key)
        {
            if (obj == null || key == null) return null;
            object value;
            return obj.TryGetValue(key, out value) ? value : null;
        }

        public static Dictionary<string, object> GetObject(Dictionary<string, object> obj, string key)
        {
            object value = Get(obj, key);
            Dictionary<string, object> dict = value as Dictionary<string, object>;
            return dict ?? new Dictionary<string, object>();
        }

        public static string GetString(Dictionary<string, object> obj, string key, string fallback)
        {
            object value = Get(obj, key);
            if (value == null) return fallback;
            return Convert.ToString(value, CultureInfo.InvariantCulture) ?? fallback;
        }

        public static long GetLong(Dictionary<string, object> obj, string key, long fallback)
        {
            object value = Get(obj, key);
            if (value == null) return fallback;
            long n;
            if (value is long) return (long)value;
            if (value is int) return (int)value;
            if (value is decimal) return (long)(decimal)value;
            if (value is double) return (long)(double)value;
            if (long.TryParse(Convert.ToString(value, CultureInfo.InvariantCulture), out n)) return n;
            return fallback;
        }

        public static bool GetBool(Dictionary<string, object> obj, string key, bool fallback)
        {
            object value = Get(obj, key);
            if (value == null) return fallback;
            if (value is bool) return (bool)value;
            bool b;
            if (bool.TryParse(Convert.ToString(value, CultureInfo.InvariantCulture), out b)) return b;
            return fallback;
        }
    }

    public class FeatureSet
    {
        private readonly Dictionary<string, object> _values = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);

        public void Set(string key, object value)
        {
            _values[key] = value;
        }

        public bool Has(string key)
        {
            return _values.ContainsKey(key);
        }

        public object Get(string key)
        {
            object value;
            return _values.TryGetValue(key, out value) ? value : null;
        }

        public string GetString(string key, string fallback)
        {
            object value = Get(key);
            return value == null ? fallback : Convert.ToString(value, CultureInfo.InvariantCulture);
        }

        public bool GetBool(string key)
        {
            object value = Get(key);
            if (value is bool) return (bool)value;
            bool b;
            return value != null && bool.TryParse(Convert.ToString(value, CultureInfo.InvariantCulture), out b) && b;
        }

        public long GetLong(string key, long fallback)
        {
            object value = Get(key);
            if (value == null) return fallback;
            try { return Convert.ToInt64(value, CultureInfo.InvariantCulture); }
            catch { return fallback; }
        }

        public double GetDouble(string key, double fallback)
        {
            object value = Get(key);
            if (value == null) return fallback;
            try { return Convert.ToDouble(value, CultureInfo.InvariantCulture); }
            catch { return fallback; }
        }

        public Dictionary<string, object> ToDictionary()
        {
            return new Dictionary<string, object>(_values, StringComparer.OrdinalIgnoreCase);
        }
    }

    public static class Logger
    {
        private static readonly object Gate = new object();
        private static readonly string FilePath = Path.Combine(Tool.LogDir(), "agent.log");

        public static void Info(string message)
        {
            Write("INFO", message);
        }

        public static void Error(string message, Exception ex)
        {
            Write("ERROR", message + (ex == null ? "" : " :: " + ex.ToString()));
        }

        private static void Write(string level, string message)
        {
            try
            {
                lock (Gate)
                {
                    string line = Tool.UtcNow() + " [" + level + "] " + message + Environment.NewLine;
                    File.AppendAllText(FilePath, line, Tool.Utf8NoBom);
                }
            }
            catch
            {
                // Logging must never take down the process.
            }
        }
    }

    public static class FrameProtocol
    {
        public const int MaxFrameBytes = 256 * 1024;

        public static string ReadFrame(Stream stream)
        {
            byte[] lenBytes = ReadExact(stream, 4, true);
            if (lenBytes == null) return null;
            int length = BitConverter.ToInt32(lenBytes, 0);
            if (length <= 0 || length > MaxFrameBytes)
            {
                throw new InvalidDataException("Invalid frame length: " + length);
            }
            byte[] data = ReadExact(stream, length, false);
            return Encoding.UTF8.GetString(data);
        }

        public static void WriteFrame(Stream stream, string json)
        {
            byte[] data = Encoding.UTF8.GetBytes(json ?? "");
            if (data.Length > MaxFrameBytes) throw new InvalidDataException("Frame too large");
            byte[] len = BitConverter.GetBytes(data.Length);
            stream.Write(len, 0, 4);
            stream.Write(data, 0, data.Length);
            stream.Flush();
        }

        private static byte[] ReadExact(Stream stream, int count, bool allowEof)
        {
            byte[] buffer = new byte[count];
            int offset = 0;
            while (offset < count)
            {
                int read = stream.Read(buffer, offset, count - offset);
                if (read <= 0)
                {
                    if (allowEof && offset == 0) return null;
                    throw new EndOfStreamException("Unexpected end of stream");
                }
                offset += read;
            }
            return buffer;
        }
    }

    public static class Envelope
    {
        public static Dictionary<string, object> Make(string type, string recordId, object payload)
        {
            Dictionary<string, object> env = new Dictionary<string, object>();
            env["v"] = 1;
            env["id"] = Guid.NewGuid().ToString("N");
            env["type"] = type;
            env["ts"] = Tool.UtcNow();
            env["seq"] = 0;
            Dictionary<string, object> source = new Dictionary<string, object>();
            source["recordId"] = recordId ?? "";
            env["source"] = source;
            env["payload"] = payload ?? new Dictionary<string, object>();
            return env;
        }
    }

    public static class Win32FileId
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct BY_HANDLE_FILE_INFORMATION
        {
            public uint FileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
            public uint VolumeSerialNumber;
            public uint FileSizeHigh;
            public uint FileSizeLow;
            public uint NumberOfLinks;
            public uint FileIndexHigh;
            public uint FileIndexLow;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(
            Microsoft.Win32.SafeHandles.SafeFileHandle hFile,
            out BY_HANDLE_FILE_INFORMATION info);

        public static string Get(Microsoft.Win32.SafeHandles.SafeFileHandle handle)
        {
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(handle, out info)) return "";
            return info.VolumeSerialNumber.ToString("x8") + ":" +
                   info.FileIndexHigh.ToString("x8") + info.FileIndexLow.ToString("x8");
        }
    }
}
