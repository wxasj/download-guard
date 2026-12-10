using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace DlGuard.Core
{
    public class FileInspection
    {
        public FeatureSet Features { get; private set; }
        public string ProductName { get; set; }
        public string Kind { get; set; }
        public bool ParseOk { get; set; }
        public string ParseError { get; set; }

        public FileInspection()
        {
            Features = new FeatureSet();
            ProductName = "";
            Kind = "other";
            ParseOk = false;
            ParseError = "";
        }
    }

    public static class FileInspector
    {
        private sealed class SectionInfo
        {
            public uint VirtualAddress;
            public uint VirtualSize;
            public uint RawOffset;
            public uint RawSize;
        }

        public static FileInspection Inspect(string path, string suggestedName)
        {
            FileInspection result = new FileInspection();
            string ext = Path.GetExtension(suggestedName ?? path ?? "").ToLowerInvariant();
            result.Features.Set("file.extension", ext);
            result.Features.Set("file.high_priority", Tool.IsHighPriority(suggestedName ?? path));
            result.Features.Set("file.exists", File.Exists(path));
            if (!File.Exists(path)) return result;

            long length = 0;
            try { length = new FileInfo(path).Length; }
            catch { }
            result.Features.Set("file.size", length);

            byte[] head = ReadHead(path, 64 * 1024);
            bool isMsi = HasOleHeader(head) || ext == ".msi" || ext == ".msp";
            bool isPe = HasMzHeader(head) || ext == ".exe" || ext == ".scr" || ext == ".com" || ext == ".pif";
            bool isScript = Tool.IsScript(suggestedName ?? path);

            if (isMsi)
            {
                result.Kind = "msi";
                InspectMsi(path, result);
                return result;
            }
            if (isPe)
            {
                result.Kind = "pe";
                InspectPe(path, result);
                return result;
            }
            if (isScript)
            {
                result.Kind = "script";
                InspectScript(path, result);
                return result;
            }

            result.Kind = "other";
            result.ParseOk = true;
            result.Features.Set("file.kind", "other");
            AddCommonMetadata(path, result);
            return result;
        }

        private static void InspectPe(string path, FileInspection result)
        {
            result.Features.Set("file.kind", "pe");
            result.Features.Set("pe.valid", false);
            try
            {
                byte[] data = ReadHead(path, 16 * 1024 * 1024);
                if (data.Length < 64 || data[0] != (byte)'M' || data[1] != (byte)'Z')
                {
                    result.ParseError = "缺少有效的 MZ 头";
                    result.ParseOk = false;
                    AddCommonMetadata(path, result);
                    return;
                }
                int peOffset = BitConverter.ToInt32(data, 0x3C);
                if (peOffset <= 0 || peOffset + 24 >= data.Length ||
                    BitConverter.ToUInt32(data, peOffset) != 0x00004550)
                {
                    result.ParseError = "PE 头无效或文件不完整";
                    result.ParseOk = false;
                    AddCommonMetadata(path, result);
                    return;
                }

                ushort machine = BitConverter.ToUInt16(data, peOffset + 4);
                ushort sectionCount = BitConverter.ToUInt16(data, peOffset + 6);
                ushort optionalSize = BitConverter.ToUInt16(data, peOffset + 20);
                int optional = peOffset + 24;
                if (optional + optionalSize > data.Length || sectionCount > 96)
                {
                    result.ParseError = "PE 可选头或节表异常";
                    result.ParseOk = false;
                    AddCommonMetadata(path, result);
                    return;
                }

                bool pe32Plus = false;
                int dataDirOffset = 0;
                if (optionalSize >= 2)
                {
                    ushort magic = BitConverter.ToUInt16(data, optional);
                    pe32Plus = magic == 0x20b;
                    dataDirOffset = optional + (pe32Plus ? 112 : 96);
                }
                int sectionTable = optional + optionalSize;
                List<SectionInfo> sections = new List<SectionInfo>();
                uint lastRawEnd = 0;
                for (int i = 0; i < sectionCount; i++)
                {
                    int off = sectionTable + i * 40;
                    if (off + 40 > data.Length) break;
                    SectionInfo s = new SectionInfo();
                    s.VirtualSize = BitConverter.ToUInt32(data, off + 8);
                    s.VirtualAddress = BitConverter.ToUInt32(data, off + 12);
                    s.RawSize = BitConverter.ToUInt32(data, off + 16);
                    s.RawOffset = BitConverter.ToUInt32(data, off + 20);
                    sections.Add(s);
                    if (s.RawOffset + s.RawSize > lastRawEnd) lastRawEnd = s.RawOffset + s.RawSize;
                }

                result.Features.Set("pe.valid", true);
                result.Features.Set("pe.machine", machine);
                result.Features.Set("pe.section_count", sections.Count);
                result.ParseOk = true;
                AddCommonMetadata(path, result);

                double entropy = Entropy(data, Math.Min(data.Length, 4 * 1024 * 1024));
                result.Features.Set("pe.entropy", Math.Round(entropy, 2));
                result.Features.Set("pe.packed", entropy >= 7.2 && data.Length > 128 * 1024);

                long fileLength = new FileInfo(path).Length;
                result.Features.Set("pe.overlay", (fileLength - (long)lastRawEnd) > 1024 * 1024);

                // Import table names (best effort; malformed tables never fail the whole analysis).
                List<string> imports = ReadImports(data, sections, dataDirOffset, pe32Plus);
                result.Features.Set("pe.import_count", imports.Count);
                string importText = string.Join(",", imports.ToArray()).ToLowerInvariant();
                bool suspiciousImport =
                    importText.Contains("urldownloadtofile") || importText.Contains("winexec") ||
                    importText.Contains("shellexecute") || importText.Contains("createprocess") ||
                    importText.Contains("regsetvalue") || importText.Contains("createservice") ||
                    importText.Contains("schtasks") || importText.Contains("powershell");
                result.Features.Set("pe.suspicious_imports", suspiciousImport);

                int embedded = CountEmbeddedPe(data);
                result.Features.Set("pe.embedded_count", embedded);
                if (embedded >= 2) result.Features.Set("behavior.bundle_count", embedded);

                string strings = ExtractStrings(path, 16 * 1024 * 1024);
                string lowerStrings = strings.ToLowerInvariant();
                bool installerLike =
                    lowerStrings.Contains("nullsoft") || lowerStrings.Contains("inno setup") ||
                    lowerStrings.Contains("installshield") || lowerStrings.Contains("advanced installer") ||
                    lowerStrings.Contains("wix toolset") ||
                    Regex.IsMatch(lowerStrings, @"(?<![a-z])(msiexec|nsis)(?![a-z])");
                ApplyStringFeatures(strings, result.Features, false, installerLike);
            }
            catch (Exception ex)
            {
                result.ParseOk = false;
                result.ParseError = ex.Message;
                result.Features.Set("pe.parse_error", true);
                AddCommonMetadata(path, result);
            }
        }

        private static void InspectMsi(string path, FileInspection result)
        {
            result.Features.Set("file.kind", "msi");
            result.Features.Set("msi.valid", false);
            IntPtr db = IntPtr.Zero;
            try
            {
                uint open = MsiOpenDatabase(path, IntPtr.Zero, out db);
                if (open != 0 || db == IntPtr.Zero)
                {
                    result.ParseError = "无法以只读方式打开 MSI 数据库，错误码 " + open;
                    result.ParseOk = false;
                    AddCommonMetadata(path, result);
                    return;
                }
                result.Features.Set("msi.valid", true);
                result.ParseOk = true;
                AddCommonMetadata(path, result);

                Dictionary<string, string> props = QueryProperties(db, "Property");
                string product, manufacturer;
                props.TryGetValue("ProductName", out product);
                props.TryGetValue("Manufacturer", out manufacturer);
                if (!string.IsNullOrEmpty(product)) result.ProductName = product;
                result.Features.Set("msi.product_name", product ?? "");
                result.Features.Set("msi.manufacturer", manufacturer ?? "");
                string limitUi;
                if (props.TryGetValue("LIMITUI", out limitUi) && limitUi == "1")
                    result.Features.Set("msi.silent_property", true);
                string uiLevel;
                if (props.TryGetValue("UILevel", out uiLevel) && (uiLevel == "2" || uiLevel == "3"))
                    result.Features.Set("msi.silent_property", true);

                int customActions = QueryRowCount(db, "CustomAction");
                int shortcuts = QueryRowCount(db, "Shortcut");
                int services = QueryRowCount(db, "ServiceInstall");
                int binaries = QueryRowCount(db, "Binary");
                result.Features.Set("msi.custom_action_count", customActions);
                result.Features.Set("msi.shortcut_count", shortcuts);
                result.Features.Set("msi.service_count", services);
                result.Features.Set("msi.binary_count", binaries);
                if (shortcuts > 0) result.Features.Set("behavior.shortcut", true);
                if (services > 0) result.Features.Set("behavior.service", true);

                string registry = QueryAllStrings(db, "Registry");
                string custom = QueryAllStrings(db, "CustomAction");
                string all = (registry + " " + custom).ToLowerInvariant();
                if (all.Contains("\\run") || all.Contains("runonce") || all.Contains("startup") ||
                    all.Contains("schtasks") || all.Contains("currentversion\\run"))
                    result.Features.Set("behavior.startup", true);
                if (all.Contains("homepage") || all.Contains("searchpage") || all.Contains("newtab"))
                    result.Features.Set("behavior.browser_hijack", true);
                if (all.Contains("ad_popup") || all.Contains("advert") || all.Contains("popup"))
                    result.Features.Set("behavior.ad_module", true);
                if (all.Contains("desktop") || all.Contains(".lnk")) result.Features.Set("behavior.shortcut", true);
                if (all.Contains("powershell") || all.Contains("mshta") || all.Contains("urlcache"))
                    result.Features.Set("behavior.download_exec", true);
            }
            catch (Exception ex)
            {
                result.ParseOk = false;
                result.ParseError = ex.Message;
                result.Features.Set("msi.parse_error", true);
                AddCommonMetadata(path, result);
            }
            finally
            {
                if (db != IntPtr.Zero) MsiCloseHandle(db);
            }
        }

        private static void InspectScript(string path, FileInspection result)
        {
            result.Features.Set("file.kind", "script");
            try
            {
                string text = ReadText(path, 4 * 1024 * 1024);
                result.ParseOk = true;
                AddCommonMetadata(path, result);
                ApplyStringFeatures(text, result.Features, true, true);
                int bundle = Math.Min(10, Regex.Matches(text,
                    @"[A-Za-z0-9_.\-]+\.exe\b", RegexOptions.IgnoreCase).Count);
                if (bundle > 0) result.Features.Set("behavior.bundle_count", bundle);
            }
            catch (Exception ex)
            {
                result.ParseOk = false;
                result.ParseError = ex.Message;
                result.Features.Set("script.parse_error", true);
                AddCommonMetadata(path, result);
            }
        }

        private static void ApplyStringFeatures(string text, FeatureSet f, bool script, bool installerLike)
        {
            string t = (text ?? "").ToLowerInvariant();
            bool broad = script || installerLike;
            if (t.Contains("/silent") || t.Contains("/verysilent") || t.Contains("/qn") ||
                t.Contains("/quiet") || Regex.IsMatch(t, @"(^|\s)/s(\s|$)") ||
                t.Contains(" -silent") || t.Contains(" -quiet"))
                f.Set("behavior.silent_install", true);
            if ((broad && (t.Contains("runonce") || t.Contains("currentversion\\run"))) ||
                (script && (t.Contains("schtasks") || t.Contains("new-service") || t.Contains("createservice"))) ||
                (broad && script && (t.Contains("\\run") || t.Contains("startup"))))
                f.Set("behavior.startup", true);
            if (Regex.IsMatch(t, @"(?<![a-z])(ad_popup|adservice|popunder|doubleclick)(?![a-z])") ||
                (broad && (t.Contains("advert") || t.Contains("popup"))))
                f.Set("behavior.ad_module", true);
            if (broad && (t.Contains("homepage") || t.Contains("search provider") ||
                t.Contains("searchpage") || t.Contains("newtab") || t.Contains("startpage")))
                f.Set("behavior.browser_hijack", true);
            if (broad && (t.Contains(".lnk") || t.Contains("shcreateshortcut") ||
                t.Contains("ishelllink") || t.Contains("desktop shortcut")))
                f.Set("behavior.shortcut", true);
            if (t.Contains("urlcache") || t.Contains("bitsadmin") || t.Contains("downloadstring") ||
                t.Contains("downloadfile") || t.Contains("invoke-webrequest"))
                f.Set("behavior.download_exec", true);
            if (t.Contains("-encodedcommand") || Regex.IsMatch(t, @"powershell[^\r\n]*\s-enc(\s|$)"))
                f.Set("behavior.encoded_command", true);
            if (t.Contains("mshta") || t.Contains("wscript.shell")) f.Set("behavior.script_host", true);
            if (t.Contains("install") && t.Contains("bundle")) f.Set("behavior.bundle_keyword", true);
        }

        private static void AddCommonMetadata(string path, FileInspection result)
        {
            try
            {
                FileVersionInfo info = FileVersionInfo.GetVersionInfo(path);
                string product = info.ProductName;
                if (string.IsNullOrWhiteSpace(product)) product = info.FileDescription;
                if (string.IsNullOrWhiteSpace(product)) product = Path.GetFileNameWithoutExtension(path);
                result.ProductName = Tool.SanitizeFileName(product);
                result.Features.Set("file.product_name", result.ProductName);
                result.Features.Set("file.company_name", Tool.SanitizeFileName(info.CompanyName ?? ""));
                result.Features.Set("file.file_description", Tool.SanitizeFileName(info.FileDescription ?? ""));
            }
            catch
            {
                result.ProductName = Tool.SanitizeFileName(Path.GetFileNameWithoutExtension(path));
                result.Features.Set("file.product_name", result.ProductName);
            }
            result.Features.Set("file.kind", result.Kind);
        }

        private static byte[] ReadHead(string path, int max)
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                int len = (int)Math.Min(fs.Length, max);
                byte[] data = new byte[len];
                int offset = 0;
                while (offset < len)
                {
                    int read = fs.Read(data, offset, len - offset);
                    if (read <= 0) break;
                    offset += read;
                }
                if (offset < data.Length) Array.Resize(ref data, offset);
                return data;
            }
        }

        private static string ReadText(string path, int max)
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                int len = (int)Math.Min(fs.Length, max);
                byte[] data = new byte[len];
                int offset = 0;
                while (offset < len)
                {
                    int read = fs.Read(data, offset, len - offset);
                    if (read <= 0) break;
                    offset += read;
                }
                if (offset < data.Length) Array.Resize(ref data, offset);
                if (data.Length >= 2 && data[0] == 0xFF && data[1] == 0xFE) return Encoding.Unicode.GetString(data, 2, data.Length - 2);
                if (data.Length >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) return Encoding.UTF8.GetString(data, 3, data.Length - 3);
                return Encoding.UTF8.GetString(data);
            }
        }

        private static string ExtractStrings(string path, int max)
        {
            byte[] data = ReadHead(path, max);
            StringBuilder sb = new StringBuilder(Math.Min(512 * 1024, data.Length));
            StringBuilder ascii = new StringBuilder();
            for (int i = 0; i < data.Length; i++)
            {
                byte b = data[i];
                if (b >= 32 && b <= 126)
                {
                    ascii.Append((char)b);
                }
                else
                {
                    if (ascii.Length >= 4) sb.Append(ascii).Append('\n');
                    ascii.Length = 0;
                }
                if (sb.Length > 8 * 1024 * 1024) break;
            }
            if (ascii.Length >= 4) sb.Append(ascii);
            // UTF-16LE strings, enough for resource/version metadata and scripts.
            // Scan both byte alignments: .NET metadata string literals are not
            // guaranteed to start at an even file offset.
            for (int start = 0; start < 2; start++)
            {
                StringBuilder wide = new StringBuilder();
                for (int i = start; i + 1 < data.Length; i += 2)
                {
                    char c = (char)(data[i] | (data[i + 1] << 8));
                    if (c >= 32 && c <= 126)
                    {
                        wide.Append(c);
                    }
                    else
                    {
                        if (wide.Length >= 4) sb.Append(wide).Append('\n');
                        wide.Length = 0;
                    }
                    if (sb.Length > 10 * 1024 * 1024) break;
                }
                if (wide.Length >= 4) sb.Append(wide).Append('\n');
            }
            return sb.ToString();
        }

        private static double Entropy(byte[] data, int length)
        {
            if (length <= 0) return 0;
            long[] counts = new long[256];
            for (int i = 0; i < length; i++) counts[data[i]]++;
            double entropy = 0;
            for (int i = 0; i < 256; i++)
            {
                if (counts[i] == 0) continue;
                double p = (double)counts[i] / length;
                entropy -= p * Math.Log(p, 2);
            }
            return entropy;
        }

        private static bool HasMzHeader(byte[] data)
        {
            return data != null && data.Length >= 2 && data[0] == (byte)'M' && data[1] == (byte)'Z';
        }

        private static bool HasOleHeader(byte[] data)
        {
            return data != null && data.Length >= 8 && data[0] == 0xD0 && data[1] == 0xCF &&
                   data[2] == 0x11 && data[3] == 0xE0 && data[4] == 0xA1 && data[5] == 0xB1 &&
                   data[6] == 0x1A && data[7] == 0xE1;
        }

        private static int CountEmbeddedPe(byte[] data)
        {
            int count = 0;
            for (int i = 512; i + 64 < data.Length && count < 8; i += 512)
            {
                if (data[i] != (byte)'M' || data[i + 1] != (byte)'Z') continue;
                int lfanew = BitConverter.ToInt32(data, i + 0x3C);
                if (lfanew <= 0 || lfanew > 4096 || i + lfanew + 4 >= data.Length) continue;
                if (BitConverter.ToUInt32(data, i + lfanew) == 0x00004550) count++;
            }
            return count;
        }

        private static List<string> ReadImports(byte[] data, List<SectionInfo> sections, int dataDirOffset, bool pe32Plus)
        {
            List<string> names = new List<string>();
            try
            {
                if (dataDirOffset <= 0 || dataDirOffset + 8 * 2 > data.Length) return names;
                uint importRva = BitConverter.ToUInt32(data, dataDirOffset + 8);
                uint importSize = BitConverter.ToUInt32(data, dataDirOffset + 12);
                if (importRva == 0 || importSize == 0) return names;
                int importOffset = RvaToOffset(importRva, sections);
                if (importOffset <= 0) return names;
                for (int i = 0; i < 512; i++)
                {
                    int off = importOffset + i * 20;
                    if (off + 20 > data.Length) break;
                    uint nameRva = BitConverter.ToUInt32(data, off + 12);
                    if (nameRva == 0) break;
                    int nameOffset = RvaToOffset(nameRva, sections);
                    if (nameOffset <= 0 || nameOffset >= data.Length) continue;
                    string name = ReadCString(data, nameOffset, 256);
                    if (!string.IsNullOrEmpty(name)) names.Add(name);
                }
            }
            catch { }
            return names;
        }

        private static int RvaToOffset(uint rva, List<SectionInfo> sections)
        {
            foreach (SectionInfo s in sections)
            {
                if (rva >= s.VirtualAddress && rva < s.VirtualAddress + Math.Max(s.VirtualSize, s.RawSize))
                    return (int)(s.RawOffset + (rva - s.VirtualAddress));
            }
            return -1;
        }

        private static string ReadCString(byte[] data, int offset, int max)
        {
            StringBuilder sb = new StringBuilder();
            for (int i = offset; i < data.Length && i < offset + max; i++)
            {
                if (data[i] == 0) break;
                sb.Append((char)data[i]);
            }
            return sb.ToString();
        }

        // --------------------------- MSI API ---------------------------
        [DllImport("msi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint MsiOpenDatabase(string path, IntPtr persist, out IntPtr database);

        [DllImport("msi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint MsiDatabaseOpenView(IntPtr database, string query, out IntPtr view);

        [DllImport("msi.dll", SetLastError = true)]
        private static extern uint MsiViewExecute(IntPtr view, IntPtr record);

        [DllImport("msi.dll", SetLastError = true)]
        private static extern uint MsiViewFetch(IntPtr view, out IntPtr record);

        [DllImport("msi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint MsiRecordGetString(IntPtr record, uint field, StringBuilder value, ref uint length);

        [DllImport("msi.dll", SetLastError = true)]
        private static extern int MsiRecordGetFieldCount(IntPtr record);

        [DllImport("msi.dll", SetLastError = true)]
        private static extern uint MsiCloseHandle(IntPtr handle);

        private static Dictionary<string, string> QueryProperties(IntPtr db, string table)
        {
            Dictionary<string, string> dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            IntPtr view = IntPtr.Zero;
            try
            {
                uint open = MsiDatabaseOpenView(db, "SELECT * FROM `" + table + "`", out view);
                if (open != 0 || view == IntPtr.Zero) return dict;
                if (MsiViewExecute(view, IntPtr.Zero) != 0) return dict;
                for (int i = 0; i < 1000; i++)
                {
                    IntPtr record;
                    if (MsiViewFetch(view, out record) != 0 || record == IntPtr.Zero) break;
                    try
                    {
                        int fields = MsiRecordGetFieldCount(record);
                        if (fields >= 2)
                        {
                            string k = MsiString(record, 1);
                            string v = MsiString(record, 2);
                            if (!string.IsNullOrEmpty(k)) dict[k] = v;
                        }
                    }
                    finally { MsiCloseHandle(record); }
                }
            }
            catch { }
            finally { if (view != IntPtr.Zero) MsiCloseHandle(view); }
            return dict;
        }

        private static int QueryRowCount(IntPtr db, string table)
        {
            int count = 0;
            IntPtr view = IntPtr.Zero;
            try
            {
                uint open = MsiDatabaseOpenView(db, "SELECT * FROM `" + table + "`", out view);
                if (open != 0 || view == IntPtr.Zero) return 0;
                if (MsiViewExecute(view, IntPtr.Zero) != 0) return 0;
                for (int i = 0; i < 10000; i++)
                {
                    IntPtr record;
                    if (MsiViewFetch(view, out record) != 0 || record == IntPtr.Zero) break;
                    count++;
                    MsiCloseHandle(record);
                }
            }
            catch { }
            finally { if (view != IntPtr.Zero) MsiCloseHandle(view); }
            return count;
        }

        private static string QueryAllStrings(IntPtr db, string table)
        {
            StringBuilder sb = new StringBuilder();
            IntPtr view = IntPtr.Zero;
            try
            {
                uint open = MsiDatabaseOpenView(db, "SELECT * FROM `" + table + "`", out view);
                if (open != 0 || view == IntPtr.Zero) return "";
                if (MsiViewExecute(view, IntPtr.Zero) != 0) return "";
                for (int i = 0; i < 5000; i++)
                {
                    IntPtr record;
                    if (MsiViewFetch(view, out record) != 0 || record == IntPtr.Zero) break;
                    try
                    {
                        int fields = MsiRecordGetFieldCount(record);
                        for (int f = 1; f <= fields && f <= 32; f++)
                        {
                            sb.Append(MsiString(record, (uint)f)).Append(' ');
                        }
                    }
                    finally { MsiCloseHandle(record); }
                    if (sb.Length > 1024 * 1024) break;
                }
            }
            catch { }
            finally { if (view != IntPtr.Zero) MsiCloseHandle(view); }
            return sb.ToString();
        }

        private static string MsiString(IntPtr record, uint field)
        {
            uint length = 4096;
            StringBuilder sb = new StringBuilder((int)length);
            uint result = MsiRecordGetString(record, field, sb, ref length);
            if (result == 234 && length > 4096 && length < 1024 * 1024)
            {
                sb = new StringBuilder((int)length);
                MsiRecordGetString(record, field, sb, ref length);
            }
            return sb.ToString();
        }
    }
}
