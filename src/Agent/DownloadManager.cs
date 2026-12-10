using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using DlGuard.Core;

namespace DlGuard.Agent
{
    public class DownloadManager
    {
        private readonly RecordStore _store;
        private readonly Analyzer _analyzer;
        private readonly AgentRuntime _runtime;
        private readonly object _gate = new object();
        private readonly Dictionary<string, DownloadRecord> _active = new Dictionary<string, DownloadRecord>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, PipeClient> _clients = new Dictionary<string, PipeClient>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, ManualResetEventSlim> _cancelEvents = new Dictionary<string, ManualResetEventSlim>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, long> _lastSize = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, int> _stableCount = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, DateTime> _lastPartial = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _analyzing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private volatile bool _running;
        private Thread _worker;

        public DownloadManager(RecordStore store, Analyzer analyzer, AgentRuntime runtime)
        {
            _store = store;
            _analyzer = analyzer;
            _runtime = runtime;
        }

        public void Start()
        {
            _running = true;
            _worker = new Thread(WorkerLoop);
            _worker.IsBackground = true;
            _worker.Start();
        }

        public void Stop()
        {
            _running = false;
        }

        public void OnCreated(PipeClient client, Dictionary<string, object> source, Dictionary<string, object> payload)
        {
            string browser = Json.GetString(source, "browser", client.Browser);
            string profile = Json.GetString(source, "profile", client.Profile);
            long downloadId = Json.GetLong(source, "downloadId", Json.GetLong(payload, "downloadId", 0));
            DownloadRecord existing = FindByDownload(browser, profile, downloadId);
            if (existing != null)
            {
                UpdateFromPayload(existing, payload);
                _store.Upsert(existing);
                MapClient(existing.Id, client);
                return;
            }

            DownloadRecord record = new DownloadRecord();
            record.Browser = browser;
            record.Profile = profile;
            record.DownloadId = downloadId;
            UpdateFromPayload(record, payload);
            if (string.IsNullOrEmpty(record.FileName))
                record.FileName = Path.GetFileName(record.SuggestedPath ?? "");
            if (string.IsNullOrEmpty(record.FileName)) record.FileName = "下载文件";
            record.FileName = Tool.SanitizeFileName(record.FileName);
            if (string.IsNullOrEmpty(record.ProductName)) record.ProductName = Path.GetFileNameWithoutExtension(record.FileName);
            if (record.TotalBytes < 0) record.TotalBytes = 0;
            if (record.BytesReceived < 0) record.BytesReceived = 0;

            lock (_gate) _active[record.Id] = record;
            MapClient(record.Id, client);
            client.Browser = browser;
            client.Profile = profile;
            _store.Upsert(record);
            _store.Audit(record.Id, "download.created", record.FileName + " | " + record.Url);
            Logger.Info("Created " + record.Id + " " + record.Browser + "/" + record.DownloadId + " " + record.FileName);
            Dictionary<string, object> ack = new Dictionary<string, object>();
            ack["recordId"] = record.Id;
            ack["fileName"] = record.FileName;
            client.Send(Envelope.Make("download.ack", record.Id, ack));

            // t0 preflight: source/name/MIME only, no full hash yet.
            QueueAnalysis(record, false);
        }

        public void OnChanged(PipeClient client, Dictionary<string, object> source, Dictionary<string, object> payload)
        {
            DownloadRecord record = FindBySource(source, payload);
            if (record == null) return;
            UpdateFromPayload(record, payload);
            _store.Upsert(record);
            MapClient(record.Id, client);
            if (record.BrowserState == "complete" || record.Complete)
            {
                record.Complete = true;
                _store.Upsert(record);
                QueueAnalysis(record, true);
            }
        }

        public void OnCompleted(PipeClient client, Dictionary<string, object> source, Dictionary<string, object> payload)
        {
            DownloadRecord record = FindBySource(source, payload);
            if (record == null)
            {
                OnCreated(client, source, payload);
                record = FindBySource(source, payload);
                if (record == null) return;
            }
            UpdateFromPayload(record, payload);
            record.Complete = true;
            record.BrowserState = "complete";
            _store.Upsert(record);
            MapClient(record.Id, client);
            Logger.Info("Complete " + record.Id + " " + record.FileName);
            QueueAnalysis(record, true);
        }

        public void OnErased(PipeClient client, Dictionary<string, object> source, Dictionary<string, object> payload)
        {
            DownloadRecord record = FindBySource(source, payload);
            if (record == null) return;
            record.BrowserState = "erased";
            _store.Upsert(record);
            if (_runtime.Ui != null) _runtime.Ui.ClosePrompt(record);
            _store.Audit(record.Id, "download.erased", "浏览器移除下载记录");
        }

        public void OnCancelAck(string recordId)
        {
            if (string.IsNullOrEmpty(recordId)) return;
            lock (_gate)
            {
                ManualResetEventSlim ev;
                if (_cancelEvents.TryGetValue(recordId, out ev)) ev.Set();
            }
        }

        public void Keep(DownloadRecord record)
        {
            if (record == null) return;
            record.Decision = "keep";
            record.UpdatedAt = Tool.UtcNow();
            _store.Upsert(record);
            _store.Audit(record.Id, "decision.keep", record.FileName + " | " + record.Level);
            Logger.Info("Keep " + record.Id);
        }

        public void Dismiss(DownloadRecord record)
        {
            if (record == null) return;
            record.Decision = "dismissed";
            record.UpdatedAt = Tool.UtcNow();
            _store.Upsert(record);
            _store.Audit(record.Id, "prompt.dismissed", record.FileName + " | " + record.Level);
        }

        public void DeleteAsync(DownloadRecord record, Action<bool, string> completed)
        {
            if (record == null)
            {
                if (completed != null) completed(false, "记录不存在");
                return;
            }
            record.Decision = "delete";
            _store.Upsert(record);
            _store.Audit(record.Id, "decision.delete.request", record.FileName + " | " + record.Level);

            ThreadPool.QueueUserWorkItem(delegate(object state)
            {
                bool ok = false;
                string error = "";
                try
                {
                    PipeClient client = ClientFor(record.Id);
                    if (!record.Complete && client != null)
                    {
                        ManualResetEventSlim wait = new ManualResetEventSlim(false);
                        lock (_gate) _cancelEvents[record.Id] = wait;
                        Dictionary<string, object> p = new Dictionary<string, object>();
                        p["recordId"] = record.Id;
                        p["browser"] = record.Browser;
                        p["downloadId"] = record.DownloadId;
                        client.Send(Envelope.Make("cancel.request", record.Id, p));
                        wait.Wait(5000);
                        lock (_gate) _cancelEvents.Remove(record.Id);
                    }

                    // Give the browser a moment to release a temporary file.
                    for (int i = 0; i < 10; i++)
                    {
                        if (!record.PathAttached || string.IsNullOrEmpty(record.CurrentPath) || !File.Exists(record.CurrentPath)) break;
                        Thread.Sleep(300);
                    }

                    if (record.PathAttached && !string.IsNullOrEmpty(record.CurrentPath) && File.Exists(record.CurrentPath))
                    {
                        ok = DeleteFileSafely(record, out error);
                    }
                    else if (!record.PathAttached)
                    {
                        if (record.Complete)
                        {
                            ok = false;
                            error = "下载已完成，但尚未定位到本地文件；请在下载目录中手动检查";
                        }
                        else if (client == null)
                        {
                            ok = false;
                            error = "尚未定位到本地文件，且扩展未连接；请在浏览器中取消下载";
                        }
                        else
                        {
                            ok = true;
                            error = "已请求浏览器取消下载；未定位到可删除的本地文件";
                        }
                    }
                    else
                    {
                        ok = true;
                        error = "文件已不存在（可能已被浏览器清理）";
                    }

                    if (ok)
                    {
                        record.Deleted = true;
                        record.UpdatedAt = Tool.UtcNow();
                        _store.Upsert(record);
                        _store.Audit(record.Id, "decision.delete.done", error);
                        Logger.Info("Deleted " + record.Id + " " + record.CurrentPath);
                    }
                    else
                    {
                        _store.Audit(record.Id, "decision.delete.failed", error);
                        Logger.Info("Delete failed " + record.Id + " " + error);
                    }
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                    Logger.Error("Delete failed", ex);
                }
                if (completed != null)
                {
                    try { completed(ok, error); } catch { }
                }
            });
        }

        private bool DeleteFileSafely(DownloadRecord record, out string error)
        {
            error = "";
            try
            {
                string path = Path.GetFullPath(record.CurrentPath);
                if (string.IsNullOrEmpty(path) || Directory.Exists(path))
                {
                    error = "目标不是普通文件";
                    return false;
                }
                if (!File.Exists(path))
                {
                    error = "文件已不存在";
                    return true;
                }
                FileAttributes attributes = File.GetAttributes(path);
                if ((attributes & FileAttributes.ReparsePoint) != 0)
                {
                    error = "拒绝删除重解析点/符号链接";
                    return false;
                }
                if (!string.IsNullOrEmpty(record.FileId))
                {
                    string current = Tool.FileId(path);
                    if (!string.Equals(current, record.FileId, StringComparison.OrdinalIgnoreCase))
                    {
                        error = "文件身份已变化，拒绝删除";
                        return false;
                    }
                }
                File.Delete(path);
                if (File.Exists(path))
                {
                    error = "删除后文件仍然存在";
                    return false;
                }
                error = "文件已删除";
                return true;
            }
            catch (Exception ex)
            {
                error = "删除失败：" + ex.Message;
                return false;
            }
        }

        private void QueueAnalysis(DownloadRecord record, bool final)
        {
            ThreadPool.QueueUserWorkItem(delegate(object state)
            {
                try { AnalyzeNow(record, final); }
                catch (Exception ex) { Logger.Error("Analysis task failed", ex); }
            });
        }

        private void AnalyzeNow(DownloadRecord record, bool final)
        {
            if (record == null) return;
            lock (_gate)
            {
                if (record.Deleted || _analyzing.Contains(record.Id)) return;
                _analyzing.Add(record.Id);
            }
            try
            {
                AnalyzeCore(record, final);
            }
            finally
            {
                lock (_gate) _analyzing.Remove(record.Id);
            }
        }

        private void AnalyzeCore(DownloadRecord record, bool final)
        {
            bool wasFinal = record.Final;
            RiskLevel oldLevel = record.Risk;
            AnalysisResult result;
            try
            {
                result = _analyzer.Analyze(record, final);
            }
            catch (Exception ex)
            {
                Logger.Error("Analyzer threw", ex);
                record.AnalysisFailed = true;
                record.Error = ex.Message;
                record.Level = RiskText.Wire(RiskLevel.Failed);
                record.Final = false;
                _store.Upsert(record);
                return;
            }

            record.Level = RiskText.Wire(result.Verdict.Level);
            record.Score = result.Verdict.Score;
            record.Confidence = result.Verdict.Confidence;
            record.Final = result.Verdict.Final;
            record.Hash = result.Verdict.Hash ?? "";
            if (!string.IsNullOrEmpty(result.ProductName)) record.ProductName = result.ProductName;
            record.Signer = result.Verdict.Signer ?? "";
            record.SignatureStatus = result.Verdict.Signature.ToString();
            record.SignatureDetail = result.Verdict.SignatureDetail ?? "";
            record.CertThumbprint = result.Verdict.CertThumbprint ?? "";
            record.Reasons = result.Verdict.Reasons ?? new List<string>();
            record.Evidences = result.Verdict.Evidences ?? new List<Evidence>();
            record.AnalysisFailed = result.Verdict.Level == RiskLevel.Failed;
            record.Error = result.Error ?? "";
            record.UpdatedAt = Tool.UtcNow();
            _store.Upsert(record);
            SendVerdict(record);
            if (_runtime.Ui != null) _runtime.Ui.RefreshHistory();

            Logger.Info("Verdict " + record.Id + " " + record.Level + "/" + record.Score + " final=" + record.Final + " " + record.FileName);
            if (ShouldPrompt(record, wasFinal, oldLevel))
            {
                record.Prompted = true;
                if (wasFinal || record.RePrompted) record.RePrompted = true;
                _store.Upsert(record);
                if (_runtime.Ui != null) _runtime.Ui.ShowPrompt(record);
            }
        }

        private bool ShouldPrompt(DownloadRecord record, bool wasFinal, RiskLevel oldLevel)
        {
            RiskLevel level = record.Risk;
            if (level != RiskLevel.High && level != RiskLevel.KnownPup) return false;
            if (record.Deleted) return false;

            if (record.Decision == "keep")
            {
                // A user who kept a provisional result gets one final-evidence warning.
                return record.Final && !wasFinal && !record.RePrompted;
            }
            if (record.Decision == "dismissed")
            {
                return record.Final && !wasFinal && !record.RePrompted;
            }
            if (!record.Prompted) return true;
            if (record.Final && !wasFinal && !record.RePrompted) return true;
            return false;
        }

        private void SendVerdict(DownloadRecord record)
        {
            PipeClient client = ClientFor(record.Id);
            if (client == null) return;
            Dictionary<string, object> p = new Dictionary<string, object>();
            p["recordId"] = record.Id;
            p["fileName"] = record.FileName;
            p["level"] = record.Level;
            p["score"] = record.Score;
            p["confidence"] = record.Confidence;
            p["final"] = record.Final;
            p["reasons"] = record.Reasons.ToArray();
            p["hash"] = record.Hash;
            p["signature"] = record.SignatureStatus;
            p["signatureDetail"] = record.SignatureDetail;
            p["decision"] = record.Decision;
            client.Send(Envelope.Make("verdict.push", record.Id, p));
        }

        private void UpdateFromPayload(DownloadRecord record, Dictionary<string, object> payload)
        {
            string url = Json.GetString(payload, "url", record.Url);
            if (!string.IsNullOrEmpty(url)) record.Url = url;
            string finalUrl = Json.GetString(payload, "finalUrl", record.FinalUrl);
            if (!string.IsNullOrEmpty(finalUrl)) record.FinalUrl = finalUrl;
            string referrer = Json.GetString(payload, "referrer", record.Referrer);
            if (!string.IsNullOrEmpty(referrer)) record.Referrer = referrer;
            string mime = Json.GetString(payload, "mime", record.Mime);
            if (!string.IsNullOrEmpty(mime)) record.Mime = mime;
            long total = Json.GetLong(payload, "totalBytes", record.TotalBytes);
            if (total > 0) record.TotalBytes = total;
            long received = Json.GetLong(payload, "bytesReceived", record.BytesReceived);
            if (received >= 0) record.BytesReceived = received;
            string state = Json.GetString(payload, "state", record.BrowserState);
            if (!string.IsNullOrEmpty(state)) record.BrowserState = state;
            if (state == "complete") record.Complete = true;

            string filename = Json.GetString(payload, "filename", "");
            if (!string.IsNullOrEmpty(filename))
            {
                if (Path.IsPathRooted(filename))
                {
                    record.SuggestedPath = filename;
                    record.FileName = Tool.SanitizeFileName(Path.GetFileName(filename));
                }
                else
                {
                    record.FileName = Tool.SanitizeFileName(filename);
                }
            }
            if (string.IsNullOrEmpty(record.FileName)) record.FileName = Path.GetFileName(record.SuggestedPath ?? "");
            if (string.IsNullOrEmpty(record.FileName)) record.FileName = "下载文件";
        }

        private DownloadRecord FindBySource(Dictionary<string, object> source, Dictionary<string, object> payload)
        {
            string browser = Json.GetString(source, "browser", "");
            string profile = Json.GetString(source, "profile", "");
            long id = Json.GetLong(source, "downloadId", Json.GetLong(payload, "downloadId", 0));
            return FindByDownload(browser, profile, id);
        }

        private DownloadRecord FindByDownload(string browser, string profile, long downloadId)
        {
            lock (_gate)
            {
                DownloadRecord found = _active.Values.FirstOrDefault(x =>
                    x.DownloadId == downloadId &&
                    string.Equals(x.Browser ?? "", browser ?? "", StringComparison.OrdinalIgnoreCase));
                if (found != null) return found;
            }
            return _store.All().FirstOrDefault(x =>
                x.DownloadId == downloadId &&
                string.Equals(x.Browser ?? "", browser ?? "", StringComparison.OrdinalIgnoreCase));
        }

        private void MapClient(string recordId, PipeClient client)
        {
            if (string.IsNullOrEmpty(recordId) || client == null) return;
            lock (_gate) _clients[recordId] = client;
        }

        private PipeClient ClientFor(string recordId)
        {
            lock (_gate)
            {
                PipeClient client;
                return _clients.TryGetValue(recordId, out client) ? client : null;
            }
        }

        private void WorkerLoop()
        {
            while (_running)
            {
                try
                {
                    List<DownloadRecord> snapshot;
                    lock (_gate) snapshot = _active.Values.ToList();
                    foreach (DownloadRecord record in snapshot)
                    {
                        if (record.Deleted) continue;
                        try { Tick(record); }
                        catch (Exception ex) { Logger.Error("Worker tick failed", ex); }
                    }
                }
                catch (Exception ex)
                {
                    Logger.Error("Worker loop failed", ex);
                }
                Thread.Sleep(650);
            }
        }

        private void Tick(DownloadRecord record)
        {
            if (record == null) return;
            if (!record.PathAttached || string.IsNullOrEmpty(record.CurrentPath) || !File.Exists(record.CurrentPath))
            {
                TryResolve(record);
            }

            if (string.IsNullOrEmpty(record.CurrentPath) || !File.Exists(record.CurrentPath)) return;
            FileInfo fi = new FileInfo(record.CurrentPath);
            long size = fi.Length;
            long last;
            int stable;
            lock (_gate)
            {
                _lastSize.TryGetValue(record.Id, out last);
                _stableCount.TryGetValue(record.Id, out stable);
                if (size == last) stable++;
                else stable = 0;
                _lastSize[record.Id] = size;
                _stableCount[record.Id] = stable;
            }

            if (!record.Complete && record.TotalBytes > 0 && size >= record.TotalBytes && stable >= 2)
            {
                record.Complete = true;
                record.BrowserState = "complete";
                _store.Upsert(record);
            }

            if (record.Complete)
            {
                if (!record.Final) AnalyzeNow(record, true);
            }
            else
            {
                DateTime lastTick;
                bool due;
                lock (_gate)
                {
                    due = !_lastPartial.TryGetValue(record.Id, out lastTick) ||
                          (DateTime.UtcNow - lastTick).TotalSeconds >= 2.0;
                    if (due) _lastPartial[record.Id] = DateTime.UtcNow;
                }
                if (due) AnalyzeNow(record, false);
            }
        }

        private void TryResolve(DownloadRecord record)
        {
            string suggested = record.SuggestedPath;
            if (string.IsNullOrEmpty(suggested)) return;

            if (File.Exists(suggested))
            {
                Attach(record, suggested);
                return;
            }
            string temp = suggested + ".crdownload";
            if (File.Exists(temp)) { Attach(record, temp); return; }
            temp = suggested + ".part";
            if (File.Exists(temp)) { Attach(record, temp); return; }

            try
            {
                string dir = Path.GetDirectoryName(suggested);
                if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return;
                List<string> candidates = new List<string>();
                candidates.AddRange(Directory.GetFiles(dir, "*.crdownload"));
                candidates.AddRange(Directory.GetFiles(dir, "*.part"));
                string best = null;
                long bestDelta = long.MaxValue;
                DateTime bestTime = DateTime.MinValue;
                foreach (string candidate in candidates)
                {
                    FileInfo ci = new FileInfo(candidate);
                    if (ci.LastWriteTime < DateTime.Now.AddMinutes(-30)) continue;
                    long delta = record.BytesReceived > 0 ? Math.Abs(ci.Length - record.BytesReceived) : 0;
                    if (delta < bestDelta || (delta == bestDelta && ci.LastWriteTime > bestTime))
                    {
                        best = candidate;
                        bestDelta = delta;
                        bestTime = ci.LastWriteTime;
                    }
                }
                if (best != null) Attach(record, best);
            }
            catch (Exception ex)
            {
                Logger.Error("Path resolve failed", ex);
            }
        }

        private void Attach(DownloadRecord record, string path)
        {
            if (record.PathAttached && string.Equals(record.CurrentPath, path, StringComparison.OrdinalIgnoreCase)) return;
            record.PathAttached = true;
            record.CurrentPath = path;
            record.FileId = Tool.FileId(path);
            record.UpdatedAt = Tool.UtcNow();
            _store.Upsert(record);
            _store.Audit(record.Id, "path.attached", path);
            Logger.Info("Attached " + record.Id + " -> " + path);
        }
    }
}
