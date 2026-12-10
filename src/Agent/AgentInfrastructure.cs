using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using DlGuard.Core;

namespace DlGuard.Agent
{
    public interface IUserInterface
    {
        void ShowPrompt(DownloadRecord record);
        void ClosePrompt(DownloadRecord record);
        void ShowDetails(DownloadRecord record);
        void RefreshHistory();
        void ShowError(string message);
        void SetStatus(string status);
    }

    public class RecordStore
    {
        private readonly object _gate = new object();
        private readonly object _auditGate = new object();
        private readonly string _path;
        private readonly string _auditPath;
        private List<DownloadRecord> _records = new List<DownloadRecord>();

        public RecordStore()
        {
            _path = Path.Combine(Tool.DataDir(), "records.json");
            _auditPath = Path.Combine(Tool.DataDir(), "audit.log");
            Load();
        }

        private void Load()
        {
            try
            {
                if (!File.Exists(_path)) return;
                string json = File.ReadAllText(_path, Encoding.UTF8);
                List<DownloadRecord> list = Json.Deserialize<List<DownloadRecord>>(json);
                if (list != null) _records = list;
            }
            catch (Exception ex)
            {
                Logger.Error("Failed to load records", ex);
                _records = new List<DownloadRecord>();
            }
        }

        public void Save()
        {
            lock (_gate)
            {
                try
                {
                    string json = Json.Serialize(_records);
                    string tmp = _path + ".tmp";
                    File.WriteAllText(tmp, json, Tool.Utf8NoBom);
                    if (File.Exists(_path))
                    {
                        try { File.Replace(tmp, _path, null); }
                        catch { File.Copy(tmp, _path, true); File.Delete(tmp); }
                    }
                    else
                    {
                        File.Move(tmp, _path);
                    }
                }
                catch (Exception ex)
                {
                    Logger.Error("Failed to save records", ex);
                }
            }
        }

        public void Upsert(DownloadRecord record)
        {
            if (record == null) return;
            lock (_gate)
            {
                int index = _records.FindIndex(x => x.Id == record.Id);
                record.UpdatedAt = Tool.UtcNow();
                if (index >= 0) _records[index] = record;
                else _records.Add(record);
                if (_records.Count > 500)
                {
                    _records = _records.OrderByDescending(x => x.CreatedAt).Take(500).ToList();
                }
            }
            Save();
        }

        public DownloadRecord Get(string id)
        {
            lock (_gate) return _records.FirstOrDefault(x => x.Id == id);
        }

        public List<DownloadRecord> All()
        {
            lock (_gate) return _records.OrderByDescending(x => x.CreatedAt).ToList();
        }

        public void Audit(string recordId, string action, string detail)
        {
            try
            {
                Dictionary<string, object> entry = new Dictionary<string, object>();
                entry["ts"] = Tool.UtcNow();
                entry["recordId"] = recordId ?? "";
                entry["action"] = action ?? "";
                entry["detail"] = detail ?? "";
                lock (_auditGate)
                {
                    File.AppendAllText(_auditPath, Json.Serialize(entry) + Environment.NewLine, Tool.Utf8NoBom);
                }
            }
            catch { }
        }
    }

    public class PipeClient
    {
        public string Id { get; private set; }
        public string Browser { get; set; }
        public string Profile { get; set; }
        public bool Authenticated { get; set; }
        private readonly Stream _stream;
        private readonly object _writeGate = new object();

        public PipeClient(Stream stream)
        {
            Id = Guid.NewGuid().ToString("N");
            _stream = stream;
            Browser = "";
            Profile = "";
            Authenticated = false;
        }

        public void Send(Dictionary<string, object> message)
        {
            try
            {
                string json = Json.Serialize(message);
                lock (_writeGate)
                {
                    FrameProtocol.WriteFrame(_stream, json);
                }
            }
            catch (Exception ex)
            {
                Logger.Error("Pipe send failed", ex);
            }
        }

        public string Read()
        {
            return FrameProtocol.ReadFrame(_stream);
        }

        public void Close()
        {
            try { _stream.Dispose(); } catch { }
        }
    }

    public class PipeServer
    {
        public const string PipeName = "DlGuard.Agent.v1";
        private readonly AgentRuntime _runtime;
        private volatile bool _running;
        private readonly List<PipeClient> _clients = new List<PipeClient>();
        private readonly object _clientsGate = new object();
        private TcpListener _tcp;
        private bool _tcpStarted;
        private readonly string _portPath;

        public PipeServer(AgentRuntime runtime)
        {
            _runtime = runtime;
            _portPath = Path.Combine(Tool.DataDir(), "ipc.port");
        }

        public void Start()
        {
            _running = true;
            // The token-protected loopback transport is the primary path in this
            // prototype. It is not HTTP and never leaves 127.0.0.1. The named pipe
            // server is still started as a compatibility/audit path.
            StartTcpFallback();
            if (Environment.GetEnvironmentVariable("DLGUARD_IPC_TCP") == "1")
            {
                return;
            }
            Thread thread = new Thread(AcceptLoop);
            thread.IsBackground = true;
            thread.Start();
        }

        public void Stop()
        {
            _running = false;
            try { if (_tcp != null) _tcp.Stop(); } catch { }
            try { if (File.Exists(_portPath)) File.Delete(_portPath); } catch { }
            List<PipeClient> copy;
            lock (_clientsGate) copy = _clients.ToList();
            foreach (PipeClient client in copy) client.Close();
        }

        private void AcceptLoop()
        {
            while (_running)
            {
                NamedPipeServerStream server = null;
                try
                {
                    try
                    {
                        PipeSecurity security = new PipeSecurity();
                        SecurityIdentifier sid = WindowsIdentity.GetCurrent().User;
                        security.AddAccessRule(new PipeAccessRule(sid, PipeAccessRights.FullControl, AccessControlType.Allow));
                        server = new NamedPipeServerStream(
                            PipeName, PipeDirection.InOut, 4, PipeTransmissionMode.Byte,
                            PipeOptions.None, 0, 0, security);
                    }
                    catch (UnauthorizedAccessException aclError)
                    {
                        // Some hardened/sandboxed environments deny explicit pipe
                        // security descriptors. Fall back to the default DACL and
                        // keep the local-only pipe model; production installers can
                        // restore the explicit ACL.
                        Logger.Info("Explicit pipe ACL denied; using default DACL: " + aclError.Message);
                        server = new NamedPipeServerStream(
                            PipeName, PipeDirection.InOut, 4, PipeTransmissionMode.Byte,
                            PipeOptions.None);
                    }
                    server.WaitForConnection();
                    PipeClient client = new PipeClient(server);
                    lock (_clientsGate) _clients.Add(client);
                    Logger.Info("Pipe client connected " + client.Id);

                    PipeClient captured = client;
                    Thread thread = new Thread(delegate() { Serve(captured); });
                    thread.IsBackground = true;
                    thread.Start();
                }
                catch (Exception ex)
                {
                    if (ex is UnauthorizedAccessException && !_tcpStarted)
                    {
                        Logger.Info("Named pipe unavailable; starting loopback TCP fallback");
                        StartTcpFallback();
                        return;
                    }
                    Logger.Error("Pipe accept failed", ex);
                    if (server != null) { try { server.Dispose(); } catch { } }
                    Thread.Sleep(500);
                }
            }
        }

        private void StartTcpFallback()
        {
            try
            {
                _tcpStarted = true;
                _tcp = new TcpListener(IPAddress.Loopback, 0);
                _tcp.Start();
                int port = ((IPEndPoint)_tcp.LocalEndpoint).Port;
                File.WriteAllText(_portPath, port.ToString(), Encoding.ASCII);
                Logger.Info("Loopback fallback listening on 127.0.0.1:" + port);
                Thread thread = new Thread(TcpAcceptLoop);
                thread.IsBackground = true;
                thread.Start();
            }
            catch (Exception ex)
            {
                Logger.Error("TCP fallback failed", ex);
            }
        }

        private void TcpAcceptLoop()
        {
            while (_running && _tcp != null)
            {
                try
                {
                    TcpClient tcp = _tcp.AcceptTcpClient();
                    tcp.NoDelay = true;
                    PipeClient client = new PipeClient(tcp.GetStream());
                    lock (_clientsGate) _clients.Add(client);
                    Logger.Info("TCP pipe client connected " + client.Id);
                    PipeClient captured = client;
                    Thread thread = new Thread(delegate() { Serve(captured); });
                    thread.IsBackground = true;
                    thread.Start();
                }
                catch (Exception ex)
                {
                    if (_running) Logger.Error("TCP accept failed", ex);
                    Thread.Sleep(300);
                }
            }
        }

        private void Serve(PipeClient client)
        {
            try
            {
                while (_running)
                {
                    string json = client.Read();
                    if (json == null) break;
                    _runtime.HandleMessage(client, json);
                }
            }
            catch (Exception ex)
            {
                Logger.Error("Pipe client loop failed", ex);
            }
            finally
            {
                lock (_clientsGate) _clients.Remove(client);
                client.Close();
                Logger.Info("Pipe client disconnected " + client.Id);
            }
        }

        public List<PipeClient> Clients()
        {
            lock (_clientsGate) return _clients.ToList();
        }
    }

    public class AgentRuntime
    {
        public RecordStore Store { get; private set; }
        public Analyzer Analyzer { get; private set; }
        public DownloadManager Manager { get; private set; }
        public IUserInterface Ui { get; set; }
        public string Token { get; private set; }
        private PipeServer _pipe;

        public AgentRuntime()
        {
            string config = Tool.ConfigDir();
            Store = new RecordStore();
            Analyzer = new Analyzer(config);
            Manager = new DownloadManager(Store, Analyzer, this);
            Token = LoadOrCreateToken();
        }

        private static string LoadOrCreateToken()
        {
            string path = Path.Combine(Tool.DataDir(), "ipc.token");
            try
            {
                if (File.Exists(path))
                {
                    string existing = File.ReadAllText(path, Encoding.ASCII).Trim();
                    if (existing.Length >= 32) return existing;
                }
                byte[] data = new byte[32];
                using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider()) rng.GetBytes(data);
                StringBuilder sb = new StringBuilder();
                foreach (byte b in data) sb.Append(b.ToString("x2"));
                string token = sb.ToString();
                File.WriteAllText(path, token, Encoding.ASCII);
                return token;
            }
            catch (Exception ex)
            {
                Logger.Error("Failed to create IPC token", ex);
                return Guid.NewGuid().ToString("N");
            }
        }

        public void Start()
        {
            Manager.Start();
            _pipe = new PipeServer(this);
            _pipe.Start();
            Logger.Info("Agent started; rules=" + Analyzer.RulesVersion + " hashes=" + Analyzer.HashVersion);
        }

        public void Stop()
        {
            if (_pipe != null) _pipe.Stop();
            Manager.Stop();
        }

        public void HandleMessage(PipeClient client, string json)
        {
            try
            {
                Dictionary<string, object> env = Json.ToObject(json);
                string type = Json.GetString(env, "type", "");
                Dictionary<string, object> source = Json.GetObject(env, "source");
                Dictionary<string, object> payload = Json.GetObject(env, "payload");

                if (!client.Authenticated)
                {
                    if (type == "auth" && string.Equals(Json.GetString(payload, "token", ""), Token, StringComparison.Ordinal))
                    {
                        client.Authenticated = true;
                        client.Send(Envelope.Make("auth.ack", "", new Dictionary<string, object>()));
                        Logger.Info("IPC authenticated " + client.Id);
                    }
                    else
                    {
                        Logger.Info("Rejected unauthenticated IPC client " + client.Id);
                        client.Close();
                    }
                    return;
                }
                Logger.Info("IPC recv " + type + " client=" + client.Id);

                string browser = Json.GetString(source, "browser", client.Browser);
                string profile = Json.GetString(source, "profile", client.Profile);
                long downloadId = Json.GetLong(source, "downloadId", Json.GetLong(payload, "downloadId", 0));
                if (!string.IsNullOrEmpty(browser)) client.Browser = browser;
                if (!string.IsNullOrEmpty(profile)) client.Profile = profile;

                switch (type)
                {
                    case "hello":
                    case "health.ping":
                        SendHello(client);
                        break;
                    case "download.created":
                        Manager.OnCreated(client, source, payload);
                        break;
                    case "download.changed":
                        Manager.OnChanged(client, source, payload);
                        break;
                    case "download.completed":
                        Manager.OnCompleted(client, source, payload);
                        break;
                    case "download.erased":
                        Manager.OnErased(client, source, payload);
                        break;
                    case "cancel.ack":
                        Manager.OnCancelAck(Json.GetString(payload, "recordId", ""));
                        break;
                    case "open.details":
                        {
                            string rid = Json.GetString(source, "recordId", Json.GetString(payload, "recordId", ""));
                            DownloadRecord rec = Store.Get(rid);
                            if (rec == null) rec = Store.All().FirstOrDefault();
                            if (rec != null && Ui != null) Ui.ShowDetails(rec);
                        }
                        break;
                    case "status.query":
                        SendStatus(client);
                        break;
                    default:
                        Logger.Info("Unknown message type: " + type);
                        break;
                }
            }
            catch (Exception ex)
            {
                Logger.Error("HandleMessage failed", ex);
            }
        }

        private void SendHello(PipeClient client)
        {
            Dictionary<string, object> p = new Dictionary<string, object>();
            p["agentVersion"] = "1.0.0";
            p["rulesVersion"] = Analyzer.RulesVersion;
            p["hashVersion"] = Analyzer.HashVersion;
            p["capabilities"] = new string[] { "verdict.push", "cancel.request", "open.details" };
            client.Send(Envelope.Make("hello.ack", "", p));
        }

        private void SendStatus(PipeClient client)
        {
            List<object> list = new List<object>();
            foreach (DownloadRecord r in Store.All().Take(20))
            {
                Dictionary<string, object> p = new Dictionary<string, object>();
                p["recordId"] = r.Id;
                p["fileName"] = r.FileName;
                p["level"] = r.Level;
                p["decision"] = r.Decision;
                p["final"] = r.Final;
                list.Add(p);
            }
            Dictionary<string, object> payload = new Dictionary<string, object>();
            payload["records"] = list;
            client.Send(Envelope.Make("status.ack", "", payload));
        }
    }
}
