using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using DlGuard.Core;

namespace DlGuard.NativeHost
{
    internal static class Program
    {
        private const string PipeName = "DlGuard.Agent.v1";
        private static TcpClient _tcpOwner;

        private static int Main(string[] args)
        {
            try
            {
                Console.InputEncoding = Encoding.UTF8;
                Console.OutputEncoding = Encoding.UTF8;
            }
            catch { }

            Stream stdin = Console.OpenStandardInput();
            Stream stdout = Console.OpenStandardOutput();
            Stream agent = null;

            try
            {
                agent = ConnectOrStart();
                if (agent == null)
                {
                    WriteError(stdout, "AGENT_UNAVAILABLE", "无法连接或启动 Download Guard Agent");
                    return 2;
                }

                // Authenticate to the Agent. The token file is per-user and
                // protects the loopback fallback; named pipes have a DACL and the
                // same token check.
                string token = ReadToken();
                if (string.IsNullOrEmpty(token))
                {
                    WriteError(stdout, "AUTH_UNAVAILABLE", "本地 IPC 令牌不可用");
                    return 2;
                }
                Dictionary<string, object> authPayload = new Dictionary<string, object>();
                authPayload["token"] = token;
                FrameProtocol.WriteFrame(agent, Json.Serialize(Envelope.Make("auth", "", authPayload)));

                Stream localAgent = agent;
                Thread reader = new Thread(delegate()
                {
                    try
                    {
                        while (true)
                        {
                            string fromAgent = FrameProtocol.ReadFrame(localAgent);
                            if (fromAgent == null) break;
                            // Consume our own auth ack; do not leak it to the browser.
                            try
                            {
                                Dictionary<string, object> env = Json.ToObject(fromAgent);
                                string type = Json.GetString(env, "type", "");
                                Logger.Info("host <- agent " + type);
                                if (type == "auth.ack") continue;
                            }
                            catch { }
                            FrameProtocol.WriteFrame(stdout, fromAgent);
                        }
                    }
                    catch (Exception ex)
                    {
                        Logger.Error("NativeHost agent->browser reader stopped", ex);
                    }
                });
                reader.IsBackground = true;
                reader.Start();

                while (true)
                {
                    string fromBrowser;
                    try { fromBrowser = FrameProtocol.ReadFrame(stdin); }
                    catch (Exception ex)
                    {
                        Logger.Error("NativeHost browser frame read failed", ex);
                        break;
                    }
                    if (fromBrowser == null) break;
                    try
                    {
                        try
                        {
                            Dictionary<string, object> env = Json.ToObject(fromBrowser);
                            Logger.Info("host <- browser " + Json.GetString(env, "type", ""));
                        }
                        catch { }
                        FrameProtocol.WriteFrame(localAgent, fromBrowser);
                    }
                    catch (Exception ex)
                    {
                        Logger.Error("NativeHost browser->agent write failed", ex);
                        WriteError(stdout, "AGENT_UNAVAILABLE", "本地服务连接已断开");
                        break;
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Error("NativeHost fatal error", ex);
                return 3;
            }
            finally
            {
                try { if (agent != null) agent.Dispose(); } catch { }
                try { if (_tcpOwner != null) _tcpOwner.Close(); } catch { }
            }
            return 0;
        }

        private static Stream ConnectOrStart()
        {
            Stream stream = TryConnectAny();
            if (stream != null) return stream;

            StartAgent();
            for (int i = 0; i < 60; i++)
            {
                stream = TryConnectAny();
                if (stream != null) return stream;
                Thread.Sleep(250);
            }
            return null;
        }

        private static Stream TryConnectAny()
        {
            Stream tcp = TryTcp();
            if (tcp != null) return tcp;
            return TryPipe(1);
        }

        private static Stream TryPipe(int timeoutMs)
        {
            NamedPipeClientStream pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.None);
            try
            {
                pipe.Connect(timeoutMs);
                return pipe;
            }
            catch
            {
                pipe.Dispose();
                return null;
            }
        }

        private static Stream TryTcp()
        {
            try
            {
                string portPath = Path.Combine(Tool.DataDir(), "ipc.port");
                if (!File.Exists(portPath)) return null;
                string text = File.ReadAllText(portPath, Encoding.ASCII).Trim();
                int port;
                if (!int.TryParse(text, out port) || port <= 0 || port > 65535) return null;
                TcpClient client = new TcpClient();
                IAsyncResult ar = client.BeginConnect(IPAddress.Loopback, port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(800)) { client.Close(); return null; }
                client.EndConnect(ar);
                _tcpOwner = client;
                return client.GetStream();
            }
            catch
            {
                return null;
            }
        }

        private static string ReadToken()
        {
            string path = Path.Combine(Tool.DataDir(), "ipc.token");
            for (int i = 0; i < 20; i++)
            {
                try
                {
                    if (File.Exists(path))
                    {
                        string token = File.ReadAllText(path, Encoding.ASCII).Trim();
                        if (token.Length >= 32) return token;
                    }
                }
                catch { }
                Thread.Sleep(100);
            }
            return "";
        }

        private static void StartAgent()
        {
            try
            {
                string exe = Path.Combine(Tool.BaseDir(), "DlGuard.Agent.exe");
                if (!File.Exists(exe)) return;
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = exe;
                psi.Arguments = "--background";
                psi.WorkingDirectory = Tool.BaseDir();
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                Process.Start(psi);
                Logger.Info("NativeHost started Agent");
            }
            catch (Exception ex)
            {
                Logger.Error("NativeHost failed to start Agent", ex);
            }
        }

        private static void WriteError(Stream stdout, string code, string message)
        {
            try
            {
                Dictionary<string, object> payload = new Dictionary<string, object>();
                payload["code"] = code;
                payload["message"] = message;
                payload["retryable"] = true;
                string json = Json.Serialize(Envelope.Make("error", "", payload));
                FrameProtocol.WriteFrame(stdout, json);
            }
            catch { }
        }
    }
}
