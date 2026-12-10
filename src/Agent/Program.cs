using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using DlGuard.Core;

namespace DlGuard.Agent
{
    internal static class Program
    {
        [DllImport("user32.dll")]
        private static extern bool SetProcessDpiAwarenessContext(IntPtr value);

        [STAThread]
        private static void Main(string[] args)
        {
            string mutexName = AgentMutexName();
            try { SetProcessDpiAwarenessContext(new IntPtr(-4)); } catch { }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.ThreadException += delegate(object sender, ThreadExceptionEventArgs e)
            {
                Logger.Error("Unhandled UI exception", e.Exception);
                MessageBox.Show("Download Guard 遇到一个错误，详情已写入日志。\n" + e.Exception.Message,
                    "Download Guard", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            };

            if (args != null && args.Length >= 2 && args[0] == "--render-ui")
            {
                RenderPreview(args[1]);
                return;
            }
            if (args != null && args.Length >= 1 && args[0] == "--version")
            {
                Console.WriteLine("Download Guard Agent 1.0.0");
                return;
            }

            if (args != null && Array.IndexOf(args, "--headless") >= 0)
            {
                bool headlessNew;
                using (Mutex headlessMutex = new Mutex(true, mutexName, out headlessNew))
                {
                    if (!headlessNew) return;
                    try
                    {
                        AgentRuntime headless = new AgentRuntime();
                        headless.Ui = null;
                        headless.Start();
                        Logger.Info("Agent started headless");
                        Thread.Sleep(Timeout.Infinite);
                    }
                    catch (Exception ex)
                    {
                        Logger.Error("Headless startup failed", ex);
                    }
                }
                return;
            }

            bool createdNew;
            using (Mutex mutex = new Mutex(true, mutexName, out createdNew))
            {
                if (!createdNew)
                {
                    // Another Agent instance is already running.
                    return;
                }

                try
                {
                    AgentRuntime runtime = new AgentRuntime();
                    using (AgentUi ui = new AgentUi(runtime))
                    {
                        runtime.Ui = ui;
                        runtime.Start();
                        Application.Run(ui);
                    }
                }
                catch (Exception ex)
                {
                    Logger.Error("Agent startup failed", ex);
                    MessageBox.Show("Download Guard 启动失败：\n" + ex.Message,
                        "Download Guard", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        private static string AgentMutexName()
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(Tool.DataDir().ToLowerInvariant()));
                StringBuilder hex = new StringBuilder();
                for (int i = 0; i < 8; i++) hex.Append(hash[i].ToString("x2"));
                return "Local\\DownloadGuard.Agent." + hex;
            }
        }

        private static void RenderPreview(string path)
        {
            try
            {
                DownloadRecord record = new DownloadRecord();
                record.FileName = "极速清理大师_安装包.exe";
                record.ProductName = "极速清理大师";
                record.Url = "https://down-load-soft.example/setup.exe";
                record.FinalUrl = "https://cdn.down-load-soft.example/a/Setup_2026.exe";
                record.Mime = "application/x-msdownload";
                record.TotalBytes = 86402662;
                record.Complete = true;
                record.Final = true;
                record.Level = "high";
                record.Score = 82;
                record.Confidence = "high";
                record.SignatureStatus = "Unsigned";
                record.Reasons = new List<string>();
                record.Reasons.Add("无有效数字签名，发布者与文件完整性无法验证");
                record.Reasons.Add("检测到静默安装与 3 个随包组件");
                record.Reasons.Add("安装包包含写入开机自启动的逻辑");
                record.Evidences = new List<Evidence>();
                record.Evidences.Add(new Evidence(record.Reasons[0], "SIG.UNSIGNED", "trust", 20, "Authenticode 未签名"));
                record.Evidences.Add(new Evidence(record.Reasons[1], "BEH.SILENT", "behavior", 15, "检测到 /S 与多个组件"));
                record.Evidences.Add(new Evidence(record.Reasons[2], "BEH.STARTUP", "behavior", 20, "Run 键写入"));

                AgentRuntime runtime = new AgentRuntime();
                RiskCardForm form = new RiskCardForm(record, runtime.Manager, null);
                form.PreviewMode = true;
                form.StartPosition = FormStartPosition.Manual;
                form.Location = new Point(-3000, -3000);
                form.Show();
                Application.DoEvents();
                using (Bitmap bitmap = new Bitmap(form.Width, form.Height))
                {
                    form.DrawToBitmap(bitmap, new Rectangle(0, 0, form.Width, form.Height));
                    bitmap.Save(path, ImageFormat.Png);
                }
                form.Close();
                Console.WriteLine("preview saved: " + path);
            }
            catch (Exception ex)
            {
                Console.WriteLine("preview failed: " + ex);
            }
        }
    }
}
