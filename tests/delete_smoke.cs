using System;
using System.IO;
using System.Threading;
using DlGuard.Core;
using DlGuard.Agent;

internal static class DeleteSmoke
{
    private static int Main()
    {
        string root = Path.Combine(Path.GetTempPath(), "dlguard-delete-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        Environment.SetEnvironmentVariable("DLGUARD_DATA_DIR", Path.Combine(root, "data"));
        string file = Path.Combine(root, "delete-me.bin");
        File.WriteAllText(file, "Download Guard deletion smoke test");

        AgentRuntime runtime = new AgentRuntime();
        DownloadRecord record = new DownloadRecord();
        record.FileName = "delete-me.bin";
        record.CurrentPath = file;
        record.SuggestedPath = file;
        record.PathAttached = true;
        record.Complete = true;
        record.Level = "high";
        record.FileId = Tool.FileId(file);
        record.Decision = "delete";

        ManualResetEventSlim done = new ManualResetEventSlim(false);
        bool ok = false;
        string message = "";
        runtime.Manager.DeleteAsync(record, delegate(bool success, string msg)
        {
            ok = success;
            message = msg;
            done.Set();
        });
        done.Wait(5000);
        if (!ok || File.Exists(file))
        {
            Console.Error.WriteLine("delete failed: " + message);
            return 1;
        }

        // A mismatched FileId must be refused.
        string second = Path.Combine(root, "keep-me.bin");
        File.WriteAllText(second, "keep");
        DownloadRecord mismatch = new DownloadRecord();
        mismatch.FileName = "keep-me.bin";
        mismatch.CurrentPath = second;
        mismatch.SuggestedPath = second;
        mismatch.PathAttached = true;
        mismatch.Complete = true;
        mismatch.FileId = "deadbeef:00000001";
        mismatch.Level = "high";
        mismatch.Decision = "delete";
        done.Reset();
        bool mismatchOk = true;
        runtime.Manager.DeleteAsync(mismatch, delegate(bool success, string msg)
        {
            mismatchOk = success;
            message = msg;
            done.Set();
        });
        done.Wait(5000);
        if (mismatchOk || !File.Exists(second))
        {
            Console.Error.WriteLine("FileId mismatch was not refused: " + message);
            return 2;
        }

        Console.WriteLine("delete smoke OK: safe delete + FileId refusal");
        return 0;
    }
}
