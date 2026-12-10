using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace DlGuard.Core
{
    public class SignatureInfo
    {
        public SignatureState State { get; set; }
        public string Signer { get; set; }
        public string Thumbprint { get; set; }
        public string Detail { get; set; }
        public uint RawResult { get; set; }
    }

    public static class SignatureVerifier
    {
        private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 =
            new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        private const uint WTD_UI_NONE = 2;
        private const uint WTD_REVOKE_NONE = 0;
        private const uint WTD_CHOICE_FILE = 1;
        private const uint WTD_STATEACTION_VERIFY = 1;
        private const uint WTD_STATEACTION_CLOSE = 2;
        private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000;
        private const uint WTD_REVOCATION_CHECK_NONE = 0x00000010;
        private const uint TRUST_E_NOSIGNATURE = 0x800B0100;
        private const uint TRUST_E_BAD_DIGEST = 0x80096010;
        private const uint TRUST_E_SUBJECT_NOT_TRUSTED = 0x800B0004;
        private const uint CERT_E_REVOKED = 0x800B010C;
        private const uint CERT_E_UNTRUSTEDROOT = 0x800B0109;
        private const uint CERT_E_CHAINING = 0x800B010A;
        private const uint TRUST_E_EXPLICIT_DISTRUST = 0x800B0111;
        private const uint TRUST_E_PROVIDER_UNKNOWN = 0x800B0001;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint WinVerifyTrust(IntPtr hwnd, [In] ref Guid pgActionID, [In, Out] ref WINTRUST_DATA pWVTData);

        public static SignatureInfo Verify(string path)
        {
            SignatureInfo info = new SignatureInfo();
            info.State = SignatureState.NotChecked;
            info.Signer = "";
            info.Thumbprint = "";
            info.Detail = "";

            if (Tool.IsScript(path) || string.Equals(Path.GetExtension(path), ".reg", StringComparison.OrdinalIgnoreCase))
            {
                info.State = SignatureState.Unsigned;
                info.Detail = "脚本/注册表文件不支持 Authenticode 内嵌签名";
                return info;
            }

            X509Certificate2 cert = TryGetSigner(path);
            if (cert != null)
            {
                info.Signer = cert.Subject;
                info.Thumbprint = cert.Thumbprint;
            }

            IntPtr fileInfoPtr = IntPtr.Zero;
            try
            {
                WINTRUST_FILE_INFO fileInfo = new WINTRUST_FILE_INFO();
                fileInfo.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
                fileInfo.pcwszFilePath = path;
                fileInfo.hFile = IntPtr.Zero;
                fileInfo.pgKnownSubject = IntPtr.Zero;
                fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
                Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

                WINTRUST_DATA data = new WINTRUST_DATA();
                data.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
                data.dwUIChoice = WTD_UI_NONE;
                data.fdwRevocationChecks = WTD_REVOKE_NONE;
                data.dwUnionChoice = WTD_CHOICE_FILE;
                data.pFile = fileInfoPtr;
                data.dwStateAction = WTD_STATEACTION_VERIFY;
                data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
                data.dwUIContext = 0;

                Guid action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                uint result = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                info.RawResult = result;

                // Always close the state handle allocated by VERIFY.
                data.dwStateAction = WTD_STATEACTION_CLOSE;
                try { WinVerifyTrust(IntPtr.Zero, ref action, ref data); }
                catch { }

                if (result == 0)
                {
                    if (cert == null)
                    {
                        info.State = SignatureState.Unknown;
                        info.Detail = "系统信任验证通过，但未能提取签名者证书";
                    }
                    else
                    {
                        info.State = SignatureState.ValidTrusted;
                        info.Detail = "Authenticode 签名有效，证书链受信任（离线缓存验证）";
                    }
                }
                else if (result == TRUST_E_NOSIGNATURE)
                {
                    info.State = SignatureState.Unsigned;
                    info.Detail = "文件没有可用的 Authenticode 签名";
                }
                else if (result == TRUST_E_BAD_DIGEST)
                {
                    info.State = SignatureState.Invalid;
                    info.Detail = "数字签名摘要无效，文件可能在签名后被修改";
                }
                else if (result == CERT_E_REVOKED)
                {
                    info.State = SignatureState.Revoked;
                    info.Detail = "签名证书已被吊销";
                }
                else if (result == CERT_E_UNTRUSTEDROOT || result == CERT_E_CHAINING ||
                         result == TRUST_E_SUBJECT_NOT_TRUSTED || result == TRUST_E_EXPLICIT_DISTRUST)
                {
                    info.State = SignatureState.Untrusted;
                    info.Detail = "签名存在，但证书链或信任策略未通过";
                }
                else if (result == TRUST_E_PROVIDER_UNKNOWN)
                {
                    info.State = SignatureState.Unknown;
                    info.Detail = "系统信任提供程序不可用";
                }
                else
                {
                    info.State = SignatureState.Unknown;
                    info.Detail = "签名验证未能得出结论，错误码 0x" + result.ToString("X8");
                }
            }
            catch (Exception ex)
            {
                info.State = SignatureState.Unknown;
                info.Detail = "签名验证异常：" + ex.Message;
            }
            finally
            {
                if (fileInfoPtr != IntPtr.Zero) Marshal.FreeHGlobal(fileInfoPtr);
            }
            return info;
        }

        private static X509Certificate2 TryGetSigner(string path)
        {
            try
            {
                X509Certificate cert = X509Certificate.CreateFromSignedFile(path);
                if (cert == null) return null;
                return new X509Certificate2(cert);
            }
            catch
            {
                return null;
            }
        }
    }
}
