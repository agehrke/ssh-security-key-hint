// Shows which webauthn.dll request fields make Windows skip the "phone or security key" choice.
// Run on Windows with a security key plugged in (.NET 10 SDK):  dotnet run tools/chooser-probe.cs
// To see only the WebAuthn API version:  dotnet run tools/chooser-probe.cs -- --version
//
// It asks for a signature with a made-up credential ID, so nothing real is signed and no key is
// created or changed. Note the first dialog of each case, then press Cancel.
#:property AllowUnsafeBlocks=true
using System.Runtime.InteropServices;
using System.Security.Cryptography;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

const uint CrossPlatform = 2, Usb = 1;

uint api = Native.WebAuthNGetApiVersionNumber();
Console.WriteLine($"webauthn.dll API version {api} (hints need 8 or later)");
if (args is ["--version"])
    return;

Console.WriteLine();
Run("1. Baseline, like libfido2", version: 1);
Run("2. Attachment = cross-platform", version: 1, attachment: CrossPlatform);
if (api >= 4)
    Run("3. Credential transport = USB", version: 4, transports: Usb);
if (api >= 8)
{
    // Case 4 shows whether the hint makes the difference in case 5, not just the newer version.
    Run("4. Version 8 without a hint", version: 8);
    Run("5. Version 8 with hint = security-key", version: 8, hint: true);
}

unsafe void Run(string name, uint version, uint attachment = 0, uint? transports = null, bool hint = false)
{
    Console.WriteLine(name);
    Console.Write("   Press Enter to show the dialog, note what appears first, then Cancel it... ");
    Console.ReadLine();

    byte[] id = RandomNumberGenerator.GetBytes(64), data = RandomNumberGenerator.GetBytes(32);
    fixed (byte* pId = id, pData = data)
    fixed (char* type = "public-key", sha256 = "SHA-256", securityKey = "security-key")
    {
        var clientData = new ClientData { Version = 1, DataLength = (uint)data.Length, Data = pData, HashAlgorithm = sha256 };
        var credential = new Credential { Version = 1, IdLength = (uint)id.Length, Id = pId, Type = type };
        var credentialEx = new CredentialEx { Version = 1, IdLength = (uint)id.Length, Id = pId, Type = type, Transports = transports ?? 0 };
        CredentialEx* pCredentialEx = &credentialEx;
        var allowList = new List { Count = 1, Items = &pCredentialEx };
        char* pHint = securityKey;
        var options = new Options
        {
            Version = version,
            TimeoutMs = 60_000,
            CredentialList = new List { Count = 1, Items = &credential },
            Attachment = attachment,
            UserVerification = 3, // discouraged: touch only
            AllowCredentialList = transports is null ? null : &allowList,
            HintCount = hint ? 1u : 0u,
            Hints = hint ? &pHint : null,
        };
        void* assertion = null;
        int hr = Native.WebAuthNAuthenticatorGetAssertion(Native.GetForegroundWindow(), "ssh:test", &clientData, &options, &assertion);
        if (assertion != null) Native.WebAuthNFreeAssertion(assertion);
        Console.WriteLine($"   Result 0x{hr:X8} (an error is expected)\n");
    }
}

// Layouts from https://github.com/microsoft/webauthn/blob/master/webauthn.h
unsafe struct ClientData { public uint Version, DataLength; public byte* Data; public char* HashAlgorithm; }
unsafe struct Credential { public uint Version, IdLength; public byte* Id; public char* Type; }
unsafe struct CredentialEx { public uint Version, IdLength; public byte* Id; public char* Type; public uint Transports; }
unsafe struct List { public uint Count; public void* Items; }

// WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS up to version 8.
unsafe struct Options
{
    public uint Version, TimeoutMs;
    public List CredentialList, Extensions;
    public uint Attachment, UserVerification, Flags;
    public void* U2fAppId, U2fAppIdUsed;            // version 2
    public void* CancellationId;                    // version 3
    public List* AllowCredentialList;               // version 4
    public uint LargeBlobOperation, LargeBlobLength; // version 5
    public void* LargeBlob;
    public void* HmacSecretSaltValues;              // version 6
    public int BrowserInPrivateMode;
    public void* LinkedDevice;                      // version 7
    public int AutoFill;
    public uint JsonExtLength;
    public void* JsonExt;
    public uint HintCount;                          // version 8
    public char** Hints;
}

static unsafe class Native
{
    [DllImport("webauthn.dll")] public static extern uint WebAuthNGetApiVersionNumber();
    [DllImport("webauthn.dll", CharSet = CharSet.Unicode)]
    public static extern int WebAuthNAuthenticatorGetAssertion(nint hwnd, string rpId, ClientData* clientData, Options* options, void** assertion);
    [DllImport("webauthn.dll")] public static extern void WebAuthNFreeAssertion(void* assertion);
    [DllImport("user32.dll")] public static extern nint GetForegroundWindow();
}
