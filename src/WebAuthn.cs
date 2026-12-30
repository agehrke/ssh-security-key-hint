using System.Runtime.InteropServices;

namespace SecurityKeyHint;

/// <summary>
/// The part of webauthn.dll needed to sign. Layouts are from
/// https://github.com/microsoft/webauthn/blob/master/webauthn.h
/// </summary>
static unsafe class WebAuthn
{
    public const int NotFound = unchecked((int)0x80090011);       // NTE_NOT_FOUND
    public const int DeviceNotFound = unchecked((int)0x80090035); // NTE_DEVICE_NOT_FOUND

    const uint HintsVersion = 8; // first API and options version with hints
    const uint VerificationRequired = 1, VerificationDiscouraged = 3;

    public static (int Result, byte[] AuthenticatorData, byte[] Signature) GetAssertion(
        string rpId, byte* data, uint dataLength, byte* keyHandle, uint keyHandleLength, bool verifyUser)
    {
        fixed (char* rpIdPtr = rpId, type = "public-key", sha256 = "SHA-256", securityKey = "security-key")
        {
            // OpenSSH passes the unhashed message; Windows hashes it.
            var clientData = new ClientData { Version = 1, DataLength = dataLength, Data = data, HashAlgorithm = sha256 };
            var credential = new Credential { Version = 1, IdLength = keyHandleLength, Id = keyHandle, Type = type };
            char* hint = securityKey;
            bool hasHints = WebAuthNGetApiVersionNumber() >= HintsVersion;
            var options = new Options
            {
                Version = hasHints ? HintsVersion : 1, // Windows reads no fields newer than this
                CredentialList = new List { Count = 1, Items = &credential },
                UserVerification = verifyUser ? VerificationRequired : VerificationDiscouraged,
                HintCount = 1,
                Hints = &hint,
            };

            Assertion* assertion = null;
            int hr = WebAuthNAuthenticatorGetAssertion(GetForegroundWindow(), rpIdPtr, &clientData, &options, &assertion);
            if (hr != 0)
                return (hr, [], []);
            try
            {
                return (0,
                    new Span<byte>(assertion->AuthenticatorData, checked((int)assertion->AuthenticatorDataLength)).ToArray(),
                    new Span<byte>(assertion->Signature, checked((int)assertion->SignatureLength)).ToArray());
            }
            finally
            {
                WebAuthNFreeAssertion(assertion);
            }
        }
    }

    struct ClientData { public uint Version, DataLength; public byte* Data; public char* HashAlgorithm; }
    struct Credential { public uint Version, IdLength; public byte* Id; public char* Type; }
    struct List { public uint Count; public void* Items; }

    // The start of WEBAUTHN_ASSERTION; Windows allocates it.
#pragma warning disable CS0649 // fields are never assigned here
    struct Assertion
    {
        public uint Version, AuthenticatorDataLength;
        public byte* AuthenticatorData;
        public uint SignatureLength;
        public byte* Signature;
    }
#pragma warning restore CS0649

    // WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS up to version 8. On 64-bit Windows, HintCount must be
    // at offset 144 and Hints at 152.
    struct Options
    {
        public uint Version, TimeoutMs;
        public List CredentialList, Extensions;
        public uint Attachment, UserVerification, Flags;
        public void* U2fAppId, U2fAppIdUsed;             // version 2
        public void* CancellationId;                     // version 3
        public void* AllowCredentialList;                // version 4
        public uint LargeBlobOperation, LargeBlobLength; // version 5
        public void* LargeBlob;
        public void* HmacSecretSaltValues;               // version 6
        public int BrowserInPrivateMode;
        public void* LinkedDevice;                       // version 7
        public int AutoFill;
        public uint JsonExtLength;
        public void* JsonExt;
        public uint HintCount;                           // version 8
        public char** Hints;
    }

    [DllImport("webauthn.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern uint WebAuthNGetApiVersionNumber();

    [DllImport("webauthn.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern int WebAuthNAuthenticatorGetAssertion(nint window, char* rpId, ClientData* clientData, Options* options, Assertion** assertion);

    [DllImport("webauthn.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern void WebAuthNFreeAssertion(Assertion* assertion);

    [DllImport("user32.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern nint GetForegroundWindow();
}
