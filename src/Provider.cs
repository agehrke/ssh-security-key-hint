using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Runtime.InteropServices;

namespace SecurityKeyHint;

/// <summary>
/// OpenSSH security key provider (sk-api.h, version 10) that signs through webauthn.dll with the
/// "security-key" hint, so Windows doesn't ask whether to use a phone. It only signs: create keys
/// with ssh-keygen and its built-in provider.
/// </summary>
public static unsafe class Provider
{
    // SSH_SK_VERSION_MAJOR in sk-api.h. OpenSSH refuses a provider with a different major version.
    const uint ApiVersion = 0x000a0000;
    const uint AlgEcdsa = 0, AlgEd25519 = 1;
    const byte FlagUserVerification = 0x04;
    const int ErrGeneral = -1, ErrUnsupported = -2, ErrDeviceNotFound = -4;

    [UnmanagedCallersOnly(EntryPoint = "sk_api_version")]
    public static uint SkApiVersion()
    {
        KeepLoaded();
        return ApiVersion;
    }

    [UnmanagedCallersOnly(EntryPoint = "sk_enroll")]
    public static int SkEnroll(uint alg, byte* challenge, nuint challengeLength, byte* application,
        byte flags, byte* pin, void** options, void** response) => ErrUnsupported;

    [UnmanagedCallersOnly(EntryPoint = "sk_load_resident_keys")]
    public static int SkLoadResidentKeys(byte* pin, void** options, void*** keys, nuint* count) => ErrUnsupported;

    [UnmanagedCallersOnly(EntryPoint = "sk_sign")]
    public static int SkSign(uint alg, byte* data, nuint dataLength, byte* application,
        byte* keyHandle, nuint keyHandleLength, byte flags, byte* pin, void** options, SignResponse** response)
    {
        // An exception must not cross into ssh-sk-helper. Standard output carries its protocol, so
        // messages go to standard error.
        try
        {
            *response = null;
            if (alg is not (AlgEcdsa or AlgEd25519))
                return ErrUnsupported;

            string rpId = Marshal.PtrToStringUTF8((nint)application)!;
            bool verifyUser = (flags & FlagUserVerification) != 0;
            var (hr, authenticatorData, signature) = WebAuthn.GetAssertion(
                rpId, data, checked((uint)dataLength), keyHandle, checked((uint)keyHandleLength), verifyUser);
            if (hr != 0)
            {
                Console.Error.WriteLine($"SecurityKeyHint: Windows did not sign (0x{hr:X8})");
                return hr is WebAuthn.NotFound or WebAuthn.DeviceNotFound ? ErrDeviceNotFound : ErrGeneral;
            }

            *response = CreateResponse(alg, authenticatorData, signature);
            return 0;
        }
        catch (Exception e)
        {
            Console.Error.WriteLine($"SecurityKeyHint: {e.Message}");
            return ErrGeneral;
        }
    }

    // ssh-sk-helper unloads the DLL after signing, but Native AOT doesn't support that: the runtime's
    // background threads would crash the helper. OpenSSH calls sk_api_version first, so pin it there.
    static void KeepLoaded()
    {
        const uint Pin = 1, FromAddress = 4;
        if (OperatingSystem.IsWindows())
            GetModuleHandleExW(Pin | FromAddress, (delegate* unmanaged<uint>)&SkApiVersion, out _);
    }

    [DllImport("kernel32.dll")]
    static extern int GetModuleHandleExW(uint flags, void* address, out nint module);

    static SignResponse* CreateResponse(uint alg, byte[] authenticatorData, byte[] signature)
    {
        // Authenticator data: SHA-256 of the RP ID (32 bytes), flags (1), counter (4, big-endian).
        if (authenticatorData.Length < 37)
            throw new InvalidDataException("Authenticator data is too short.");

        byte[] r = signature, s = [];
        if (alg == AlgEcdsa)
        {
            var sequence = new AsnReader(signature, AsnEncodingRules.DER).ReadSequence();
            r = sequence.ReadIntegerBytes().ToArray();
            s = sequence.ReadIntegerBytes().ToArray();
        }
        else if (signature.Length != 64)
        {
            throw new InvalidDataException("Ed25519 signature is not 64 bytes.");
        }

        var response = (SignResponse*)NativeMemory.AllocZeroed((nuint)sizeof(SignResponse));
        response->Flags = authenticatorData[32];
        response->Counter = BinaryPrimitives.ReadUInt32BigEndian(authenticatorData.AsSpan(33));
        (response->R, response->RLength) = Copy(r);
        if (alg == AlgEcdsa)
            (response->S, response->SLength) = Copy(s);
        return response;
    }

    // ssh-sk-helper releases these with free(). That works across the DLL boundary because the
    // Universal C Runtime's malloc and free always use the process heap.
    static (nint, nuint) Copy(byte[] bytes)
    {
        void* copy = NativeMemory.Alloc((nuint)bytes.Length);
        bytes.CopyTo(new Span<byte>(copy, bytes.Length));
        return ((nint)copy, (nuint)bytes.Length);
    }
}

/// <summary>struct sk_sign_response</summary>
[StructLayout(LayoutKind.Sequential)]
public struct SignResponse
{
    public byte Flags;
    public uint Counter;
    public nint R;
    public nuint RLength;
    public nint S;
    public nuint SLength;
}
