// Shows which webauthn.dll request fields make Windows skip the "phone or security key" choice.
// Build it with tools\build.cmd, then run with a security key plugged in:  tools\bin\chooser-probe.exe
// To see only the WebAuthn API version:  tools\bin\chooser-probe.exe --version
//
// It asks for a signature with a made-up credential ID, so nothing real is signed and no key is
// created or changed. Note the first dialog of each case, then press Cancel.

#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "webauthn.h"

struct probe {
    const char *name;
    DWORD version; // of the options; the case is skipped if Windows has an older API
    DWORD attachment;
    DWORD transports;
    BOOL hint;
};

static const struct probe probes[] = {
    { "1. Baseline, like libfido2", .version = 1 },
    { "2. Attachment = cross-platform", .version = 1,
        .attachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM },
    { "3. Credential transport = USB", .version = 4, .transports = WEBAUTHN_CTAP_TRANSPORT_USB },
    // Case 4 shows whether the hint makes the difference in case 5, not just the newer version.
    { "4. Version 8 without a hint", .version = 8 },
    { "5. Version 8 with hint = security-key", .version = 8, .hint = TRUE },
};

static void fill_random(BYTE *bytes, ULONG length)
{
    if (BCryptGenRandom(NULL, bytes, length, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        fprintf(stderr, "Could not generate random bytes.\n");
        exit(1);
    }
}

static void wait_for_enter(void)
{
    int c;
    while ((c = getchar()) != '\n') {
        if (c == EOF)
            exit(1);
    }
}

static void run(const struct probe *probe)
{
    printf("%s\n   Press Enter to show the dialog, note what appears first, then Cancel it... ", probe->name);
    wait_for_enter();

    BYTE id[64], data[32];
    fill_random(id, sizeof(id));
    fill_random(data, sizeof(data));

    WEBAUTHN_CLIENT_DATA client_data = {
        .dwVersion = 1,
        .cbClientDataJSON = sizeof(data),
        .pbClientDataJSON = data,
        .pwszHashAlgId = WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };
    WEBAUTHN_CREDENTIAL credential = {
        .dwVersion = 1,
        .cbId = sizeof(id),
        .pbId = id,
        .pwszCredentialType = WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
    };
    WEBAUTHN_CREDENTIAL_EX credential_ex = {
        .dwVersion = 1,
        .cbId = sizeof(id),
        .pbId = id,
        .pwszCredentialType = WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        .dwTransports = probe->transports,
    };
    WEBAUTHN_CREDENTIAL_EX *credentials_ex = &credential_ex;
    WEBAUTHN_CREDENTIAL_LIST allow_list = { 1, &credentials_ex };
    LPCWSTR hint = WEBAUTHN_CREDENTIAL_HINT_SECURITY_KEY;
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS options = {
        .dwVersion = probe->version,
        .dwTimeoutMilliseconds = 60000,
        .CredentialList = { 1, &credential },
        .dwAuthenticatorAttachment = probe->attachment,
        .dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED, // touch only
        .pAllowCredentialList = probe->transports != 0 ? &allow_list : NULL,
        .cCredentialHints = probe->hint ? 1 : 0,
        .ppwszCredentialHints = probe->hint ? &hint : NULL,
    };

    WEBAUTHN_ASSERTION *assertion = NULL;
    HRESULT hr = WebAuthNAuthenticatorGetAssertion(
        GetForegroundWindow(), L"ssh:test", &client_data, &options, &assertion);
    if (assertion != NULL)
        WebAuthNFreeAssertion(assertion);
    printf("   Result 0x%08lX (an error is expected)\n\n", (unsigned long)hr);
}

int main(int argc, char **argv)
{
    DWORD api = WebAuthNGetApiVersionNumber();
    printf("webauthn.dll API version %lu (hints need 8 or later)\n", api);
    if (argc == 2 && strcmp(argv[1], "--version") == 0)
        return 0;

    printf("\n");
    for (size_t i = 0; i < ARRAYSIZE(probes); i++) {
        if (api >= probes[i].version)
            run(&probes[i]);
    }
    return 0;
}
