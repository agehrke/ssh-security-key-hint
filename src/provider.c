// OpenSSH security key provider (sk-api.h, version 10) that signs through webauthn.dll with the
// "security-key" hint, so Windows doesn't ask whether to use a phone. It only signs: create keys
// with ssh-keygen and its built-in provider.
//
// sk-api.h and webauthn.h are unmodified copies (the Windows SDK's webauthn.h can be too old):
//   https://github.com/openssh/openssh-portable/blob/67e5abf85fb0c6cab8d963e029f97ea3c5417941/sk-api.h
//   https://github.com/microsoft/webauthn/blob/0ef86c2fe31e5b0608cc4fce4820935bd644cabb/webauthn.h

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sk-api.h"
#include "webauthn.h"

// Authenticator data: SHA-256 of the RP ID (32 bytes), flags (1), counter (4, big-endian).
#define AUTH_DATA_FLAGS 32
#define AUTH_DATA_COUNTER 33
#define AUTH_DATA_MIN 37

// Standard output carries ssh-sk-helper's protocol, so messages go to standard error.
static int fail(const char *message)
{
    fprintf(stderr, "SecurityKeyHint: %s\n", message);
    return SSH_SK_ERR_GENERAL;
}

// ssh-sk-helper releases the response with free(). That works across the DLL boundary because the
// Universal C Runtime's malloc and free always use the process heap.
static BOOL copy_bytes(const uint8_t *bytes, size_t length, uint8_t **copy, size_t *copy_length)
{
    *copy = malloc(length);
    if (*copy == NULL)
        return FALSE;
    memcpy(*copy, bytes, length);
    *copy_length = length;
    return TRUE;
}

static void free_response(struct sk_sign_response *response)
{
    if (response == NULL)
        return;
    free(response->sig_r);
    free(response->sig_s);
    free(response);
}

// Reads the header of a DER element that must fit before end, and moves *pos to its content.
// A P-256 signature is at most 72 bytes, so only one-byte lengths (below 128) are valid here.
static BOOL read_der(const uint8_t **pos, const uint8_t *end, uint8_t tag, size_t *length)
{
    if (end - *pos < 2 || (*pos)[0] != tag || (*pos)[1] >= 0x80 || (*pos)[1] > end - *pos - 2)
        return FALSE;
    *length = (*pos)[1];
    *pos += 2;
    return TRUE;
}

// Splits SEQUENCE { INTEGER r, INTEGER s }. OpenSSH accepts the integers' leading zero byte.
static BOOL split_ecdsa(const uint8_t *signature, size_t length,
    const uint8_t **r, size_t *r_length, const uint8_t **s, size_t *s_length)
{
    const uint8_t *pos = signature, *end = signature + length;
    size_t sequence_length;

    if (!read_der(&pos, end, 0x30, &sequence_length) || pos + sequence_length != end)
        return FALSE;
    if (!read_der(&pos, end, 0x02, r_length) || *r_length == 0)
        return FALSE;
    *r = pos;
    pos += *r_length;
    if (!read_der(&pos, end, 0x02, s_length) || *s_length == 0)
        return FALSE;
    *s = pos;
    return pos + *s_length == end;
}

static int create_response(uint32_t alg, const WEBAUTHN_ASSERTION *assertion, struct sk_sign_response **result)
{
    const uint8_t *auth_data = assertion->pbAuthenticatorData;
    const uint8_t *r = assertion->pbSignature, *s = NULL;
    size_t r_length = assertion->cbSignature, s_length = 0;

    if (assertion->cbAuthenticatorData < AUTH_DATA_MIN)
        return fail("Authenticator data is too short.");
    if (alg == SSH_SK_ECDSA) {
        if (!split_ecdsa(assertion->pbSignature, assertion->cbSignature, &r, &r_length, &s, &s_length))
            return fail("ECDSA signature is malformed.");
    } else if (r_length != 64) {
        return fail("Ed25519 signature is not 64 bytes.");
    }

    struct sk_sign_response *response = calloc(1, sizeof(*response));
    if (response == NULL ||
        !copy_bytes(r, r_length, &response->sig_r, &response->sig_r_len) ||
        (s != NULL && !copy_bytes(s, s_length, &response->sig_s, &response->sig_s_len))) {
        free_response(response);
        return fail("Out of memory.");
    }
    response->flags = auth_data[AUTH_DATA_FLAGS];
    response->counter = (uint32_t)auth_data[AUTH_DATA_COUNTER] << 24 | (uint32_t)auth_data[AUTH_DATA_COUNTER + 1] << 16 |
        (uint32_t)auth_data[AUTH_DATA_COUNTER + 2] << 8 | auth_data[AUTH_DATA_COUNTER + 3];
    *result = response;
    return 0;
}

// Returns a new string, or NULL if the text isn't valid UTF-8 or memory runs out.
static WCHAR *utf8_to_wide(const char *text)
{
    int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, NULL, 0);
    WCHAR *wide = length > 0 ? malloc(length * sizeof(WCHAR)) : NULL;
    if (wide != NULL)
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, wide, length);
    return wide;
}

uint32_t sk_api_version(void)
{
    // OpenSSH refuses a provider with a different major version.
    return SSH_SK_VERSION_MAJOR;
}

int sk_enroll(uint32_t alg, const uint8_t *challenge, size_t challenge_len,
    const char *application, uint8_t flags, const char *pin,
    struct sk_option **options, struct sk_enroll_response **enroll_response)
{
    return SSH_SK_ERR_UNSUPPORTED;
}

int sk_load_resident_keys(const char *pin, struct sk_option **options,
    struct sk_resident_key ***rks, size_t *nrks)
{
    return SSH_SK_ERR_UNSUPPORTED;
}

int sk_sign(uint32_t alg, const uint8_t *data, size_t data_len,
    const char *application, const uint8_t *key_handle, size_t key_handle_len,
    uint8_t flags, const char *pin, struct sk_option **options,
    struct sk_sign_response **sign_response)
{
    *sign_response = NULL;
    if (alg != SSH_SK_ECDSA && alg != SSH_SK_ED25519)
        return SSH_SK_ERR_UNSUPPORTED;
    if (data_len > MAXDWORD || key_handle_len > MAXDWORD)
        return fail("Request is too large.");

    WCHAR *rp_id = utf8_to_wide(application);
    if (rp_id == NULL)
        return fail("Could not read the key's application.");

    // OpenSSH passes the unhashed message; Windows hashes it.
    WEBAUTHN_CLIENT_DATA client_data = {
        .dwVersion = 1,
        .cbClientDataJSON = (DWORD)data_len,
        .pbClientDataJSON = (PBYTE)data,
        .pwszHashAlgId = WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };
    WEBAUTHN_CREDENTIAL credential = {
        .dwVersion = 1,
        .cbId = (DWORD)key_handle_len,
        .pbId = (PBYTE)key_handle,
        .pwszCredentialType = WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
    };
    LPCWSTR hint = WEBAUTHN_CREDENTIAL_HINT_SECURITY_KEY;
    BOOL has_hints = WebAuthNGetApiVersionNumber() >= WEBAUTHN_API_VERSION_8;
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS get_options = {
        // Windows reads no fields newer than this version.
        .dwVersion = has_hints ? WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_8 : 1,
        .CredentialList = { 1, &credential },
        .dwUserVerificationRequirement = flags & SSH_SK_USER_VERIFICATION_REQD
            ? WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED
            : WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED,
        .cCredentialHints = 1,
        .ppwszCredentialHints = &hint,
    };

    WEBAUTHN_ASSERTION *assertion = NULL;
    HRESULT hr = WebAuthNAuthenticatorGetAssertion(
        GetForegroundWindow(), rp_id, &client_data, &get_options, &assertion);
    free(rp_id);
    if (hr != S_OK) {
        fprintf(stderr, "SecurityKeyHint: Windows did not sign (0x%08lX)\n", (unsigned long)hr);
        return hr == NTE_NOT_FOUND || hr == NTE_DEVICE_NOT_FOUND
            ? SSH_SK_ERR_DEVICE_NOT_FOUND : SSH_SK_ERR_GENERAL;
    }

    int result = create_response(alg, assertion, sign_response);
    WebAuthNFreeAssertion(assertion);
    return result;
}
