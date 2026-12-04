#include "libssh2_priv.h"
#if OUTERSSH_WINDOWS_CRYPTO
#include <stdlib.h>

static int curve25519_provider(BCRYPT_ALG_HANDLE *algorithm)
{
    *algorithm = NULL;
    if(BCryptOpenAlgorithmProvider(algorithm, BCRYPT_ECDH_ALGORITHM,
                                  MS_PRIMITIVE_PROVIDER, 0) < 0)
        return -1;
    const WCHAR curve[] = BCRYPT_ECC_CURVE_25519;
    if(BCryptSetProperty(*algorithm, BCRYPT_ECC_CURVE_NAME,
                         (PUCHAR)curve, sizeof(curve), 0) < 0) {
        BCryptCloseAlgorithmProvider(*algorithm, 0);
        *algorithm = NULL;
        return -1;
    }
    return 0;
}

int _libssh2_curve25519_new(LIBSSH2_SESSION *session,
                          uint8_t **public_key, uint8_t **private_key)
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    unsigned char blob[104];
    ULONG count = 0;
    int result = -1;
    *public_key = *private_key = NULL;
    if(curve25519_provider(&algorithm)) goto cleanup;
    if(BCryptGenerateKeyPair(algorithm, &key, 255, 0) < 0 ||
       BCryptFinalizeKeyPair(key, 0) < 0 ||
       BCryptExportKey(key, NULL, BCRYPT_ECCPRIVATE_BLOB, blob, sizeof(blob),
                       &count, 0) < 0 || count != sizeof(blob)) goto cleanup;
    *public_key = LIBSSH2_ALLOC(session, 32);
    *private_key = LIBSSH2_ALLOC(session, 32);
    if(!*public_key || !*private_key) goto cleanup;
    memcpy(*public_key, blob + 8, 32);
    memcpy(*private_key, blob + 72, 32);
    result = 0;
cleanup:
    SecureZeroMemory(blob, sizeof(blob));
    if(key) BCryptDestroyKey(key);
    if(algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    if(result) {
        LIBSSH2_FREE(session, *public_key);
        LIBSSH2_FREE(session, *private_key);
        *public_key = *private_key = NULL;
    }
    return result;
}

int _libssh2_curve25519_gen_k(_libssh2_bn **k, uint8_t private_key[32],
                            uint8_t public_key[32])
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE local = NULL, peer = NULL;
    BCRYPT_SECRET_HANDLE agreement = NULL;
    struct { BCRYPT_ECCKEY_BLOB header; unsigned char x[32], y[32]; } blob = {
        { BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC, 32 }, {0}, {0}
    };
    unsigned char secret[32] = {0};
    ULONG count = 0;
    int result = -1;
    memcpy(blob.x, public_key, 32);
    blob.x[31] &= 0x7f;
    int reduce = blob.x[31] == 0x7f && blob.x[0] >= 0xed;
    for(size_t i = 1; i < 31; ++i) reduce &= blob.x[i] == 0xff;
    if(reduce) {
        blob.x[0] -= 0xed;
        memset(blob.x + 1, 0, 31);
    }
    struct { BCRYPT_ECCKEY_BLOB header; unsigned char x[32], y[32], d[32]; } private_blob = {
        { BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC, 32 }, {0}, {0}, {0}
    };
    memcpy(private_blob.d, private_key, 32);
    private_blob.d[0] &= 248;
    private_blob.d[31] = (private_blob.d[31] & 127) | 64;
    if(curve25519_provider(&algorithm)) goto cleanup;
    if(BCryptImportKeyPair(algorithm, NULL, BCRYPT_ECCPRIVATE_BLOB, &local,
                           (PUCHAR)&private_blob, sizeof(private_blob), 0) < 0 ||
       BCryptImportKeyPair(algorithm, NULL, BCRYPT_ECCPUBLIC_BLOB, &peer,
                           (PUCHAR)&blob, sizeof(blob), 0) < 0 ||
       BCryptSecretAgreement(local, peer, &agreement, 0) < 0 ||
       BCryptDeriveKey(agreement, BCRYPT_KDF_RAW_SECRET, NULL, secret,
                       sizeof(secret), &count, 0) < 0 || count != 32) goto cleanup;
    unsigned char nonzero = 0;
    for(size_t i = 0; i < sizeof(secret); ++i) nonzero |= secret[i];
    if(!nonzero) goto cleanup;
    for(size_t i = 0; i < 16; ++i) {
        unsigned char byte = secret[i]; secret[i] = secret[31 - i]; secret[31 - i] = byte;
    }
    result = _libssh2_bn_from_bin(*k, sizeof(secret), secret);
cleanup:
    SecureZeroMemory(private_blob.d, sizeof(private_blob.d));
    SecureZeroMemory(secret, sizeof(secret));
    if(agreement) BCryptDestroySecret(agreement);
    if(peer) BCryptDestroyKey(peer);
    if(local) BCryptDestroyKey(local);
    if(algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    return result;
}

int olibssh_cng_gcm_init(_libssh2_cipher_ctx *ctx, unsigned char *iv,
                        unsigned char *secret, ULONG length)
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    int result = -1;
    if(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_AES_ALGORITHM,
                                  MS_PRIMITIVE_PROVIDER, 0) < 0) return -1;
    if(BCryptSetProperty(algorithm, BCRYPT_CHAINING_MODE,
                         (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                         sizeof(BCRYPT_CHAIN_MODE_GCM), 0) >= 0 &&
       BCryptGenerateSymmetricKey(algorithm, &ctx->hKey, NULL, 0,
                                  secret, length, 0) >= 0) {
        memcpy(ctx->nonce, iv, sizeof(ctx->nonce));
        result = 0;
    }
    BCryptCloseAlgorithmProvider(algorithm, 0);
    return result;
}

int olibssh_cng_gcm_crypt(_libssh2_cipher_ctx *ctx, unsigned char *packet,
                         size_t length, int encrypt)
{
    if(ctx->exhausted || (encrypt && length < 4)) return -1;
    size_t payload = encrypt ? length - 4 : length;
    if(payload > ULONG_MAX) return -1;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = ctx->nonce;
    info.cbNonce = sizeof(ctx->nonce);
    info.pbAuthData = packet;
    info.cbAuthData = 4;
    info.pbTag = packet + 4 + payload;
    info.cbTag = 16;
    ULONG written = 0;
    NTSTATUS status = encrypt
        ? BCryptEncrypt(ctx->hKey, packet + 4, (ULONG)payload, &info, NULL, 0,
                         packet + 4, (ULONG)payload, &written, 0)
        : BCryptDecrypt(ctx->hKey, packet + 4, (ULONG)payload, &info, NULL, 0,
                         packet + 4, (ULONG)payload, &written, 0);
    if(status < 0 || written != payload) {
        if(!encrypt) SecureZeroMemory(packet + 4, payload);
        ctx->exhausted = 1;
        return LIBSSH2_ERROR_DECRYPT;
    }
    if(!encrypt) memmove(packet, packet + 4, payload);
    for(int i = 11; i >= 4; --i) {
        if(++ctx->nonce[i]) break;
        if(i == 4) ctx->exhausted = 1;
    }
    return 0;
}
typedef NTSTATUS (WINAPI *MLKEMDecapsulate)(BCRYPT_KEY_HANDLE key,
    PUCHAR ciphertext, ULONG ciphertext_length, PUCHAR secret,
    ULONG secret_length, ULONG *result_length, ULONG flags);

typedef struct {
    BCRYPT_ALG_HANDLE algorithm;
    BCRYPT_KEY_HANDLE key;
} MLKEMKey;

static MLKEMDecapsulate mlkem_decapsulate_function(void)
{
    HMODULE module = GetModuleHandleW(L"bcrypt.dll");
    if(!module)
        return NULL;
    return (MLKEMDecapsulate)(void (*)(void))GetProcAddress(module,
                                                            "BCryptDecapsulate");
}

static int mlkem_provider(BCRYPT_ALG_HANDLE *algorithm)
{
    *algorithm = NULL;
    if(!mlkem_decapsulate_function())
        return -1;
    return BCryptOpenAlgorithmProvider(algorithm, L"ML-KEM",
                                       MS_PRIMITIVE_PROVIDER, 0) < 0 ? -1 : 0;
}

int _libssh2_mlkem768_available(void)
{
    BCRYPT_ALG_HANDLE algorithm;
    if(mlkem_provider(&algorithm))
        return 0;
    BCryptCloseAlgorithmProvider(algorithm, 0);
    return 1;
}

void _libssh2_mlkem768_free(void *private_key)
{
    MLKEMKey *key = private_key;
    if(!key)
        return;
    if(key->key)
        BCryptDestroyKey(key->key);
    if(key->algorithm)
        BCryptCloseAlgorithmProvider(key->algorithm, 0);
    free(key);
}

int _libssh2_mlkem768_new(void **private_key,
                          unsigned char public_key[LIBSSH2_MLKEM768_PUBLIC_LEN])
{
    static const WCHAR parameter_set[] = L"768";
    unsigned char blob[sizeof(ULONG) * 3 + sizeof(parameter_set) +
                       LIBSSH2_MLKEM768_PUBLIC_LEN];
    ULONG blob_length = 0;
    ULONG magic, parameter_set_length, key_length;
    MLKEMKey *key = calloc(1, sizeof(*key));

    *private_key = NULL;
    if(!key)
        return -1;
    if(mlkem_provider(&key->algorithm) ||
       BCryptGenerateKeyPair(key->algorithm, &key->key, 0, 0) < 0 ||
       BCryptSetProperty(key->key, L"ParameterSetName",
                         (PUCHAR)parameter_set, sizeof(parameter_set), 0) < 0 ||
       BCryptFinalizeKeyPair(key->key, 0) < 0 ||
       BCryptExportKey(key->key, NULL, L"MLKEMPUBLICBLOB", blob,
                       sizeof(blob), &blob_length, 0) < 0 ||
       blob_length != sizeof(blob)) {
        _libssh2_mlkem768_free(key);
        return -1;
    }

    memcpy(&magic, blob, sizeof(ULONG));
    memcpy(&parameter_set_length, blob + sizeof(ULONG), sizeof(ULONG));
    memcpy(&key_length, blob + sizeof(ULONG) * 2, sizeof(ULONG));
    if(magic != 0x504B4C4D || parameter_set_length != sizeof(parameter_set) ||
       key_length != LIBSSH2_MLKEM768_PUBLIC_LEN) {
        _libssh2_mlkem768_free(key);
        return -1;
    }

    memcpy(public_key, blob + sizeof(ULONG) * 3 + sizeof(parameter_set),
           LIBSSH2_MLKEM768_PUBLIC_LEN);
    *private_key = key;
    return 0;
}

int _libssh2_mlkem768_decapsulate(void *private_key,
    const unsigned char ciphertext[LIBSSH2_MLKEM768_CIPHERTEXT_LEN],
    unsigned char shared_secret[LIBSSH2_MLKEM768_SHARED_LEN])
{
    MLKEMKey *key = private_key;
    MLKEMDecapsulate decapsulate = mlkem_decapsulate_function();
    ULONG length = 0;

    if(!decapsulate ||
       decapsulate(key->key, (PUCHAR)ciphertext,
                   LIBSSH2_MLKEM768_CIPHERTEXT_LEN, shared_secret,
                   LIBSSH2_MLKEM768_SHARED_LEN, &length, 0) < 0 ||
       length != LIBSSH2_MLKEM768_SHARED_LEN)
        return -1;
    return 0;
}

#endif
