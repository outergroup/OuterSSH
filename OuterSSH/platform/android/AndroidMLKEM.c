#if defined(__ANDROID__) && OUTERSSH_ANDROID_CRYPTO
#include "libssh2_priv.h"
#include <endian.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define fatal_f(message) abort()
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-parameter"
#include "libcrux_mlkem768_sha3.h"
#pragma clang diagnostic pop

int _libssh2_mlkem768_available(void)
{
    return 1;
}

int _libssh2_mlkem768_new(void **private_key,
                          unsigned char public_key[LIBSSH2_MLKEM768_PUBLIC_LEN])
{
    uint8_t randomness[LIBCRUX_ML_KEM_KEY_PAIR_PRNG_LEN];
    struct libcrux_mlkem768_keypair pair;
    struct libcrux_mlkem768_sk *key;

    *private_key = NULL;
    key = malloc(sizeof(*key));
    if(!key)
        return -1;
    if(_libssh2_random(randomness, sizeof(randomness))) {
        free(key);
        return -1;
    }
    pair = libcrux_ml_kem_mlkem768_portable_generate_key_pair(randomness);
    memcpy(key->value, pair.sk.value, sizeof(key->value));
    memcpy(public_key, pair.pk.value, LIBSSH2_MLKEM768_PUBLIC_LEN);
    ol_android_cleanse(randomness, sizeof(randomness));
    ol_android_cleanse(&pair, sizeof(pair));
    *private_key = key;
    return 0;
}

int _libssh2_mlkem768_decapsulate(void *private_key,
    const unsigned char ciphertext[LIBSSH2_MLKEM768_CIPHERTEXT_LEN],
    unsigned char shared_secret[LIBSSH2_MLKEM768_SHARED_LEN])
{
    struct libcrux_mlkem768_ciphertext encapsulated;

    memcpy(encapsulated.value, ciphertext, sizeof(encapsulated.value));
    libcrux_ml_kem_mlkem768_portable_decapsulate(private_key, &encapsulated,
                                                 shared_secret);
    return 0;
}

void _libssh2_mlkem768_free(void *private_key)
{
    if(!private_key)
        return;
    ol_android_cleanse(private_key, sizeof(struct libcrux_mlkem768_sk));
    free(private_key);
}
#endif
