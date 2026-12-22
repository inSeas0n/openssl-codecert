/*
 * c11_slot1_crypto.c — White-Box C11 ASan+UBSan Harness (Peer 1: H01–H04)
 *
 * Links directly against real OpenSSL 4.1.1 (libcrypto.a / libssl.a) with zero
 * inline re-implementations of the security guards:
 *   - H01 (CVE-2026-120667): linked_openssl_internal (`ossl_asn1_enc_save`,
 *     `ossl_asn1_enc_restore` from `crypto/asn1/tasn_utl.c` via `X509_CRL_INFO`)
 *   - H02 (CVE-2026-120666): pure_public_api (`EVP_CIPHER_fetch("AES-*-SIV")`,
 *     `EVP_EncryptUpdate` / `EVP_DecryptUpdate` / `EVP_CipherFinal_ex`)
 *   - H03 (CVE-2026-95692): pure_public_api (`EVP_CIPHER_fetch("AES-*-GCM-SIV")`,
 *     `EVP_CIPHER_CTX_set_params` with `OSSL_CIPHER_PARAM_AEAD_IVLEN`)
 *   - H04 (CVE-2026-107496): pure_public_api (`EC_GROUP_set_generator`,
 *     `EC_KEY_generate_key`, guarded with POSIX SIGALRM for mutant hang capture)
 */
#define _POSIX_C_SOURCE 200809L
#define OPENSSL_SUPPRESS_DEPRECATED

#include "c11_common.h"

#include <signal.h>
#include <unistd.h>

#include <openssl/asn1.h>
#include <openssl/asn1t.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/opensslv.h>
#include <openssl/params.h>
#include <openssl/proverr.h>
#include <openssl/x509.h>
#include "crypto/x509.h"

/* Exact internal signatures from OpenSSL 4.1.1 crypto/asn1/asn1_local.h */
extern int ossl_asn1_enc_save(ASN1_VALUE **pval, const unsigned char *in,
    long inlen, const ASN1_ITEM *it);
extern int ossl_asn1_enc_restore(int *len, unsigned char **out,
    const ASN1_VALUE **pval, const ASN1_ITEM *it);

/* Cached X509_CRL with populated crl.enc for H01 (avoids repeated RSA keygen). */
static X509_CRL *g_h01_template_crl = NULL;

static void h04_alarm_handler(int sig) {
    static const char msg[] = "WITNESS_H04_EC_KEY_INVALID_GROUP_ORDER\n";
    ssize_t ignored = write(STDERR_FILENO, msg, sizeof(msg) - 1);
    (void)sig;
    (void)ignored;
    _exit(4);
}

static void h04_install_alarm(unsigned int seconds) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = h04_alarm_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGALRM, &sa, NULL);
    alarm(seconds);
}

static void h04_clear_alarm(void) {
    alarm(0);
}

static X509_CRL *make_crl_with_cached_enc(const char *cn) {
    EVP_PKEY *pkey = NULL;
    X509_NAME *name = NULL;
    ASN1_TIME *tm = NULL;
    X509_CRL *crl = NULL, *dec = NULL, *out = NULL;
    unsigned char *der = NULL;
    const unsigned char *p = NULL;
    int derlen = 0;

    pkey = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    name = X509_NAME_new();
    tm = ASN1_TIME_set(NULL, 0);
    crl = X509_CRL_new();
    if (pkey == NULL || name == NULL || tm == NULL || crl == NULL)
        goto err;
    if (!X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            (const unsigned char *)cn, -1, -1, 0))
        goto err;
    if (!X509_CRL_set_issuer_name(crl, name))
        goto err;
    if (!X509_CRL_set1_lastUpdate(crl, tm))
        goto err;
    if (X509_CRL_sign(crl, pkey, EVP_sha256()) <= 0)
        goto err;
    if ((derlen = i2d_X509_CRL(crl, &der)) <= 0)
        goto err;

    p = der;
    dec = d2i_X509_CRL(NULL, &p, derlen);
    if (dec == NULL || dec->crl.enc.modified || dec->crl.enc.enc == NULL)
        goto err;

    out = dec;
    dec = NULL;
err:
    X509_CRL_free(dec);
    X509_CRL_free(crl);
    OPENSSL_free(der);
    ASN1_TIME_free(tm);
    X509_NAME_free(name);
    EVP_PKEY_free(pkey);
    return out;
}

static X509_CRL *get_h01_crl(void) {
    if (g_h01_template_crl == NULL)
        g_h01_template_crl = make_crl_with_cached_enc("openssl-codecert-h01");
    return g_h01_template_crl;
}

static int eval_h01(long long inlen_mag, int is_restore, int modified, int neg) {
    X509_CRL *crl = get_h01_crl();
    X509_CRL_INFO *info = NULL;
    unsigned char *saved_enc = NULL;
    long saved_len = 0;
    int saved_mod = 0;
    long val = neg ? -(long)inlen_mag : (long)inlen_mag;
    int ret = 0;

    if (crl == NULL)
        return -1;
    info = &crl->crl;
    ERR_clear_error();

    if (is_restore) {
        int out_len = 0;
        saved_enc = info->enc.enc;
        saved_len = info->enc.len;
        saved_mod = info->enc.modified;

        info->enc.len = val;
        info->enc.modified = modified ? 1 : 0;
        /* Passing out == NULL exercises the exact length guard with 0-byte copy. */
        ret = ossl_asn1_enc_restore(&out_len, NULL,
            (const ASN1_VALUE **)&info, ASN1_ITEM_rptr(X509_CRL_INFO));

        info->enc.enc = saved_enc;
        info->enc.len = saved_len;
        info->enc.modified = saved_mod;
        ERR_clear_error();
        return ret ? 1 : 0;
    }

    /* ossl_asn1_enc_save: allocate matching buffer only for small valid lengths;
     * lengths <= 0 or > INT_MAX are rejected before OPENSSL_malloc/memcpy. */
    info->enc.modified = modified ? 1 : 0;
    if (!neg && inlen_mag > 0 && inlen_mag <= 65536) {
        unsigned char *buf = calloc((size_t)inlen_mag, 1);
        if (buf == NULL)
            return -1;
        ret = ossl_asn1_enc_save((ASN1_VALUE **)&info, buf, val,
            ASN1_ITEM_rptr(X509_CRL_INFO));
        free(buf);
    } else {
        unsigned char dummy[1] = { 0 };
        ret = ossl_asn1_enc_save((ASN1_VALUE **)&info, dummy, val,
            ASN1_ITEM_rptr(X509_CRL_INFO));
    }
    ERR_clear_error();
    return ret ? 1 : 0;
}

static const char *siv_cipher_name(int key_bits) {
    if (key_bits == 128) return "AES-128-SIV";
    if (key_bits == 192) return "AES-192-SIV";
    if (key_bits == 256) return "AES-256-SIV";
    return NULL;
}

static const char *gcm_siv_cipher_name(int key_bits) {
    if (key_bits == 128) return "AES-128-GCM-SIV";
    if (key_bits == 192) return "AES-192-GCM-SIV";
    if (key_bits == 256) return "AES-256-GCM-SIV";
    return NULL;
}

static int siv_produce_sample_ct_tag(const EVP_CIPHER *cipher,
    const unsigned char *key, const unsigned char *aad, size_t aad_len,
    int with_aad, const unsigned char *pt, size_t pt_len, unsigned char *ct,
    int *ct_len_out, unsigned char tag[16]) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    OSSL_PARAM params[2];
    int outl = 0, finl = 0, ok = 0;

    if (ctx == NULL)
        return 0;
    if (!EVP_EncryptInit_ex(ctx, cipher, NULL, key, NULL))
        goto err;
    if (with_aad && !EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)aad_len))
        goto err;
    if (!EVP_EncryptUpdate(ctx, ct, &outl, pt, (int)pt_len))
        goto err;
    if (!EVP_EncryptFinal_ex(ctx, ct + outl, &finl))
        goto err;
    params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_CIPHER_PARAM_AEAD_TAG, tag, 16);
    params[1] = OSSL_PARAM_construct_end();
    if (!EVP_CIPHER_CTX_get_params(ctx, params))
        goto err;
    *ct_len_out = outl;
    ok = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int eval_h02(int after_payload, int in_nonnull, int key_bits,
    int mode_enc, int out_nonnull) {
    const char *cname = siv_cipher_name(key_bits);
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[64];
    unsigned char aad[16] = "openssl-siv-aad";
    unsigned char aad2[8] = "late-aad";
    unsigned char pt[16] = "0123456789abcdef";
    unsigned char ct[32] = { 0 };
    unsigned char outbuf[32] = { 0 };
    unsigned char tag[16] = { 0 };
    int ct_len = 0, outl = 0, rc = 0;

    if (cname == NULL)
        return -1;
    memset(key, 0x42, sizeof(key));

    cipher = EVP_CIPHER_fetch(NULL, cname, NULL);
    if (cipher == NULL)
        return -1;

    if (!mode_enc) {
        if (!siv_produce_sample_ct_tag(cipher, key, aad, sizeof(aad),
                after_payload, pt, sizeof(pt), ct, &ct_len, tag)) {
            EVP_CIPHER_free(cipher);
            return -1;
        }
    }

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        EVP_CIPHER_free(cipher);
        return -1;
    }
    ERR_clear_error();

    if (mode_enc) {
        if (!EVP_EncryptInit_ex(ctx, cipher, NULL, key, NULL))
            goto err;
    } else {
        OSSL_PARAM params[2];
        if (!EVP_DecryptInit_ex(ctx, cipher, NULL, key, NULL))
            goto err;
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_CIPHER_PARAM_AEAD_TAG, tag, sizeof(tag));
        params[1] = OSSL_PARAM_construct_end();
        if (!EVP_CIPHER_CTX_set_params(ctx, params))
            goto err;
    }

    if (after_payload) {
        if (mode_enc) {
            if (!EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)sizeof(aad)))
                goto err;
            if (!EVP_EncryptUpdate(ctx, outbuf, &outl, pt, (int)sizeof(pt)))
                goto err;
        } else {
            if (!EVP_DecryptUpdate(ctx, NULL, &outl, aad, (int)sizeof(aad)))
                goto err;
            if (!EVP_DecryptUpdate(ctx, outbuf, &outl, ct, ct_len))
                goto err;
        }
    }

    if (!in_nonnull) {
        if (mode_enc)
            rc = EVP_EncryptFinal_ex(ctx, outbuf, &outl);
        else
            rc = EVP_DecryptFinal_ex(ctx, outbuf, &outl);
    } else if (!out_nonnull) {
        if (mode_enc)
            rc = EVP_EncryptUpdate(ctx, NULL, &outl, aad2, (int)sizeof(aad2));
        else
            rc = EVP_DecryptUpdate(ctx, NULL, &outl, aad2, (int)sizeof(aad2));
    } else {
        if (mode_enc)
            rc = EVP_EncryptUpdate(ctx, outbuf, &outl, pt, (int)sizeof(pt));
        else
            rc = EVP_DecryptUpdate(ctx, outbuf, &outl, ct, ct_len);
    }

    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return rc ? 1 : 0;
err:
    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return -1;
}

static int eval_h03(int has_param, size_t iv_len, int key_bits) {
    const char *cname = gcm_siv_cipher_name(key_bits);
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[32];
    int rc = 0;

    if (cname == NULL)
        return -1;
    memset(key, 0x33, sizeof(key));

    cipher = EVP_CIPHER_fetch(NULL, cname, NULL);
    ctx = EVP_CIPHER_CTX_new();
    if (cipher == NULL || ctx == NULL) {
        EVP_CIPHER_CTX_free(ctx);
        EVP_CIPHER_free(cipher);
        return -1;
    }
    ERR_clear_error();

    if (!EVP_EncryptInit_ex(ctx, cipher, NULL, key, NULL)) {
        EVP_CIPHER_CTX_free(ctx);
        EVP_CIPHER_free(cipher);
        return -1;
    }

    if (has_param) {
        OSSL_PARAM params[2];
        params[0] = OSSL_PARAM_construct_size_t(
            OSSL_CIPHER_PARAM_AEAD_IVLEN, &iv_len);
        params[1] = OSSL_PARAM_construct_end();
        rc = EVP_CIPHER_CTX_set_params(ctx, params);
    } else {
        OSSL_PARAM params[1] = { OSSL_PARAM_construct_end() };
        rc = EVP_CIPHER_CTX_set_params(ctx, params);
    }

    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return rc ? 1 : 0;
}

static int eval_h04(unsigned long order_val, int order_neg) {
    EC_GROUP *group = NULL;
    EC_POINT *generator = NULL;
    EC_KEY *key = NULL;
    BIGNUM *order = NULL;
    int ok = 0;

    ERR_clear_error();
    group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    if (group == NULL)
        goto err;
    generator = EC_POINT_dup(EC_GROUP_get0_generator(group), group);
    order = BN_new();
    if (generator == NULL || order == NULL)
        goto err;
    if (!BN_set_word(order, order_val))
        goto err;
    if (order_neg && order_val > 0)
        BN_set_negative(order, 1);

    if (!EC_GROUP_set_generator(group, generator, order, BN_value_one()))
        goto err;
    key = EC_KEY_new();
    if (key == NULL || !EC_KEY_set_group(key, group))
        goto err;

    h04_install_alarm(2);
    ok = EC_KEY_generate_key(key);
    h04_clear_alarm();
err:
    ERR_clear_error();
    BN_free(order);
    EC_KEY_free(key);
    EC_POINT_free(generator);
    EC_GROUP_free(group);
    return ok ? 1 : 0;
}

static int run_witness(const char *cid) {
    if (strcmp(cid, "H01") == 0) {
        X509_CRL *crl = get_h01_crl();
        X509_CRL_INFO *info = NULL;
        long real_len = 0;
        int out_len = 0, rc = 0;

        if (crl == NULL) {
            fprintf(stderr, "SETUP_ERROR H01\n");
            return 2;
        }
        info = &crl->crl;
        real_len = info->enc.len;
        info->enc.len = (long)0x100000000L + real_len;
        ERR_clear_error();
        rc = ossl_asn1_enc_restore(&out_len, NULL,
            (const ASN1_VALUE **)&info, ASN1_ITEM_rptr(X509_CRL_INFO));
        info->enc.len = real_len;
        ERR_clear_error();
        if (rc != 0) {
            fprintf(stderr, "WITNESS_H01_ASN1_ENC_LEN_INT_MAX rc=%d truncated_len=%d\n",
                rc, out_len);
            return 1;
        }
        printf("CLEAN_OK H01\n");
        return 0;
    }

    if (strcmp(cid, "H02") == 0) {
        int rc = eval_h02(1, 1, 128, 1, 0);
        if (rc != 0) {
            fprintf(stderr, "WITNESS_H02_AES_SIV_AAD_AFTER_PAYLOAD rc=%d\n", rc);
            return 1;
        }
        printf("CLEAN_OK H02\n");
        return 0;
    }

    if (strcmp(cid, "H03") == 0) {
        int rc = eval_h03(1, 8, 128);
        if (rc != 0) {
            fprintf(stderr, "WITNESS_H03_AES_GCM_SIV_INVALID_IVLEN rc=%d\n", rc);
            return 1;
        }
        printf("CLEAN_OK H03\n");
        return 0;
    }

    if (strcmp(cid, "H04") == 0) {
        EC_GROUP *group = NULL;
        EC_POINT *generator = NULL;
        EC_KEY *key = NULL;
        BIGNUM *order = NULL;
        int ok = 0;
        unsigned long reason = 0;

        ERR_clear_error();
        group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
        if (group == NULL) {
            fprintf(stderr, "SETUP_ERROR H04\n");
            return 2;
        }
        generator = EC_POINT_dup(EC_GROUP_get0_generator(group), group);
        order = BN_new();
        key = EC_KEY_new();
        if (generator == NULL || order == NULL || key == NULL
            || !BN_one(order)
            || !EC_GROUP_set_generator(group, generator, order, BN_value_one())
            || !EC_KEY_set_group(key, group)) {
            BN_free(order);
            EC_KEY_free(key);
            EC_POINT_free(generator);
            EC_GROUP_free(group);
            fprintf(stderr, "SETUP_ERROR H04\n");
            return 2;
        }

        h04_install_alarm(2);
        ok = EC_KEY_generate_key(key);
        h04_clear_alarm();
        reason = ERR_GET_REASON(ERR_peek_last_error());
        ERR_clear_error();

        BN_free(order);
        EC_KEY_free(key);
        EC_POINT_free(generator);
        EC_GROUP_free(group);

        if (ok != 0 || reason != EC_R_INVALID_GROUP_ORDER) {
            fprintf(stderr, "WITNESS_H04_EC_KEY_INVALID_GROUP_ORDER ok=%d reason=%lu\n",
                ok, reason);
            return 1;
        }
        printf("CLEAN_OK H04\n");
        return 0;
    }

    fprintf(stderr, "Unknown Slot 1 witness case: %s\n", cid);
    return 2;
}

static int run_eval_vectors(void) {
    char line[4096];
    while (fgets(line, sizeof(line), stdin) != NULL) {
        char vid[128] = { 0 };
        char cid[32] = { 0 };
        if (sscanf(line, "%127s %31s", vid, cid) != 2)
            continue;

        if (strcmp(cid, "H01") == 0) {
            long long inlen = 0;
            int is_restore = 0, modified = 0, neg = 0, bit = -1;
            if (sscanf(line, "%127s %31s %lld %d %d %d",
                    vid, cid, &inlen, &is_restore, &modified, &neg) != 6) {
                fprintf(stderr, "BAD_INPUT H01 %s\n", vid);
                return 2;
            }
            bit = eval_h01(inlen, is_restore, modified, neg);
            if (bit < 0)
                return 2;
            oc_emit_result(vid, cid, bit);
        } else if (strcmp(cid, "H02") == 0) {
            int after_payload = 0, in_nonnull = 0, key_bits = 0, mode_enc = 0;
            int out_nonnull = 0, bit = -1;
            if (sscanf(line, "%127s %31s %d %d %d %d %d",
                    vid, cid, &after_payload, &in_nonnull, &key_bits,
                    &mode_enc, &out_nonnull) != 7) {
                fprintf(stderr, "BAD_INPUT H02 %s\n", vid);
                return 2;
            }
            bit = eval_h02(after_payload, in_nonnull, key_bits, mode_enc, out_nonnull);
            if (bit < 0)
                return 2;
            oc_emit_result(vid, cid, bit);
        } else if (strcmp(cid, "H03") == 0) {
            int has_param = 0, key_bits = 0, bit = -1;
            unsigned long long iv_len = 0;
            if (sscanf(line, "%127s %31s %d %llu %d",
                    vid, cid, &has_param, &iv_len, &key_bits) != 5) {
                fprintf(stderr, "BAD_INPUT H03 %s\n", vid);
                return 2;
            }
            bit = eval_h03(has_param, (size_t)iv_len, key_bits);
            if (bit < 0)
                return 2;
            oc_emit_result(vid, cid, bit);
        } else if (strcmp(cid, "H04") == 0) {
            unsigned long long order_val = 0;
            int order_neg = 0, bit = -1;
            if (sscanf(line, "%127s %31s %llu %d",
                    vid, cid, &order_val, &order_neg) != 4) {
                fprintf(stderr, "BAD_INPUT H04 %s\n", vid);
                return 2;
            }
            bit = eval_h04((unsigned long)order_val, order_neg);
            if (bit < 0)
                return 2;
            oc_emit_result(vid, cid, bit);
        } else {
            fprintf(stderr, "UNIMPLEMENTED_SLOT1_CASE %s %s\n", vid, cid);
            return 2;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    int rc = 2;
    if (argc >= 2 && strcmp(argv[1], "--smoke") == 0) {
        EVP_CIPHER *siv = EVP_CIPHER_fetch(NULL, "AES-128-SIV", NULL);
        EVP_CIPHER *gsiv = EVP_CIPHER_fetch(NULL, "AES-128-GCM-SIV", NULL);
        if (siv == NULL || gsiv == NULL) {
            EVP_CIPHER_free(siv);
            EVP_CIPHER_free(gsiv);
            fprintf(stderr, "SLOT1_CRYPTO_SMOKE_FAIL missing ciphers\n");
            return 1;
        }
        EVP_CIPHER_free(siv);
        EVP_CIPHER_free(gsiv);
        printf("SLOT1_CRYPTO_OK %s\n", OPENSSL_VERSION_STR);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--eval-vectors") == 0) {
        rc = run_eval_vectors();
        X509_CRL_free(g_h01_template_crl);
        return rc;
    }
    if (argc >= 3 && strcmp(argv[1], "--witness") == 0) {
        rc = run_witness(argv[2]);
        X509_CRL_free(g_h01_template_crl);
        return rc;
    }
    fprintf(stderr, "Usage: %s [--smoke | --eval-vectors | --witness H01..H04]\n", argv[0]);
    return 2;
}
