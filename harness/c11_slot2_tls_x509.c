/*
 * c11_slot2_tls_x509.c — Real White-Box C11 ASan+UBSan Harness (Peer 2: H05–H08)
 * Target: openssl-4.1.1 (LP64 ABI)
 *
 * Boundary tiers:
 *   - H05 (CVE-2026-107493): pure_public_api (PEM_X509_INFO_read_bio_ex)
 *   - H06 (CVE-2026-84786) : sole_tu_include (crypto/x509/x509_vfy.c -> check_dane_pkeys)
 *   - H07 (CVE-2026-35190) : linked_openssl_internal (tls1_get_supported_groups,
 *                            tls1_get_group_tuples, tls_parse_ctos_key_share)
 *   - H08 (CVE-2026-120665): linked_openssl_internal (tls_process_server_hello) +
 *                            pure public TLS 1.3 ECH+HRR BIO-pair handshake in --witness H08
 */
#define _POSIX_C_SOURCE 200809L
/* Match OpenSSL's release-mode build flag (NDEBUG in configdata.pm) before any
 * internal header defines ossl_assert(), so ossl_assert(cert != NULL) returns 0. */
#ifndef NDEBUG
#define NDEBUG 1
#endif

#include "c11_common.h"

#include <signal.h>
#include <unistd.h>

#include "ssl/ssl_local.h"
#include "ssl/statem/statem_local.h"
#include "crypto/x509/x509_vfy.c"

#include <openssl/bio.h>
#include <openssl/ech.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

/* ---- Global fixtures (generated dynamically in-memory, zero hardcoded certs) ---- */

static EVP_PKEY *g_ca_key = NULL;
static X509 *g_ca_cert = NULL;
static char *g_cert_pem = NULL;
static size_t g_cert_pem_len = 0;
static int g_x509_ex_idx = -1;
static int g_tagged_freed = 0;
static const char *g_crash_token = NULL;

static void tagged_free_cb(void *parent, void *ptr, CRYPTO_EX_DATA *ad,
                           int idx, long argl, void *argp)
{
    (void)parent;
    (void)ad;
    (void)idx;
    (void)argl;
    if (ptr != NULL && argp != NULL)
        (*(int *)argp)++;
}

static void crash_signal_handler(int sig)
{
    (void)sig;
    if (g_crash_token != NULL) {
        ssize_t unused = write(2, g_crash_token, strlen(g_crash_token));
        unused += write(2, "\n", 1);
        (void)unused;
    }
    _exit(139);
}

static void install_crash_handler(const char *token)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = crash_signal_handler;
    sigemptyset(&sa.sa_mask);
    g_crash_token = token;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGABRT, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGILL, &sa, NULL);
}

static SSL_CONNECTION *slot2_conn_from_ssl(SSL *ssl)
{
    if (ssl == NULL || ssl->type != SSL_TYPE_SSL_CONNECTION)
        return NULL;
    return (SSL_CONNECTION *)ssl;
}

static int init_fixtures(void)
{
    X509_NAME *name = NULL;
    ASN1_INTEGER *serial = NULL;
    X509V3_CTX v3ctx;
    X509_EXTENSION *san = NULL;
    BIO *bio = NULL;
    char *pem_ptr = NULL;
    long pem_len = 0;

    if (g_ca_cert != NULL)
        return 1;

    g_x509_ex_idx = X509_get_ex_new_index(0, &g_tagged_freed, NULL, NULL,
                                          tagged_free_cb);
    if (g_x509_ex_idx < 0)
        return 0;

    g_ca_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    if (g_ca_key == NULL)
        return 0;

    g_ca_cert = X509_new();
    if (g_ca_cert == NULL)
        return 0;

    if (!X509_set_version(g_ca_cert, 2))
        return 0;
    serial = ASN1_INTEGER_new();
    if (serial == NULL || !ASN1_INTEGER_set(serial, 1) ||
        !X509_set_serialNumber(g_ca_cert, serial)) {
        ASN1_INTEGER_free(serial);
        return 0;
    }
    ASN1_INTEGER_free(serial);

    if (!X509_gmtime_adj(X509_getm_notBefore(g_ca_cert), -3600) ||
        !X509_gmtime_adj(X509_getm_notAfter(g_ca_cert), 86400 * 30))
        return 0;

    name = (X509_NAME *)X509_get_subject_name(g_ca_cert);
    if (!X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                    (const unsigned char *)"outer.example", -1, -1, 0) ||
        !X509_set_issuer_name(g_ca_cert, name) ||
        !X509_set_pubkey(g_ca_cert, g_ca_key))
        return 0;

    X509V3_set_ctx_nodb(&v3ctx);
    X509V3_set_ctx(&v3ctx, g_ca_cert, g_ca_cert, NULL, NULL, 0);
    san = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_subject_alt_name,
                              "DNS:outer.example,DNS:inner.example");
    if (san == NULL || !X509_add_ext(g_ca_cert, san, -1)) {
        X509_EXTENSION_free(san);
        return 0;
    }
    X509_EXTENSION_free(san);

    if (X509_sign(g_ca_cert, g_ca_key, EVP_sha256()) <= 0)
        return 0;

    bio = BIO_new(BIO_s_mem());
    if (bio == NULL || !PEM_write_bio_X509(bio, g_ca_cert)) {
        BIO_free(bio);
        return 0;
    }
    pem_len = BIO_get_mem_data(bio, &pem_ptr);
    if (pem_len <= 0) {
        BIO_free(bio);
        return 0;
    }
    g_cert_pem = OPENSSL_malloc((size_t)pem_len + 1);
    if (g_cert_pem == NULL) {
        BIO_free(bio);
        return 0;
    }
    memcpy(g_cert_pem, pem_ptr, (size_t)pem_len);
    g_cert_pem[pem_len] = '\0';
    g_cert_pem_len = (size_t)pem_len;
    BIO_free(bio);
    return 1;
}

static void cleanup_fixtures(void)
{
    OPENSSL_free(g_cert_pem);
    g_cert_pem = NULL;
    X509_free(g_ca_cert);
    g_ca_cert = NULL;
    EVP_PKEY_free(g_ca_key);
    g_ca_key = NULL;
}

/* ---- H05 (CVE-2026-107493): pure_public_api PEM_X509_INFO_read_bio_ex ---- */

static int eval_h05(int has_caller, int expect_ok, int preserve_cnt, int pushed_cnt,
                    int *out_corrupt)
{
    static const char k_malformed[] =
        "-----BEGIN CERTIFICATE-----\n"
        "MAA=\n"
        "-----END CERTIFICATE-----\n";
    STACK_OF(X509_INFO) *sk = NULL;
    STACK_OF(X509_INFO) *ret = NULL;
    BIO *bp = NULL;
    X509 *held = NULL;
    int tagged = 0;
    int corrupt = 0;
    int result = -1;

    *out_corrupt = 0;
    g_tagged_freed = 0;

    if (has_caller) {
        sk = sk_X509_INFO_new_null();
        if (sk == NULL)
            return -1;
        for (int i = 0; i < preserve_cnt; i++) {
            X509_INFO *xi = X509_INFO_new();
            X509 *dup = X509_dup(g_ca_cert);
            if (xi == NULL || dup == NULL) {
                X509_INFO_free(xi);
                X509_free(dup);
                corrupt = 1;
                goto done;
            }
            xi->x509 = dup;
            if (!sk_X509_INFO_push(sk, xi)) {
                X509_INFO_free(xi);
                corrupt = 1;
                goto done;
            }
            if (i == 0) {
                held = dup;
                if (!X509_up_ref(held) ||
                    !X509_set_ex_data(held, g_x509_ex_idx, &g_tagged_freed)) {
                    corrupt = 1;
                    goto done;
                }
                tagged = 1;
            }
        }
    }

    bp = BIO_new(BIO_s_mem());
    if (bp == NULL) {
        corrupt = 1;
        goto done;
    }
    for (int i = 0; i < pushed_cnt; i++) {
        if (BIO_write(bp, g_cert_pem, (int)g_cert_pem_len) != (int)g_cert_pem_len) {
            corrupt = 1;
            goto done;
        }
    }
    if (!expect_ok) {
        if (BIO_puts(bp, k_malformed) <= 0) {
            corrupt = 1;
            goto done;
        }
    }

    ERR_clear_error();
    ret = PEM_X509_INFO_read_bio_ex(bp, sk, NULL, NULL, NULL, NULL);

    if (tagged) {
        /* On a reverted build, the buggy cleanup freed sk's entries so dropping our
         * extra reference invokes tagged_free_cb immediately (g_tagged_freed != 0). */
        X509_free(held);
        held = NULL;
        if (g_tagged_freed != 0) {
            corrupt = 1;
            /* Do not pop_free sk: its entries are already dangling on reverted builds. */
            sk = NULL;
            ret = NULL;
            goto done;
        }
    }

    if (ret != NULL) {
        int got = sk_X509_INFO_num(ret);
        int want = has_caller ? (preserve_cnt + pushed_cnt) : pushed_cnt;
        if (got != want)
            corrupt = 1;
        if (has_caller && ret != sk)
            corrupt = 1;
        result = corrupt ? -1 : 1;
        sk_X509_INFO_pop_free(ret, X509_INFO_free);
        sk = NULL;
        ret = NULL;
    } else {
        if (has_caller) {
            int got = sk_X509_INFO_num(sk);
            if (got != preserve_cnt)
                corrupt = 1;
        }
        result = corrupt ? -1 : 0;
        sk_X509_INFO_pop_free(sk, X509_INFO_free);
        sk = NULL;
    }

    if (tagged && g_tagged_freed != 1)
        corrupt = 1;

done:
    X509_free(held);
    if (sk != NULL)
        sk_X509_INFO_pop_free(sk, X509_INFO_free);
    BIO_free(bp);
    ERR_clear_error();
    *out_corrupt = corrupt;
    return corrupt ? -1 : result;
}

static int witness_h05(void)
{
    int corrupt = 0;
    int r = eval_h05(1, 0, 1, 1, &corrupt);
    if (corrupt || r != 0) {
        fprintf(stderr, "WITNESS_H05_PEM_CALLER_STACK_CORRUPT corrupt=%d r=%d\n", corrupt, r);
        fflush(stderr);
        return 1;
    }
    printf("CLEAN_OK H05\n");
    return 0;
}

/* ---- H06 (CVE-2026-84786): sole_tu_include check_dane_pkeys ---- */

static int eval_h06(int num_untrusted, int chain_len, int cert_non_null, int *out_post_ok)
{
    X509_STORE_CTX *ctx = NULL;
    SSL_DANE dane;
    danetls_record *rec = NULL;
    int ix = num_untrusted > 0 ? num_untrusted - 1 : 0;
    int rc = X509_TRUST_UNTRUSTED;
    int post_ok = 1;

    *out_post_ok = 0;
    memset(&dane, 0, sizeof(dane));

    ctx = X509_STORE_CTX_new();
    if (ctx == NULL)
        return -1;
    ctx->chain = sk_X509_new_null();
    dane.trecs = sk_danetls_record_new_null();
    rec = OPENSSL_zalloc(sizeof(*rec));
    if (ctx->chain == NULL || dane.trecs == NULL || rec == NULL) {
        OPENSSL_free(rec);
        sk_danetls_record_free(dane.trecs);
        X509_STORE_CTX_free(ctx);
        return -1;
    }

    rec->usage = DANETLS_USAGE_DANE_TA;
    rec->selector = DANETLS_SELECTOR_SPKI;
    rec->mtype = DANETLS_MATCHING_FULL;
    if (!EVP_PKEY_up_ref(g_ca_key) || !sk_danetls_record_push(dane.trecs, rec)) {
        EVP_PKEY_free(rec->spki);
        OPENSSL_free(rec);
        sk_danetls_record_free(dane.trecs);
        X509_STORE_CTX_free(ctx);
        return -1;
    }
    rec->spki = g_ca_key;

    for (int i = 0; i < chain_len; i++) {
        if (!cert_non_null && i == ix) {
            if (!sk_X509_push(ctx->chain, NULL))
                post_ok = 0;
        } else {
            if (!X509_up_ref(g_ca_cert) || !sk_X509_push(ctx->chain, g_ca_cert))
                post_ok = 0;
        }
    }

    ctx->dane = &dane;
    ctx->num_untrusted = num_untrusted;
    ERR_clear_error();

    rc = check_dane_pkeys(ctx);

    if (rc == X509_TRUST_TRUSTED) {
        if (dane.mdpth != ix || sk_X509_num(ctx->chain) != ix + 1)
            post_ok = 0;
    }

    ctx->dane = NULL;
    EVP_PKEY_free(rec->spki);
    OPENSSL_free(rec);
    sk_danetls_record_free(dane.trecs);
    X509_STORE_CTX_free(ctx);
    ERR_clear_error();

    *out_post_ok = post_ok;
    if (!post_ok)
        return -1;
    return rc == X509_TRUST_TRUSTED ? 1 : 0;
}

static int witness_h06(void)
{
    int post_ok = 0;
    install_crash_handler("WITNESS_H06_DANE_PKEYS_NEG_INDEX_NPE");
    int r = eval_h06(0, 1, 1, &post_ok);
    g_crash_token = NULL;
    if (!post_ok || r != 1) {
        fprintf(stderr, "WITNESS_H06_DANE_PKEYS_NEG_INDEX_NPE post_ok=%d r=%d\n", post_ok, r);
        fflush(stderr);
        return 1;
    }
    printf("CLEAN_OK H06\n");
    return 0;
}

/* ---- H07 (CVE-2026-35190): linked_openssl_internal key_share tuple bounds ---- */

static int parse_size_list(const char *tok, size_t *out, size_t cap, size_t *out_len)
{
    size_t n = 0;
    const char *p = tok;

    if (strcmp(tok, "-") == 0) {
        *out_len = 0;
        return 1;
    }
    while (*p != '\0') {
        char *end = NULL;
        unsigned long v = strtoul(p, &end, 10);
        if (end == p || n >= cap)
            return 0;
        out[n++] = (size_t)v;
        if (*end == ',')
            p = end + 1;
        else if (*end == '\0')
            break;
        else
            return 0;
    }
    *out_len = n;
    return 1;
}

static int eval_h07(size_t srvr_groups, const size_t *tuples, size_t ntuples)
{
    static const uint16_t k_groups_pool[8] = {
        0x0017, /* secp256r1 */
        0x0018, /* secp384r1 */
        0x001d, /* x25519 */
        0x001e, /* x448 */
        0x0019, /* secp521r1 */
        0x0101, /* ffdhe3072 */
        0x0102, /* ffdhe4096 */
        0x0103, /* ffdhe6144 */
    };
    /* Disjoint peer group so tls_parse_ctos_key_share walks every server tuple. */
    uint16_t peer_groups[1] = { 0x0100 /* ffdhe2048 */ };
    uint16_t srvr_buf[8];
    size_t tuple_buf[16];
    unsigned char ks_wire[2] = { 0x00, 0x00 }; /* empty client_shares vector */
    PACKET pkt;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    SSL_CONNECTION *sc = NULL;
    uint16_t *orig_sg = NULL, *orig_pg = NULL;
    size_t orig_sgl = 0, orig_pgl = 0;
    size_t *orig_t = NULL;
    size_t orig_tl = 0;
    int ok = 0;

    if (srvr_groups > 8 || ntuples > 16)
        return -1;
    memcpy(srvr_buf, k_groups_pool, srvr_groups * sizeof(uint16_t));
    memcpy(tuple_buf, tuples, ntuples * sizeof(size_t));

    ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL)
        return -1;
    ssl = SSL_new(ctx);
    sc = slot2_conn_from_ssl(ssl);
    if (sc == NULL) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return -1;
    }

    orig_sg = sc->ext.supportedgroups;
    orig_sgl = sc->ext.supportedgroups_len;
    orig_t = sc->ext.tuples;
    orig_tl = sc->ext.tuples_len;
    orig_pg = sc->ext.peer_supportedgroups;
    orig_pgl = sc->ext.peer_supportedgroups_len;

    sc->version = TLS1_3_VERSION;
    sc->s3.group_id = 0;
    sc->ext.supportedgroups = srvr_buf;
    sc->ext.supportedgroups_len = srvr_groups;
    sc->ext.tuples = tuple_buf;
    sc->ext.tuples_len = ntuples;
    sc->ext.peer_supportedgroups = peer_groups;
    sc->ext.peer_supportedgroups_len = 1;

    PACKET_buf_init(&pkt, ks_wire, sizeof(ks_wire));
    ERR_clear_error();
    ok = tls_parse_ctos_key_share(sc, &pkt, SSL_EXT_CLIENT_HELLO, NULL, 0);

    sc->ext.supportedgroups = orig_sg;
    sc->ext.supportedgroups_len = orig_sgl;
    sc->ext.tuples = orig_t;
    sc->ext.tuples_len = orig_tl;
    sc->ext.peer_supportedgroups = orig_pg;
    sc->ext.peer_supportedgroups_len = orig_pgl;

    SSL_free(ssl);
    SSL_CTX_free(ctx);
    ERR_clear_error();
    return ok ? 1 : 0;
}

static int witness_h07(void)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    SSL_CONNECTION *sc = NULL;
    const uint16_t *sg = NULL;
    const size_t *st = NULL;
    size_t sglen = 0, stlen = 0, tsum = 0;
    uint16_t peer_groups[1] = { 0x0100 /* ffdhe2048 */ };
    unsigned char ks_wire[2] = { 0x00, 0x00 };
    uint16_t *orig_pg = NULL;
    size_t orig_pgl = 0;
    PACKET pkt;
    int mismatch = 0;
    int parse_ok = 0;

    install_crash_handler("WITNESS_H07_SUITEB_KEYSHARE_OOB_READ");
    ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL)
        return 1;
    /* Configure 4 groups across 2 tuples; Suite B replaces supportedgroups with 1 curve. */
    if (!SSL_CTX_set1_groups_list(ctx, "P-521:X25519 / P-256:P-384")) {
        SSL_CTX_free(ctx);
        return 1;
    }
    ssl = SSL_new(ctx);
    sc = slot2_conn_from_ssl(ssl);
    if (sc == NULL) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return 1;
    }
    SSL_set_cert_flags(ssl, SSL_CERT_FLAG_SUITEB_128_LOS_ONLY);
    sc->version = TLS1_3_VERSION;

    tls1_get_supported_groups(sc, &sg, &sglen);
    tls1_get_group_tuples(sc, &st, &stlen);
    for (size_t i = 0; i < stlen; i++) {
        if (st[i] > SIZE_MAX - tsum) {
            mismatch = 1;
            break;
        }
        tsum += st[i];
    }
    if (tsum > sglen) {
        mismatch = 1;
        fprintf(stderr, "WITNESS_H07_SUITEB_KEYSHARE_OOB_READ sglen=%zu tsum=%zu stlen=%zu\n",
                sglen, tsum, stlen);
        fflush(stderr);
    }

    orig_pg = sc->ext.peer_supportedgroups;
    orig_pgl = sc->ext.peer_supportedgroups_len;
    sc->ext.peer_supportedgroups = peer_groups;
    sc->ext.peer_supportedgroups_len = 1;
    PACKET_buf_init(&pkt, ks_wire, sizeof(ks_wire));
    parse_ok = tls_parse_ctos_key_share(sc, &pkt, SSL_EXT_CLIENT_HELLO, NULL, 0);
    sc->ext.peer_supportedgroups = orig_pg;
    sc->ext.peer_supportedgroups_len = orig_pgl;

    SSL_free(ssl);
    SSL_CTX_free(ctx);
    g_crash_token = NULL;
    ERR_clear_error();

    if (mismatch || !parse_ok) {
        if (!mismatch)
            fprintf(stderr, "WITNESS_H07_SUITEB_KEYSHARE_OOB_READ parse_ok=%d\n", parse_ok);
        fflush(stderr);
        return 1;
    }
    printf("CLEAN_OK H07\n");
    return 0;
}

/* ---- H08 (CVE-2026-120665): linked_openssl_internal tls_process_server_hello ---- */

static OSSL_ECHSTORE *make_fresh_echstore(const char *public_name, int with_key)
{
    OSSL_ECHSTORE *es = OSSL_ECHSTORE_new(NULL, NULL);
    OSSL_HPKE_SUITE suite = {
        OSSL_HPKE_KEM_ID_P256,
        OSSL_HPKE_KDF_ID_HKDF_SHA256,
        OSSL_HPKE_AEAD_ID_AES_GCM_128
    };
    if (es == NULL)
        return NULL;
    if (OSSL_ECHSTORE_new_config(es, OSSL_ECH_CURRENT_VERSION, 64,
                                 public_name, suite) != 1) {
        OSSL_ECHSTORE_free(es);
        return NULL;
    }
    if (!with_key) {
        char *pub = NULL, *cfg_b64 = NULL;
        int has_priv = 0, for_retry = 0;
        time_t secs = 0;
        unsigned char raw[1024];
        int raw_len = 0;
        OSSL_ECHSTORE *pub_es = NULL;
        BIO *b = NULL;

        if (OSSL_ECHSTORE_get1_info(es, 0, &secs, &pub, &cfg_b64,
                                    &has_priv, &for_retry) != 1) {
            OPENSSL_free(pub);
            OPENSSL_free(cfg_b64);
            OSSL_ECHSTORE_free(es);
            return NULL;
        }
        /* Export PEM and reload only public config list via read_echconfiglist. */
        b = BIO_new(BIO_s_mem());
        if (b != NULL && OSSL_ECHSTORE_write_pem(es, 0, b) == 1) {
            /* Decode base64 ECHConfigList (strip PEM headers/newlines via get1_info). */
            (void)raw;
            (void)raw_len;
        }
        BIO_free(b);
        OPENSSL_free(pub);
        OPENSSL_free(cfg_b64);
        OSSL_ECHSTORE_free(es);
        pub_es = OSSL_ECHSTORE_new(NULL, NULL);
        return pub_es;
    }
    return es;
}

static int get_echconfiglist_bytes(OSSL_ECHSTORE *es, unsigned char **out, size_t *out_len)
{
    char *pub = NULL, *b64 = NULL;
    int has_priv = 0, for_retry = 0;
    time_t secs = 0;
    size_t blen = 0;
    unsigned char *buf = NULL;
    BIO *pem = NULL;
    char *name = NULL, *hdr = NULL;
    long dlen = 0;
    unsigned char *der = NULL;
    int ok = 0;

    *out = NULL;
    *out_len = 0;
    pem = BIO_new(BIO_s_mem());
    if (pem == NULL || OSSL_ECHSTORE_write_pem(es, 0, pem) != 1)
        goto err;
    /* OSSL_ECHSTORE_write_pem emits PRIVATE KEY followed by ECHCONFIG. */
    while (PEM_read_bio(pem, &name, &hdr, &der, &dlen) == 1) {
        if (name != NULL && strcmp(name, "ECHCONFIG") == 0 && dlen > 0) {
            *out = der;
            *out_len = (size_t)dlen;
            der = NULL;
            ok = 1;
            break;
        }
        OPENSSL_free(name);
        name = NULL;
        OPENSSL_free(hdr);
        hdr = NULL;
        OPENSSL_free(der);
        der = NULL;
    }
err:
    (void)pub;
    (void)b64;
    (void)has_priv;
    (void)for_retry;
    (void)secs;
    (void)blen;
    (void)buf;
    OPENSSL_free(name);
    OPENSSL_free(hdr);
    OPENSSL_free(der);
    BIO_free(pem);
    return ok;
}

static void build_tls13_sh(unsigned char *buf, size_t *out_len, const unsigned char rnd[32])
{
    size_t off = 0;
    /* legacy_version = TLS 1.2 (0x0303) */
    buf[off++] = 0x03;
    buf[off++] = 0x03;
    /* random */
    memcpy(buf + off, rnd, 32);
    off += 32;
    /* legacy_session_id = empty */
    buf[off++] = 0x00;
    /* cipher_suite = TLS_AES_128_GCM_SHA256 (0x1301) */
    buf[off++] = 0x13;
    buf[off++] = 0x01;
    /* legacy_compression_method = 0 */
    buf[off++] = 0x00;
    /* extensions length = 0 (avoids unsolicited-extension check without ClientHello state) */
    buf[off++] = 0x00;
    buf[off++] = 0x00;
    *out_len = off;
}

static int prepare_h08_conn(SSL_CTX *ctx, OSSL_ECHSTORE *es, int after_hrr,
                            int hrr_acc, const char *inner_name,
                            const char *outer_name, SSL **out_ssl,
                            SSL_CONNECTION **out_sc)
{
    SSL *ssl = SSL_new(ctx);
    SSL_CONNECTION *sc = slot2_conn_from_ssl(ssl);
    BIO *rbio = NULL, *wbio = NULL;
    static const unsigned char k_dummy_inner_ch[] = {
        SSL3_MT_CLIENT_HELLO, 0x00, 0x00, 0x04, 0x03, 0x03, 0x00, 0x00
    };

    if (sc == NULL) {
        SSL_free(ssl);
        return 0;
    }
    rbio = BIO_new(BIO_s_mem());
    wbio = BIO_new(BIO_s_mem());
    if (rbio == NULL || wbio == NULL) {
        BIO_free(rbio);
        BIO_free(wbio);
        SSL_free(ssl);
        return 0;
    }
    SSL_set_bio(ssl, rbio, wbio);
    if (SSL_set1_echstore(ssl, es) != 1) {
        SSL_free(ssl);
        return 0;
    }
    SSL_set_connect_state(ssl);
    sc->version = TLS1_3_VERSION;
    sc->s3.tmp.min_ver = TLS1_3_VERSION;
    sc->s3.tmp.max_ver = TLS1_3_VERSION;
    if (sc->session == NULL) {
        sc->session = SSL_SESSION_new();
        if (sc->session == NULL) {
            SSL_free(ssl);
            return 0;
        }
    }
    sc->s3.tmp.new_cipher = SSL_CIPHER_find(ssl, (const unsigned char *)"\x13\x01");
    if (sc->s3.tmp.new_cipher == NULL) {
        SSL_free(ssl);
        return 0;
    }
    if (!ssl3_init_finished_mac(sc)) {
        SSL_free(ssl);
        return 0;
    }
    memset(sc->ext.ech.client_random, 0x42, SSL3_RANDOM_SIZE);
    sc->ext.ech.attempted = 1;
    sc->ext.ech.attempted_type = TLSEXT_TYPE_ech;
    sc->ext.ech.grease = OSSL_ECH_NOT_GREASE;
    sc->ext.ech.ch_depth = 0;
    sc->ext.ech.done = 0;
    sc->ext.ech.outer_hostname = OPENSSL_strdup(outer_name);
    if (sc->ext.ech.outer_hostname == NULL) {
        SSL_free(ssl);
        return 0;
    }
    sc->ext.ech.innerch = OPENSSL_memdup(k_dummy_inner_ch, sizeof(k_dummy_inner_ch));
    sc->ext.ech.innerch_len = sizeof(k_dummy_inner_ch);
    if (sc->ext.ech.innerch == NULL) {
        SSL_free(ssl);
        return 0;
    }
    if (ossl_ech_intbuf_add(sc, k_dummy_inner_ch, sizeof(k_dummy_inner_ch), 0) != 1) {
        SSL_free(ssl);
        return 0;
    }
    if (after_hrr) {
        sc->hello_retry_request = SSL_HRR_PENDING;
        sc->ext.ech.success = hrr_acc ? 1 : 0;
        if (hrr_acc) {
            memset(sc->ext.ech.hrrsignal, 0xaa, OSSL_ECH_SIGNAL_LEN);
            sc->ext.ech.hrrsignal_p = sc->ext.ech.hrrsignal;
            sc->ext.hostname = OPENSSL_strdup(inner_name);
        } else {
            sc->ext.ech.hrrsignal_p = NULL;
            sc->ext.ech.former_inner = OPENSSL_strdup(inner_name);
            sc->ext.hostname = OPENSSL_strdup(outer_name);
        }
    } else {
        sc->hello_retry_request = SSL_HRR_NONE;
        sc->ext.ech.success = hrr_acc ? 1 : 0;
        if (hrr_acc) {
            memset(sc->ext.ech.hrrsignal, 0xaa, OSSL_ECH_SIGNAL_LEN);
            sc->ext.ech.hrrsignal_p = sc->ext.ech.hrrsignal;
        }
        sc->ext.hostname = OPENSSL_strdup(inner_name);
    }
    if (sc->ext.hostname == NULL) {
        SSL_free(ssl);
        return 0;
    }
    *out_ssl = ssl;
    *out_sc = sc;
    return 1;
}

static int compute_valid_sh_accept_random(SSL_CTX *ctx, OSSL_ECHSTORE *es,
                                          int after_hrr, int hrr_acc,
                                          unsigned char out_rnd[32])
{
    SSL *tmp = NULL;
    SSL_CONNECTION *tsc = NULL;
    unsigned char shbuf[128];
    size_t shlen = 0;
    unsigned char prelude[4];
    unsigned char sig[OSSL_ECH_SIGNAL_LEN] = { 0 };

    memset(out_rnd, 0x11, 24);
    memset(out_rnd + 24, 0x00, 8);
    if (!prepare_h08_conn(ctx, es, after_hrr, hrr_acc,
                          "inner.example", "outer.example", &tmp, &tsc))
        return 0;
    build_tls13_sh(shbuf, &shlen, out_rnd);
    prelude[0] = SSL3_MT_SERVER_HELLO;
    prelude[1] = (unsigned char)((shlen >> 16) & 0xff);
    prelude[2] = (unsigned char)((shlen >> 8) & 0xff);
    prelude[3] = (unsigned char)(shlen & 0xff);
    if (ossl_ech_intbuf_add(tsc, prelude, sizeof(prelude), 0) != 1 ||
        ossl_ech_intbuf_add(tsc, shbuf, shlen, 0) != 1 ||
        ossl_ech_calc_confirm(tsc, 0, sig, shlen) != 1) {
        SSL_free(tmp);
        return 0;
    }
    memcpy(out_rnd + 24, sig, OSSL_ECH_SIGNAL_LEN);
    SSL_free(tmp);
    return 1;
}

static int eval_h08(int after_hrr, int hrr_acc, int sh_acc, int check_kind)
{
    SSL_CTX *ctx = NULL;
    OSSL_ECHSTORE *es = NULL;
    SSL *ssl = NULL;
    SSL_CONNECTION *sc = NULL;
    unsigned char rnd[32];
    unsigned char shbuf[128];
    size_t shlen = 0;
    PACKET pkt;
    MSG_PROCESS_RETURN mpr;
    unsigned long err;
    int actual_code = -1;
    static const char *k_inner = "inner.example";
    static const char *k_outer = "outer.example";

    ctx = SSL_CTX_new(TLS_client_method());
    es = make_fresh_echstore(k_outer, 1);
    if (ctx == NULL || es == NULL) {
        OSSL_ECHSTORE_free(es);
        SSL_CTX_free(ctx);
        return -1;
    }

    if (sh_acc) {
        if (!compute_valid_sh_accept_random(ctx, es, after_hrr, hrr_acc, rnd)) {
            OSSL_ECHSTORE_free(es);
            SSL_CTX_free(ctx);
            return -1;
        }
    } else {
        memset(rnd, 0x11, 24);
        memset(rnd + 24, 0x55, 8); /* mismatched confirm signal */
    }

    if (!prepare_h08_conn(ctx, es, after_hrr, hrr_acc, k_inner, k_outer, &ssl, &sc)) {
        OSSL_ECHSTORE_free(es);
        SSL_CTX_free(ctx);
        return -1;
    }

    build_tls13_sh(shbuf, &shlen, rnd);
    PACKET_buf_init(&pkt, shbuf, shlen);
    ERR_clear_error();
    mpr = tls_process_server_hello(sc, &pkt);
    err = ERR_peek_error();

    if (mpr == MSG_PROCESS_ERROR && ERR_GET_REASON(err) == SSL_R_ECH_REQUIRED) {
        actual_code = 0;
    } else if (sc->ext.ech.success == 1 && sc->ext.ech.done == 1) {
        actual_code = 1;
    } else if (sc->ext.ech.former_inner != NULL &&
               strcmp(sc->ext.ech.former_inner, k_inner) == 0 &&
               sc->ext.hostname != NULL &&
               strcmp(sc->ext.hostname, k_outer) == 0) {
        actual_code = after_hrr ? 3 : 2;
    } else if (sc->ext.ech.former_inner != NULL &&
               strcmp(sc->ext.ech.former_inner, k_outer) == 0) {
        /* Double fallback overwrote former_inner with outer_hostname. */
        actual_code = 2;
    } else {
        actual_code = -1;
    }

    SSL_free(ssl);
    OSSL_ECHSTORE_free(es);
    SSL_CTX_free(ctx);
    ERR_clear_error();
    if (actual_code < 0)
        return -1;
    return actual_code == check_kind ? 1 : 0;
}

static int run_ech_hrr_pair_case(int server_has_other_ech, int *out_bad_reason)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *sssl = NULL, *cssl = NULL;
    BIO *cbio = NULL, *sbio = NULL;
    OSSL_ECHSTORE *es_client = NULL, *es_server = NULL;
    unsigned char *ecl = NULL;
    size_t ecl_len = 0;
    char *cinner = NULL, *couter = NULL;
    unsigned char *retry = NULL;
    size_t retry_len = 0;
    int cret = -1, sret = -1, status = -999;
    int ok = 0;
    unsigned long cerr = 0;

    *out_bad_reason = 0;
    sctx = SSL_CTX_new(TLS_server_method());
    cctx = SSL_CTX_new(TLS_client_method());
    if (sctx == NULL || cctx == NULL)
        goto end;
    SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(sctx, TLS1_3_VERSION);
    SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(cctx, TLS1_3_VERSION);
    if (!SSL_CTX_use_certificate(sctx, g_ca_cert) ||
        !SSL_CTX_use_PrivateKey(sctx, g_ca_key))
        goto end;

    es_client = make_fresh_echstore("outer.example", 1);
    if (es_client == NULL) {
        *out_bad_reason = 10;
        goto end;
    }
    if (!get_echconfiglist_bytes(es_client, &ecl, &ecl_len)) {
        *out_bad_reason = 11;
        goto end;
    }
    if (server_has_other_ech) {
        OSSL_ECHSTORE *tmp_es = make_fresh_echstore("outer.example", 1);
        BIO *pem_bio = BIO_new(BIO_s_mem());
        es_server = OSSL_ECHSTORE_new(NULL, NULL);
        if (tmp_es == NULL || pem_bio == NULL || es_server == NULL ||
            OSSL_ECHSTORE_write_pem(tmp_es, 0, pem_bio) != 1 ||
            OSSL_ECHSTORE_read_pem(es_server, pem_bio, OSSL_ECH_FOR_RETRY) != 1 ||
            !SSL_CTX_set1_echstore(sctx, es_server)) {
            BIO_free(pem_bio);
            OSSL_ECHSTORE_free(tmp_es);
            *out_bad_reason = 12;
            goto end;
        }
        BIO_free(pem_bio);
        OSSL_ECHSTORE_free(tmp_es);
    }

    sssl = SSL_new(sctx);
    cssl = SSL_new(cctx);
    if (sssl == NULL || cssl == NULL) {
        *out_bad_reason = 13;
        goto end;
    }
    if (!BIO_new_bio_pair(&cbio, 0, &sbio, 0)) {
        *out_bad_reason = 14;
        goto end;
    }
    SSL_set_bio(cssl, cbio, cbio);
    cbio = NULL;
    SSL_set_bio(sssl, sbio, sbio);
    sbio = NULL;

    if (!SSL_set1_ech_config_list(cssl, ecl, ecl_len)) {
        *out_bad_reason = 15;
        goto end;
    }
    if (!SSL_set_tlsext_host_name(cssl, "inner.example") ||
        !SSL_set1_groups_list(sssl, "P-384")) {
        *out_bad_reason = 16;
        goto end;
    }

    SSL_set_accept_state(sssl);
    SSL_set_connect_state(cssl);
    for (int step = 0; step < 32; step++) {
        if (cret <= 0) {
            cret = SSL_do_handshake(cssl);
            if (cret <= 0) {
                int ce = SSL_get_error(cssl, cret);
                if (ce != SSL_ERROR_WANT_READ && ce != SSL_ERROR_WANT_WRITE) {
                    cerr = ERR_peek_last_error();
                    if (sret > 0)
                        break;
                }
            }
        }
        if (sret <= 0) {
            sret = SSL_do_handshake(sssl);
            if (sret <= 0) {
                int se = SSL_get_error(sssl, sret);
                if (se != SSL_ERROR_WANT_READ && se != SSL_ERROR_WANT_WRITE && cret != 0)
                    break;
            }
        }
        if (cret > 0 && sret > 0)
            break;
        if (cerr != 0 && sret <= 0 &&
            SSL_get_error(sssl, sret) != SSL_ERROR_WANT_READ &&
            SSL_get_error(sssl, sret) != SSL_ERROR_WANT_WRITE)
            break;
    }

    if (cret > 0) {
        *out_bad_reason = 1;
        goto end;
    }
    SSL_set_verify_result(cssl, X509_V_OK);
    status = SSL_ech_get1_status(cssl, &cinner, &couter);
    int want_status = server_has_other_ech ? SSL_ECH_STATUS_FAILED_ECH : SSL_ECH_STATUS_FAILED;
    if (status != want_status ||
        cinner == NULL || strcmp(cinner, "inner.example") != 0 ||
        couter == NULL || strcmp(couter, "outer.example") != 0) {
        *out_bad_reason = 2;
        goto end;
    }
    if (server_has_other_ech) {
        if (!SSL_ech_get1_retry_config(cssl, &retry, &retry_len) ||
            retry == NULL || retry_len == 0) {
            *out_bad_reason = 3;
            goto end;
        }
    }
    ok = 1;
end:
    OPENSSL_free(cinner);
    OPENSSL_free(couter);
    OPENSSL_free(retry);
    OPENSSL_free(ecl);
    BIO_free(cbio);
    BIO_free(sbio);
    SSL_free(sssl);
    SSL_free(cssl);
    OSSL_ECHSTORE_free(es_server);
    OSSL_ECHSTORE_free(es_client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    ERR_clear_error();
    return ok;
}

static int witness_h08(void)
{
    int bad0 = 0, bad1 = 0;
    int ok0 = run_ech_hrr_pair_case(1, &bad0);
    int ok1 = run_ech_hrr_pair_case(0, &bad1);
    if (!ok0 || !ok1) {
        fprintf(stderr, "WITNESS_H08_ECH_HRR_FALLBACK_MISMATCH ok0=%d(r=%d) ok1=%d(r=%d)\n",
                ok0, bad0, ok1, bad1);
        fflush(stderr);
        return 1;
    }
    /* Also verify post-HRR reject-then-accept mismatch fails fatally. */
    int mm = eval_h08(1, 0, 1, 0);
    if (mm != 1) {
        fprintf(stderr, "WITNESS_H08_ECH_HRR_FALLBACK_MISMATCH mismatch_eval=%d\n", mm);
        fflush(stderr);
        return 1;
    }
    printf("CLEAN_OK H08\n");
    return 0;
}

/* ---- CLI Entrypoint ---- */

int main(int argc, char **argv)
{
    int rc = 2;
    if (!init_fixtures()) {
        fprintf(stderr, "INIT_FIXTURES_FAILED\n");
        cleanup_fixtures();
        return 2;
    }

    if (argc >= 2 && strcmp(argv[1], "--smoke") == 0) {
        SSL_CTX *ctx = SSL_CTX_new(TLS_method());
        if (ctx == NULL) {
            cleanup_fixtures();
            return 1;
        }
        SSL_CTX_free(ctx);
        printf("SLOT2_TLS_X509_OK %s\n", OPENSSL_VERSION_STR);
        cleanup_fixtures();
        return 0;
    }

    if (argc >= 3 && strcmp(argv[1], "--witness") == 0) {
        if (strcmp(argv[2], "H05") == 0)
            rc = witness_h05();
        else if (strcmp(argv[2], "H06") == 0)
            rc = witness_h06();
        else if (strcmp(argv[2], "H07") == 0)
            rc = witness_h07();
        else if (strcmp(argv[2], "H08") == 0)
            rc = witness_h08();
        else
            fprintf(stderr, "UNKNOWN_WITNESS %s\n", argv[2]);
        cleanup_fixtures();
        return rc;
    }

    if (argc >= 2 && strcmp(argv[1], "--eval-vectors") == 0) {
        char line[4096];
        while (fgets(line, sizeof(line), stdin) != NULL) {
            char vid[128] = { 0 }, cid[32] = { 0 };
            char t1[512] = { 0 }, t2[512] = { 0 }, t3[512] = { 0 }, t4[512] = { 0 };
            int nf = sscanf(line, "%127s %31s %511s %511s %511s %511s",
                            vid, cid, t1, t2, t3, t4);
            if (nf < 2)
                continue;
            if (strcmp(cid, "H05") == 0 && nf == 6) {
                /* sorted keys: has_caller_stack, ok, preserve_cnt, pushed_cnt */
                int corrupt = 0;
                int bit = eval_h05(atoi(t1), atoi(t2), atoi(t3), atoi(t4), &corrupt);
                oc_emit_result(vid, cid, bit);
            } else if (strcmp(cid, "H06") == 0 && nf == 5) {
                /* sorted keys: cert_non_null, chain_len, num_untrusted */
                int post_ok = 0;
                int bit = eval_h06(atoi(t3), atoi(t2), atoi(t1), &post_ok);
                oc_emit_result(vid, cid, bit);
            } else if (strcmp(cid, "H07") == 0 && nf == 4) {
                /* sorted keys: srvr_groups, tuples */
                size_t tuples[16];
                size_t ntuples = 0;
                if (!parse_size_list(t2, tuples, 16, &ntuples)) {
                    oc_emit_result(vid, cid, -1);
                } else {
                    int bit = eval_h07((size_t)strtoul(t1, NULL, 10), tuples, ntuples);
                    oc_emit_result(vid, cid, bit);
                }
            } else if (strcmp(cid, "H08") == 0 && nf == 6) {
                /* sorted keys: after_hrr, check_kind, hrr_acc, sh_acc */
                int bit = eval_h08(atoi(t1), atoi(t3), atoi(t4), atoi(t2));
                oc_emit_result(vid, cid, bit);
            } else {
                fprintf(stderr, "BAD_SLOT2_VECTOR %s %s nf=%d\n", vid, cid, nf);
                cleanup_fixtures();
                return 2;
            }
        }
        cleanup_fixtures();
        return 0;
    }

    fprintf(stderr, "Usage: %s [--smoke | --eval-vectors | --witness H05..H08]\n", argv[0]);
    cleanup_fixtures();
    return 2;
}
