/*
 * c11_slot3_quic_bio.c — White-Box ASan+UBSan C11 Harness (Peer 3: H09-H12)
 * Target: openssl-4.1.1 (commit e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39)
 *
 * Boundary tiers:
 *   H09 (CVE-2026-95691):  linked_openssl_internal (ossl_quic_rstream_*)
 *   H10 (CVE-2026-88822):  pure_public_api (BIO_new_dgram + BIO_ctrl/BIO_dgram_detect_peer_addr)
 *   H11 (CVE-2026-107494): linked_openssl_internal (ossl_quic_channel_on_new_conn_id + CFQ)
 *   H12 (CVE-2026-124709): linked_openssl_internal (ossl_quic_stream_map_*)
 *
 * Compiles identically against both clean and reverted H09/H11 headers (never references
 * range_locked, locked_range, ossl_sframe_set_{lock,unlock}_range, or on_new_conn_id_handled).
 */
#include "c11_common.h"

/* Match OpenSSL lib build CPPFLAGS_Q (-DNDEBUG) so OSSL_LIST_MEMBER layout matches libssl.a ABI. */
#ifndef NDEBUG
#define NDEBUG 1
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/opensslv.h>
#include <openssl/ssl.h>

#include "internal/bio_addr.h"
#include "internal/quic_cfq.h"
#include "internal/quic_channel.h"
#include "internal/quic_record_rx.h"
#include "internal/quic_ssl.h"
#include "internal/quic_stream.h"
#include "internal/quic_stream_map.h"
#include "internal/quic_strm_reas.h"
#include "internal/quic_wire.h"
#include "ssl/quic/quic_channel_local.h"
#include "ssl/quic/quic_record_rx_local.h"

/* -------------------------------------------------------------------------- */
/* H09 (CVE-2026-95691): QUIC rstream zero-copy range lock                    */
/* -------------------------------------------------------------------------- */

static OSSL_QRX_PKT *pkt_test_new(size_t datagram_len) {
    RXE *rxe = OPENSSL_zalloc(sizeof(*rxe));
    if (rxe == NULL)
        return NULL;
    rxe->refcount = 1;
    rxe->datagram_len = datagram_len;
    rxe->pkt.datagram_len = datagram_len;
    return &rxe->pkt;
}

static size_t pkt_test_refcount(const OSSL_QRX_PKT *pkt) {
    return ((const RXE *)pkt)->refcount;
}

static void pkt_test_free(OSSL_QRX_PKT *pkt) {
    OPENSSL_free((RXE *)pkt);
}

static int eval_h09(size_t cover_len, size_t data_len, int locked, int op) {
    QUIC_CHANNEL *ch = NULL;
    QUIC_RSTREAM_QPARM *rsqp = NULL;
    QUIC_RSTREAM *qrs = NULL;
    OSSL_QRX_PKT *pkt[5] = {0};
    unsigned char *head = NULL, *cover = NULL, *rbuf = NULL;
    unsigned char future[3] = {0x42, 0x42, 0x42};
    const unsigned char *rec = NULL, *rec2 = NULL;
    size_t rec_len = 0, rec_len2 = 0, readbytes = 0, i;
    int fin = 0, fin2 = 0, ret = 0, cover_corrupt = 0;

    if (data_len == 0)
        return 0;

    head = malloc(data_len);
    rbuf = malloc(data_len);
    cover = cover_len > 0 ? malloc(cover_len) : NULL;
    if (!head || !rbuf || (cover_len > 0 && !cover))
        goto done;
    memset(head, 0x41, data_len);
    memset(rbuf, 0, data_len);
    if (cover)
        memset(cover, 0x58, cover_len);

    for (i = 0; i < 5; i++) {
        pkt[i] = pkt_test_new(1500);
        if (!pkt[i])
            goto done;
    }

    ch = OPENSSL_zalloc(sizeof(*ch));
    if (!ch)
        goto done;
    rsqp = ossl_quic_rstream_qparm_new(ch);
    qrs = ossl_quic_rstream_new(NULL, NULL, rsqp);
    if (!rsqp || !qrs)
        goto done;

    if (!ossl_quic_rstream_queue_data(qrs, pkt[0], 0, head, data_len, 0))
        goto done;

    if (locked) {
        if (!ossl_quic_rstream_get_record(qrs, &rec, &rec_len, &fin) ||
            rec == NULL || rec_len != data_len || pkt_test_refcount(pkt[0]) != 2)
            goto done;

        if (cover_len > data_len) {
            if (!ossl_quic_rstream_queue_data(qrs, pkt[1], data_len, &future[0], 1, 0) ||
                !ossl_quic_rstream_queue_data(qrs, pkt[2], data_len + 32, &future[1], 1, 0) ||
                !ossl_quic_rstream_queue_data(qrs, pkt[3], data_len + 64, &future[2], 1, 0))
                goto done;
        }
        if (cover_len > 0) {
            if (!ossl_quic_rstream_queue_data(qrs, pkt[4], 0, cover, cover_len, 0))
                goto done;
            if (pkt_test_refcount(pkt[0]) != 2 || memcmp(rec, head, data_len) != 0)
                cover_corrupt = 1;
        }

        if (op == 0) {
            ret = ossl_quic_rstream_read(qrs, rbuf, data_len, &readbytes, &fin2);
        } else if (op == 1) {
            ret = ossl_quic_rstream_get_record(qrs, &rec2, &rec_len2, &fin2);
        } else if (op == 2) {
            ret = ossl_quic_rstream_release_record(qrs, rec_len);
            if (cover_corrupt)
                ret = 0;
        } else {
            ret = 0;
        }
        if (op != 2 && !cover_corrupt)
            (void)ossl_quic_rstream_release_record(qrs, rec_len);
    } else {
        if (cover_len > 0) {
            if (!ossl_quic_rstream_queue_data(qrs, pkt[4], 0, cover, cover_len, 0))
                goto done;
        }
        if (op == 0) {
            ret = ossl_quic_rstream_read(qrs, rbuf, data_len, &readbytes, &fin2);
        } else if (op == 1) {
            ret = ossl_quic_rstream_get_record(qrs, &rec, &rec_len, &fin2);
            if (ret)
                (void)ossl_quic_rstream_release_record(qrs, rec_len);
        } else if (op == 2) {
            ret = ossl_quic_rstream_release_record(qrs, 0);
        } else {
            ret = 0;
        }
    }

done:
    ossl_quic_rstream_free(qrs);
    ossl_quic_rstream_qparm_destroy(rsqp);
    for (i = 0; i < 5; i++)
        pkt_test_free(pkt[i]);
    ossl_quic_channel_free(ch);
    free(head);
    free(cover);
    free(rbuf);
    return ret ? 1 : 0;
}

static int witness_h09(void) {
    QUIC_CHANNEL *ch = NULL;
    QUIC_RSTREAM_QPARM *rsqp = NULL;
    QUIC_RSTREAM *qrs = NULL, *qrs2 = NULL;
    OSSL_QRX_PKT *pkt[5] = {0};
    unsigned char head[32], future[3] = {0x42, 0x42, 0x42}, cover[128], rbuf[32];
    const unsigned char *rec = NULL, *rec2 = NULL;
    size_t rec_len = 0, rec_len2 = 0, readbytes = 0, i;
    int fin = 0, fin2 = 0, failed = 0;
    const char *reason = "";

    memset(head, 0x41, sizeof(head));
    memset(cover, 0x58, sizeof(cover));
    memset(rbuf, 0, sizeof(rbuf));

    for (i = 0; i < 5; i++) {
        pkt[i] = pkt_test_new(1200);
        if (!pkt[i]) {
            failed = 1;
            reason = "alloc_pkt";
            goto done;
        }
    }
    ch = OPENSSL_zalloc(sizeof(*ch));
    if (!ch || !(rsqp = ossl_quic_rstream_qparm_new(ch)) ||
        !(qrs = ossl_quic_rstream_new(NULL, NULL, rsqp)) ||
        !(qrs2 = ossl_quic_rstream_new(NULL, NULL, rsqp))) {
        failed = 1;
        reason = "alloc_rstream";
        goto done;
    }

    if (!ossl_quic_rstream_queue_data(qrs, pkt[0], 0, head, sizeof(head), 0) ||
        !ossl_quic_rstream_queue_data(qrs, pkt[1], 32, &future[0], 1, 0) ||
        !ossl_quic_rstream_queue_data(qrs, pkt[2], 64, &future[1], 1, 0) ||
        !ossl_quic_rstream_queue_data(qrs, pkt[3], 96, &future[2], 1, 0) ||
        !ossl_quic_rstream_get_record(qrs, &rec, &rec_len, &fin) ||
        rec_len != sizeof(head) || pkt_test_refcount(pkt[0]) != 2) {
        failed = 1;
        reason = "setup_get_record";
        goto done;
    }

    if (ossl_quic_rstream_read(qrs, rbuf, sizeof(rbuf), &readbytes, &fin2) != 0) {
        failed = 1;
        reason = "read_bypassed_lock";
        goto done;
    }
    if (ossl_quic_rstream_get_record(qrs, &rec2, &rec_len2, &fin2) != 0) {
        failed = 1;
        reason = "nested_get_record_bypassed_lock";
        goto done;
    }
    if (!ossl_quic_rstream_queue_data(qrs, pkt[4], 0, cover, sizeof(cover), 0)) {
        failed = 1;
        reason = "cover_queue_failed";
        goto done;
    }
    if (pkt_test_refcount(pkt[0]) != 2) {
        failed = 1;
        reason = "head_chunk_pkt_dropped_while_locked";
        goto done;
    }
    if (memcmp(rec, head, sizeof(head)) != 0) {
        failed = 1;
        reason = "head_record_corrupted_while_locked";
        goto done;
    }
    if (!ossl_quic_rstream_release_record(qrs, rec_len) || pkt_test_refcount(pkt[0]) != 1) {
        failed = 1;
        reason = "release_failed";
        goto done;
    }
    if (!ossl_quic_rstream_queue_data(qrs2, pkt[0], 0, head, sizeof(head), 0) ||
        ossl_quic_rstream_release_record(qrs2, 0) != 0) {
        failed = 1;
        reason = "release_succeeded_without_lock";
        goto done;
    }

done:
    ossl_quic_rstream_free(qrs2);
    ossl_quic_rstream_free(qrs);
    ossl_quic_rstream_qparm_destroy(rsqp);
    for (i = 0; i < 5; i++)
        pkt_test_free(pkt[i]);
    ossl_quic_channel_free(ch);
    if (failed) {
        fprintf(stderr, "WITNESS_H09_QUIC_RSTREAM_RELOC_UAF reason=%s\n", reason);
        return 1;
    }
    printf("CLEAN_OK H09\n");
    return 0;
}

/* -------------------------------------------------------------------------- */
/* H10 (CVE-2026-88822): BIO_CTRL_DGRAM_DETECT_PEER_ADDR                      */
/* -------------------------------------------------------------------------- */

static volatile unsigned char g_stack_sink = 0;

__attribute__((noinline))
static void poison_stack(void) {
    volatile unsigned char pad[256];
    for (size_t i = 0; i < sizeof(pad); i++)
        pad[i] = 0xAA;
    g_stack_sink ^= pad[255];
}

static int make_udp_socket(int family, int do_connect, int *fd_out, int *peer_fd_out,
                           BIO **bio_out,
                           struct sockaddr_storage *expected_ss, socklen_t *expected_len) {
    int af = (family == 10) ? AF_INET6 : AF_INET;
    int s1 = -1, s2 = -1;
    struct sockaddr_storage local_ss;
    socklen_t local_len = 0;
    BIO *b = NULL;

    memset(&local_ss, 0, sizeof(local_ss));
    memset(expected_ss, 0, sizeof(*expected_ss));

    s1 = socket(af, SOCK_DGRAM, 0);
    if (s1 < 0)
        return 0;

    if (af == AF_INET6) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&local_ss;
        a->sin6_family = AF_INET6;
        a->sin6_addr = in6addr_loopback;
        a->sin6_port = 0;
        local_len = sizeof(*a);
    } else {
        struct sockaddr_in *a = (struct sockaddr_in *)&local_ss;
        a->sin_family = AF_INET;
        a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a->sin_port = 0;
        local_len = sizeof(*a);
    }

    if (bind(s1, (struct sockaddr *)&local_ss, local_len) != 0) {
        close(s1);
        return 0;
    }

    /* Wrap the fd before connect() so BIO_C_SET_FD leaves data->peer == AF_UNSPEC
     * and BIO_CTRL_DGRAM_DETECT_PEER_ADDR exercises its getpeername() path. */
    b = BIO_new_dgram(s1, BIO_CLOSE);
    if (!b) {
        close(s1);
        return 0;
    }

    if (do_connect) {
        s2 = socket(af, SOCK_DGRAM, 0);
        if (s2 < 0) {
            BIO_free(b);
            return 0;
        }
        if (bind(s2, (struct sockaddr *)&local_ss, local_len) != 0) {
            BIO_free(b);
            close(s2);
            return 0;
        }
        *expected_len = sizeof(*expected_ss);
        if (getsockname(s2, (struct sockaddr *)expected_ss, expected_len) != 0 ||
            connect(s1, (struct sockaddr *)expected_ss, *expected_len) != 0) {
            BIO_free(b);
            close(s2);
            return 0;
        }
    } else {
        memcpy(expected_ss, &local_ss, local_len);
        *expected_len = local_len;
    }

    *fd_out = s1;
    *peer_fd_out = s2;
    *bio_out = b;
    return 1;
}

static int eval_h10(int connected, int family, long passed_len, int preset_peer, int xaddr_zeroed) {
    int fd = -1, peer_fd = -1, ok = 0;
    struct sockaddr_storage expected_ss;
    socklen_t expected_len = 0;
    BIO *b = NULL;
    BIO_ADDR preset_ba, detected;
    long ret;

    (void)xaddr_zeroed;

    if (!make_udp_socket(family, connected, &fd, &peer_fd, &b, &expected_ss, &expected_len))
        return 0;

    if (preset_peer) {
        memset(&preset_ba, 0, sizeof(preset_ba));
        if (family == 10) {
            struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&expected_ss;
            a6->sin6_port = htons(4433);
            if (!BIO_ADDR_rawmake(&preset_ba, AF_INET6, &a6->sin6_addr,
                                  sizeof(a6->sin6_addr), a6->sin6_port))
                goto done;
        } else {
            struct sockaddr_in *a4 = (struct sockaddr_in *)&expected_ss;
            a4->sin_port = htons(4433);
            if (!BIO_ADDR_rawmake(&preset_ba, AF_INET, &a4->sin_addr,
                                  sizeof(a4->sin_addr), a4->sin_port))
                goto done;
        }
        (void)BIO_dgram_set_peer(b, &preset_ba);
    }

    memset(&detected, 0x55, sizeof(detected));
    poison_stack();
    ret = BIO_ctrl(b, BIO_CTRL_DGRAM_DETECT_PEER_ADDR, passed_len, &detected);
    ok = (ret > 0 && (socklen_t)ret == expected_len &&
          memcmp(&detected.sa, &expected_ss, expected_len) == 0);

done:
    BIO_free(b);
    if (peer_fd >= 0)
        close(peer_fd);
    return ok ? 1 : 0;
}

static int witness_h10(void) {
    int fd = -1, peer_fd = -1;
    struct sockaddr_storage expected_ss;
    socklen_t expected_len = 0;
    BIO *b = NULL;
    BIO_ADDR detected;
    long ret;

    if (!make_udp_socket(10, 1, &fd, &peer_fd, &b, &expected_ss, &expected_len)) {
        fprintf(stderr, "WITNESS_H10_BIO_DGRAM_UNINIT_PEER_ADDR reason=ipv6_socket_failed\n");
        return 1;
    }

    memset(&detected, 0x55, sizeof(detected));
    poison_stack();
    ret = BIO_dgram_detect_peer_addr(b, &detected);
    int mismatch = (ret != (long)expected_len) ||
                   (memcmp(&detected.sa, &expected_ss, expected_len) != 0);
    BIO_free(b);
    close(peer_fd);

    if (mismatch) {
        fprintf(stderr, "WITNESS_H10_BIO_DGRAM_UNINIT_PEER_ADDR ret=%ld expected_len=%u\n",
                ret, (unsigned)expected_len);
        return 1;
    }
    printf("CLEAN_OK H10\n");
    return 0;
}

/* -------------------------------------------------------------------------- */
/* H11 (CVE-2026-107494): NEW_CONNECTION_ID retransmission backlog            */
/* -------------------------------------------------------------------------- */

static size_t count_cfq_retire_cid(const QUIC_CFQ *cfq) {
    size_t n = 0;
    QUIC_CFQ_ITEM *it;
    if (!cfq)
        return 0;
    for (it = ossl_quic_cfq_get_priority_head(cfq, QUIC_PN_SPACE_APP);
         it != NULL;
         it = ossl_quic_cfq_item_get_priority_next(it, QUIC_PN_SPACE_APP)) {
        if (ossl_quic_cfq_item_get_frame_type(it) == OSSL_QUIC_FRAME_TYPE_RETIRE_CONN_ID)
            n++;
    }
    return n;
}

static int eval_h11(uint64_t cur_retire, uint64_t cur_seq, uint64_t new_retire, uint64_t new_seq) {
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    QUIC_CHANNEL *ch = NULL;
    OSSL_QUIC_FRAME_NEW_CONN_ID f;
    size_t before = 0, after = 0;
    int ok = 0;

    ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    if (!ctx)
        return 0;
    ssl = SSL_new(ctx);
    if (!ssl)
        goto done;
    ch = ossl_quic_conn_get_channel(ssl);
    if (!ch || !ch->cfq || !ch->srtm || !ch->txp)
        goto done;

    ch->state = QUIC_CHANNEL_STATE_ACTIVE;
    ch->cur_remote_dcid.id_len = 8;
    memset(ch->cur_remote_dcid.id, 0x11, 8);
    ch->cur_remote_seq_num = cur_seq;
    ch->cur_retire_prior_to = cur_retire;

    memset(&f, 0, sizeof(f));
    f.seq_num = new_seq;
    f.retire_prior_to = new_retire;
    f.conn_id.id_len = 8;
    memset(f.conn_id.id, 0x33, 8);
    memset(f.stateless_reset.token, 0x22, sizeof(f.stateless_reset.token));

    before = count_cfq_retire_cid(ch->cfq);
    ossl_quic_channel_on_new_conn_id(ch, &f);
    after = count_cfq_retire_cid(ch->cfq);

    ok = ossl_quic_channel_is_active(ch) &&
         (after > before || ch->cur_remote_seq_num != cur_seq);

done:
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return ok ? 1 : 0;
}

static int witness_h11(void) {
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    QUIC_CHANNEL *ch = NULL;
    OSSL_QUIC_FRAME_NEW_CONN_ID f;
    size_t before = 0, after = 0;
    int failed = 0;

    ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    ssl = ctx ? SSL_new(ctx) : NULL;
    ch = ssl ? ossl_quic_conn_get_channel(ssl) : NULL;
    if (!ch || !ch->cfq || !ch->srtm || !ch->txp) {
        fprintf(stderr, "WITNESS_H11_QUIC_RETIRE_CONN_ID_BACKLOG reason=channel_setup_failed\n");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return 1;
    }

    ch->state = QUIC_CHANNEL_STATE_ACTIVE;
    ch->cur_remote_dcid.id_len = 8;
    memset(ch->cur_remote_dcid.id, 0x11, 8);
    ch->cur_remote_seq_num = 5;
    ch->cur_retire_prior_to = 0;

    memset(&f, 0, sizeof(f));
    f.seq_num = 5;
    f.retire_prior_to = 5;
    f.conn_id.id_len = 8;
    memset(f.conn_id.id, 0x33, 8);
    memset(f.stateless_reset.token, 0x22, sizeof(f.stateless_reset.token));

    before = count_cfq_retire_cid(ch->cfq);
    ossl_quic_channel_on_new_conn_id(ch, &f);
    ossl_quic_channel_on_new_conn_id(ch, &f);
    after = count_cfq_retire_cid(ch->cfq);

    if (after != before)
        failed = 1;

    SSL_free(ssl);
    SSL_CTX_free(ctx);
    if (failed) {
        fprintf(stderr, "WITNESS_H11_QUIC_RETIRE_CONN_ID_BACKLOG queued_retire_delta=%zu\n",
                after - before);
        return 1;
    }
    printf("CLEAN_OK H11\n");
    return 0;
}

/* -------------------------------------------------------------------------- */
/* H12 (CVE-2026-124709): qsm_recv_part_is_terminal GC                        */
/* -------------------------------------------------------------------------- */

static int eval_h12(int recv_state, int send_kind, int stop_acked) {
    QUIC_CHANNEL *ch = NULL;
    QUIC_STREAM_MAP qsm;
    QUIC_STREAM *qs = NULL;
    int gc_ready = 0;
    uint64_t sid = (send_kind == 0) ? 0x03 : 0x01;
    int stype = (send_kind == 0)
        ? (QUIC_STREAM_INITIATOR_SERVER | QUIC_STREAM_DIR_UNI)
        : (QUIC_STREAM_INITIATOR_SERVER | QUIC_STREAM_DIR_BIDI);

    memset(&qsm, 0, sizeof(qsm));
    ch = OPENSSL_zalloc(sizeof(*ch));
    if (!ch)
        return 0;
    if (!ossl_quic_stream_map_init(&qsm, NULL, NULL, NULL, NULL, ch)) {
        OPENSSL_free(ch);
        return 0;
    }

    qs = ossl_quic_stream_map_alloc(&qsm, sid, stype);
    if (!qs) {
        ossl_quic_stream_map_cleanup(&qsm);
        OPENSSL_free(ch);
        return 0;
    }

    if (send_kind == 1)
        qs->send_state = QUIC_SSTREAM_STATE_DATA_RECVD;
    else if (send_kind == 2)
        qs->send_state = QUIC_SSTREAM_STATE_RESET_RECVD;
    else
        qs->send_state = QUIC_SSTREAM_STATE_NONE;
    qs->recv_state = (unsigned int)recv_state;
    qs->deleted = 1;
    qs->acked_stop_sending = stop_acked ? 1U : 0U;

    ossl_quic_stream_map_update_state(&qsm, qs);
    gc_ready = qs->ready_for_gc ? 1 : 0;

    ossl_quic_stream_map_cleanup(&qsm);
    OPENSSL_free(ch);
    return gc_ready;
}

static int witness_h12(void) {
    static const unsigned int terminal_states[4] = {
        QUIC_RSTREAM_STATE_DATA_RECVD,
        QUIC_RSTREAM_STATE_DATA_READ,
        QUIC_RSTREAM_STATE_RESET_RECVD,
        QUIC_RSTREAM_STATE_RESET_READ
    };
    QUIC_CHANNEL *ch = NULL;
    QUIC_STREAM_MAP qsm;
    int leaked = 0;

    memset(&qsm, 0, sizeof(qsm));
    ch = OPENSSL_zalloc(sizeof(*ch));
    if (!ch || !ossl_quic_stream_map_init(&qsm, NULL, NULL, NULL, NULL, ch)) {
        OPENSSL_free(ch);
        fprintf(stderr, "WITNESS_H12_QUIC_STREAM_MAP_TERMINAL_LEAK reason=init_failed\n");
        return 1;
    }

    for (size_t i = 0; i < 4; i++) {
        uint64_t sid = 0x03 + (i << 2);
        QUIC_STREAM *qs = ossl_quic_stream_map_alloc(
            &qsm, sid, QUIC_STREAM_INITIATOR_SERVER | QUIC_STREAM_DIR_UNI);
        if (!qs) {
            leaked++;
            continue;
        }
        qs->send_state = QUIC_SSTREAM_STATE_NONE;
        qs->recv_state = terminal_states[i];
        qs->deleted = 1;
        qs->acked_stop_sending = 0;

        ossl_quic_stream_map_update_state(&qsm, qs);
        ossl_quic_stream_map_gc(&qsm);
        if (ossl_quic_stream_map_get_by_id(&qsm, sid) != NULL)
            leaked++;
    }

    ossl_quic_stream_map_cleanup(&qsm);
    OPENSSL_free(ch);

    if (leaked > 0) {
        fprintf(stderr, "WITNESS_H12_QUIC_STREAM_MAP_TERMINAL_LEAK leaked_streams=%d\n", leaked);
        return 1;
    }
    printf("CLEAN_OK H12\n");
    return 0;
}

/* -------------------------------------------------------------------------- */
/* CLI Entrypoint                                                             */
/* -------------------------------------------------------------------------- */

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--smoke") == 0) {
        BIO *b = BIO_new(BIO_s_mem());
        if (!b)
            return 1;
        BIO_free(b);
        if (witness_h09() != 0 || witness_h10() != 0 ||
            witness_h11() != 0 || witness_h12() != 0)
            return 1;
        printf("SLOT3_QUIC_BIO_OK %s\n", OPENSSL_VERSION_STR);
        return 0;
    }

    if (argc >= 3 && strcmp(argv[1], "--witness") == 0) {
        if (strcmp(argv[2], "H09") == 0) return witness_h09();
        if (strcmp(argv[2], "H10") == 0) return witness_h10();
        if (strcmp(argv[2], "H11") == 0) return witness_h11();
        if (strcmp(argv[2], "H12") == 0) return witness_h12();
        fprintf(stderr, "Unknown witness case: %s\n", argv[2]);
        return 2;
    }

    if (argc >= 2 && strcmp(argv[1], "--eval-vectors") == 0) {
        char line[4096];
        while (fgets(line, sizeof(line), stdin) != NULL) {
            char vid[128] = {0}, cid[32] = {0};
            if (sscanf(line, "%127s %31s", vid, cid) != 2)
                continue;
            if (strcmp(cid, "H09") == 0) {
                unsigned long long cover_len = 0, data_len = 0;
                int locked = 0, op = 0;
                if (sscanf(line, "%127s %31s %llu %llu %d %d",
                           vid, cid, &cover_len, &data_len, &locked, &op) != 6) {
                    fprintf(stderr, "BAD_ROW %s %s\n", vid, cid);
                    return 2;
                }
                oc_emit_result(vid, cid, eval_h09((size_t)cover_len, (size_t)data_len, locked, op));
            } else if (strcmp(cid, "H10") == 0) {
                int connected = 0, family = 0, preset_peer = 0, xaddr_zeroed = 0;
                long passed_len = 0;
                if (sscanf(line, "%127s %31s %d %d %ld %d %d",
                           vid, cid, &connected, &family, &passed_len, &preset_peer, &xaddr_zeroed) != 7) {
                    fprintf(stderr, "BAD_ROW %s %s\n", vid, cid);
                    return 2;
                }
                oc_emit_result(vid, cid, eval_h10(connected, family, passed_len, preset_peer, xaddr_zeroed));
            } else if (strcmp(cid, "H11") == 0) {
                unsigned long long cur_retire = 0, cur_seq = 0, new_retire = 0, new_seq = 0;
                if (sscanf(line, "%127s %31s %llu %llu %llu %llu",
                           vid, cid, &cur_retire, &cur_seq, &new_retire, &new_seq) != 6) {
                    fprintf(stderr, "BAD_ROW %s %s\n", vid, cid);
                    return 2;
                }
                oc_emit_result(vid, cid, eval_h11(cur_retire, cur_seq, new_retire, new_seq));
            } else if (strcmp(cid, "H12") == 0) {
                int recv_state = 0, send_kind = 0, stop_acked = 0;
                if (sscanf(line, "%127s %31s %d %d %d", vid, cid, &recv_state, &send_kind, &stop_acked) != 5) {
                    fprintf(stderr, "BAD_ROW %s %s\n", vid, cid);
                    return 2;
                }
                oc_emit_result(vid, cid, eval_h12(recv_state, send_kind, stop_acked));
            } else {
                fprintf(stderr, "UNIMPLEMENTED_SLOT3_CASE %s %s\n", vid, cid);
                return 2;
            }
        }
        return 0;
    }

    fprintf(stderr, "Usage: %s [--smoke | --eval-vectors | --witness H09..H12]\n", argv[0]);
    return 2;
}
