/*
 * HQ-Sphere (Harmonic Quaternion Sphere) C ABI Header
 * Dual-Licensed under GNU AGPL-3.0 or HQ-Sphere Commercial License.
 */

#ifndef HQ_SPHERE_H
#define HQ_SPHERE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HQ_FINGERPRINT_SIZE 56

typedef struct HQScanSummaryC {
    double   noise_ratio;
    uint32_t segment_count;
    uint32_t anomaly_count;
    int64_t  first_anomaly_offset;
    int64_t  first_anomaly_len;
} HQScanSummaryC;

typedef struct HQMediaStegoC {
    uint32_t format_code;      /* 0=unknown, 1=png, 2=webp_lossless, 3=webp_lossy, 4=bmp, 5=wav_pcm, 6=jpeg */
    uint32_t width;
    uint32_t height;
    uint64_t trailing_bytes;
    uint8_t  lsb_applicable;
    uint8_t  is_flat_synthetic;
    uint8_t  lsb_suspicious;
    uint8_t  _pad;
    double   chi2_seq_prob;
    double   rs_payload_est;
} HQMediaStegoC;

/* The caller owns all buffers. Use a readable input of len <= PTRDIFF_MAX
 * bytes (NULL is allowed for zero bytes) and a writable 56-byte output.
 * Use parallel=0 for the reference reduction. Optimized reductions can round
 * differently. Only complementing whole 64-bit words preserves d_inv. */
int32_t  hq_fingerprint_bytes(const uint8_t *data, size_t len, int32_t parallel, uint8_t *out_56);
float    hq_fingerprint_d_full(const uint8_t *a_56, const uint8_t *b_56);
float    hq_fingerprint_d_inv(const uint8_t *a_56, const uint8_t *b_56);
float    hq_fingerprint_delta_theta(const uint8_t *a_56, const uint8_t *b_56);
int32_t  hq_fingerprint_energies(const uint8_t *fp_56, float *out_c0, float *out_e0, float *out_e1, float *out_e2);

/* window_words=0 selects 32. Noise is weighted by overlapping segment
 * lengths. An absent anomaly is returned as offset=-1, length=0.
 * Storage for the input remains caller-owned. Scratch space scales with
 * the window. Invalid input lengths or unrepresentable counts return -1. */
int32_t  hq_scan_summary(const uint8_t *data, size_t len, uint32_t window_words, HQScanSummaryC *out);
int32_t  hq_scan_media(const uint8_t *data, size_t len, HQMediaStegoC *out);

uint64_t hq_simhash_utf8(const uint8_t *data, size_t len);
uint32_t hq_hamming_u64(uint64_t a, uint64_t b);

/* Output slots need only be writable and aligned. Caller owns the storage.
 * Tokens require four slots. For probes use the matching count (k <= 15).
 * Null, insufficient capacity or k > 15 returns zero probes without writes. */
int32_t  hq_mih_tokens(uint64_t key, int32_t *out_4);
size_t   hq_mih_probe_count(uint32_t max_k);
size_t   hq_mih_probes(uint64_t query, uint32_t max_k, int32_t *out_buf, size_t cap);
/* Opt-in asymmetric probes. Legacy functions retain their exact array order. */
size_t   hq_mih_tight_probe_count(uint32_t max_k);
size_t   hq_mih_probes_tight(uint64_t query, uint32_t max_k, int32_t *out_buf, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* HQ_SPHERE_H */
