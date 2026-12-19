/* Exercise the installed C interface against the Rust static library. */
#include "hq_sphere.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

_Static_assert(HQ_FINGERPRINT_SIZE == 56, "HQS1 size");
_Static_assert(sizeof(HQScanSummaryC) == 32, "summary layout");
_Static_assert(offsetof(HQScanSummaryC, first_anomaly_offset) == 16, "summary offset");
#if UINTPTR_MAX == UINT64_MAX
_Static_assert(offsetof(HQMediaStegoC, trailing_bytes) == 16, "media offset");
_Static_assert(sizeof(HQMediaStegoC) == 48, "media layout");
#endif

int main(void) {
    const uint8_t plain[8] = {0};
    uint8_t inverted[8], a[HQ_FINGERPRINT_SIZE], b[HQ_FINGERPRINT_SIZE];
    HQScanSummaryC summary = {0};
    HQMediaStegoC media = {0};
    float c0, e0, e1, e2;
    int32_t tokens[4], probes[2788];

    memset(inverted, 255, sizeof inverted);
    assert(hq_fingerprint_bytes(plain, sizeof plain, 0, a) == 0);
    assert(hq_fingerprint_bytes(inverted, sizeof inverted, 1, b) == 0);
    assert(memcmp(a, "HQS1", 4) == 0);
    assert(hq_fingerprint_d_inv(a, b) == 0);
    assert(hq_fingerprint_d_full(a, b) == 2);
    assert(hq_fingerprint_delta_theta(a, b) == 0);
    assert(hq_fingerprint_energies(a, &c0, &e0, &e1, &e2) == 0);
    assert(c0 == 1 && e0 == 1 && e1 == 1 && e2 == 4);
    assert(hq_scan_summary(plain, sizeof plain, 0, &summary) == 0);
    assert(summary.segment_count == 1 && summary.anomaly_count == 0);
    assert(summary.first_anomaly_offset == -1 && summary.first_anomaly_len == 0);
    assert(summary.noise_ratio == 0);
    assert(hq_scan_media(plain, sizeof plain, &media) == 0 && media.format_code == 0);
    assert(hq_simhash_utf8((const uint8_t *)"word", 4) != 0);
    assert(hq_hamming_u64(0, UINT64_MAX) == 64);
    assert(hq_mih_tokens(0, NULL) == -1);
    assert(hq_mih_tokens(0, tokens) == 0);
    /* An uninitialized output region between caller-owned sentinels. */
    int32_t guarded[1110];
    guarded[0] = guarded[1109] = -1;
    assert(hq_mih_probes_tight(0, 12, NULL, 1108) == 0);
    assert(hq_mih_probes_tight(0, 12, guarded + 1, 1109) == 1108);
    assert(guarded[0] == -1 && guarded[1109] == -1);
    assert(guarded[1] == tokens[0]);
    assert(hq_mih_probes_tight(1, 12, guarded + 1, 1107) == 0);
    assert(guarded[1] == tokens[0]);
    assert(hq_mih_tight_probe_count(12) == 1108 && hq_mih_tight_probe_count(16) == 0);
    assert(hq_mih_probes_tight(0, 12, probes, 1107) == 0);
    assert(hq_mih_probes_tight(0, 12, probes, 1108) == 1108 && probes[0] == tokens[0]);
    assert(hq_mih_probe_count(15) == 2788 && hq_mih_probe_count(16) == 0);
    assert(hq_mih_probes(0, 15, probes, 2787) == 0);
    assert(hq_mih_probes(0, 15, probes, 2788) == 2788 && probes[0] == tokens[0]);
    assert(hq_scan_summary(NULL, 0, 0, &summary) == 0 && summary.segment_count == 0);
    assert(hq_scan_summary(NULL, 1, 0, &summary) == -1);
    assert(hq_scan_media(NULL, 1, &media) == -1);
    assert(hq_fingerprint_bytes(NULL, 1, 0, a) == -1);
    puts("C ABI checks passed");
    return 0;
}
