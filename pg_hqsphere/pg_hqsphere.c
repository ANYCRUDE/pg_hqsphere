/*
 * pg_hqsphere — PostgreSQL extension for HQ-Sphere:
 *   - Exact 0% False-Negative Hamming / Perceptual-Hash Indexing (4x16-bit MIH + GIN)
 *   - 7+ GB/s 56-byte Binary Structural + Quaternion Fingerprinting (HQS1)
 *   - O(1)-RAM Dipole-Gated Streaming Entropy & Steganography X-Ray
 *
 * Dual-Licensed under GNU AGPL-3.0 or HQ-Sphere Commercial License.
 */

#include <math.h>

#include "postgres.h"
#include "fmgr.h"
#include "funcapi.h"
#include "catalog/pg_type.h"
#include "nodes/pg_list.h"
#include "nodes/primnodes.h"
#include "utils/array.h"
#include "utils/builtins.h"
#include "utils/fmgrprotos.h"
#include "utils/selfuncs.h"

#include "hq_sphere.h"

PG_MODULE_MAGIC;

PG_FUNCTION_INFO_V1(pg_hq_fingerprint);
PG_FUNCTION_INFO_V1(pg_hq_d_full);
PG_FUNCTION_INFO_V1(pg_hq_d_inv);
PG_FUNCTION_INFO_V1(pg_hq_delta_theta);
PG_FUNCTION_INFO_V1(pg_hq_energies);
PG_FUNCTION_INFO_V1(pg_hq_scan);
PG_FUNCTION_INFO_V1(pg_hq_simhash);
PG_FUNCTION_INFO_V1(pg_hq_hamming);
PG_FUNCTION_INFO_V1(pg_hq_mih_tokens);
PG_FUNCTION_INFO_V1(pg_hq_mih_probes);
PG_FUNCTION_INFO_V1(pg_hq_mih_overlap);
PG_FUNCTION_INFO_V1(pg_hq_mih_selectivity);
PG_FUNCTION_INFO_V1(pg_hq_scan_media);

static void
check_fp_bytea(const bytea *fp, const char *arg_name)
{
    if (VARSIZE_ANY_EXHDR(fp) != HQ_FINGERPRINT_SIZE)
    {
        ereport(ERROR,
                (errcode(ERRCODE_DATA_EXCEPTION),
                 errmsg("invalid HQ-Sphere fingerprint in %s: expected %d bytes, got %d",
                        arg_name, HQ_FINGERPRINT_SIZE, (int) VARSIZE_ANY_EXHDR(fp))));
    }
}

/* hq_fingerprint(data bytea, parallel boolean DEFAULT false) -> bytea (56 bytes) */
Datum
pg_hq_fingerprint(PG_FUNCTION_ARGS)
{
    bytea *input = PG_GETARG_BYTEA_PP(0);
    bool parallel = PG_GETARG_BOOL(1);
    const uint8_t *data = (const uint8_t *) VARDATA_ANY(input);
    size_t len = (size_t) VARSIZE_ANY_EXHDR(input);

    bytea *result = (bytea *) palloc(VARHDRSZ + HQ_FINGERPRINT_SIZE);
    SET_VARSIZE(result, VARHDRSZ + HQ_FINGERPRINT_SIZE);

    if (hq_fingerprint_bytes(data, len, parallel ? 1 : 0, (uint8_t *) VARDATA(result)) != 0)
    {
        ereport(ERROR,
                (errcode(ERRCODE_INTERNAL_ERROR),
                 errmsg("hq_fingerprint_bytes failed")));
    }

    PG_FREE_IF_COPY(input, 0);
    PG_RETURN_BYTEA_P(result);
}

/* hq_d_full(a bytea, b bytea) -> float4 */
Datum
pg_hq_d_full(PG_FUNCTION_ARGS)
{
    bytea *a = PG_GETARG_BYTEA_PP(0);
    bytea *b = PG_GETARG_BYTEA_PP(1);
    float dist;

    check_fp_bytea(a, "first argument");
    check_fp_bytea(b, "second argument");

    dist = hq_fingerprint_d_full((const uint8_t *) VARDATA_ANY(a),
                                 (const uint8_t *) VARDATA_ANY(b));
    PG_FREE_IF_COPY(a, 0);
    PG_FREE_IF_COPY(b, 1);

    if (dist < 0.0f)
    {
        ereport(ERROR,
                (errcode(ERRCODE_DATA_EXCEPTION),
                 errmsg("invalid HQS1 magic header in fingerprint argument")));
    }
    PG_RETURN_FLOAT4(dist);
}

/* hq_d_inv(a bytea, b bytea) -> float4 */
Datum
pg_hq_d_inv(PG_FUNCTION_ARGS)
{
    bytea *a = PG_GETARG_BYTEA_PP(0);
    bytea *b = PG_GETARG_BYTEA_PP(1);
    float dist;

    check_fp_bytea(a, "first argument");
    check_fp_bytea(b, "second argument");

    dist = hq_fingerprint_d_inv((const uint8_t *) VARDATA_ANY(a),
                                (const uint8_t *) VARDATA_ANY(b));
    PG_FREE_IF_COPY(a, 0);
    PG_FREE_IF_COPY(b, 1);

    if (dist < 0.0f)
    {
        ereport(ERROR,
                (errcode(ERRCODE_DATA_EXCEPTION),
                 errmsg("invalid HQS1 magic header in fingerprint argument")));
    }
    PG_RETURN_FLOAT4(dist);
}

/* hq_delta_theta(a bytea, b bytea) -> float4 */
Datum
pg_hq_delta_theta(PG_FUNCTION_ARGS)
{
    bytea *a = PG_GETARG_BYTEA_PP(0);
    bytea *b = PG_GETARG_BYTEA_PP(1);
    float deg;

    check_fp_bytea(a, "first argument");
    check_fp_bytea(b, "second argument");

    deg = hq_fingerprint_delta_theta((const uint8_t *) VARDATA_ANY(a),
                                     (const uint8_t *) VARDATA_ANY(b));
    PG_FREE_IF_COPY(a, 0);
    PG_FREE_IF_COPY(b, 1);

    if (deg < 0.0f)
    {
        ereport(ERROR,
                (errcode(ERRCODE_DATA_EXCEPTION),
                 errmsg("invalid HQS1 magic header in fingerprint argument")));
    }
    PG_RETURN_FLOAT4(deg);
}

/* hq_energies(fp bytea) -> RECORD(c0 real, e0 real, e1 real, e2 real) */
Datum
pg_hq_energies(PG_FUNCTION_ARGS)
{
    bytea *fp = PG_GETARG_BYTEA_PP(0);
    TupleDesc tupdesc;
    Datum values[4];
    bool nulls[4] = {false, false, false, false};
    float c0 = 0.0f, e0 = 0.0f, e1 = 0.0f, e2 = 0.0f;
    HeapTuple tuple;

    check_fp_bytea(fp, "fingerprint");

    if (hq_fingerprint_energies((const uint8_t *) VARDATA_ANY(fp), &c0, &e0, &e1, &e2) != 0)
    {
        PG_FREE_IF_COPY(fp, 0);
        ereport(ERROR,
                (errcode(ERRCODE_DATA_EXCEPTION),
                 errmsg("invalid HQS1 magic header in fingerprint")));
    }
    PG_FREE_IF_COPY(fp, 0);

    if (get_call_result_type(fcinfo, NULL, &tupdesc) != TYPEFUNC_COMPOSITE)
        ereport(ERROR,
                (errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
                 errmsg("hq_energies must return a composite type")));

    tupdesc = BlessTupleDesc(tupdesc);
    values[0] = Float4GetDatum(c0);
    values[1] = Float4GetDatum(e0);
    values[2] = Float4GetDatum(e1);
    values[3] = Float4GetDatum(e2);

    tuple = heap_form_tuple(tupdesc, values, nulls);
    PG_RETURN_DATUM(HeapTupleGetDatum(tuple));
}

/* hq_scan(data bytea, window_words int DEFAULT 32) -> RECORD(...) */
Datum
pg_hq_scan(PG_FUNCTION_ARGS)
{
    bytea *input = PG_GETARG_BYTEA_PP(0);
    int32 window_words = PG_GETARG_INT32(1);
    const uint8_t *data = (const uint8_t *) VARDATA_ANY(input);
    size_t len = (size_t) VARSIZE_ANY_EXHDR(input);
    HQScanSummaryC summary;
    TupleDesc tupdesc;
    Datum values[5];
    bool nulls[5] = {false, false, false, false, false};
    HeapTuple tuple;

    if (window_words < 0)
    {
        PG_FREE_IF_COPY(input, 0);
        ereport(ERROR,
                (errcode(ERRCODE_INVALID_PARAMETER_VALUE),
                 errmsg("window_words must be >= 0 (0 = default 32 words)")));
    }

    if (hq_scan_summary(data, len, (uint32_t) window_words, &summary) != 0)
    {
        PG_FREE_IF_COPY(input, 0);
        ereport(ERROR,
                (errcode(ERRCODE_INTERNAL_ERROR),
                 errmsg("hq_scan_summary failed")));
    }
    PG_FREE_IF_COPY(input, 0);

    if (get_call_result_type(fcinfo, NULL, &tupdesc) != TYPEFUNC_COMPOSITE)
        ereport(ERROR,
                (errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
                 errmsg("hq_scan must return a composite type")));

    tupdesc = BlessTupleDesc(tupdesc);
    values[0] = Float8GetDatum(summary.noise_ratio);
    values[1] = Int32GetDatum((int32) summary.segment_count);
    values[2] = Int32GetDatum((int32) summary.anomaly_count);
    if (summary.first_anomaly_offset < 0)
    {
        nulls[3] = true;
        nulls[4] = true;
    }
    else
    {
        values[3] = Int64GetDatum(summary.first_anomaly_offset);
        values[4] = Int64GetDatum(summary.first_anomaly_len);
    }

    tuple = heap_form_tuple(tupdesc, values, nulls);
    PG_RETURN_DATUM(HeapTupleGetDatum(tuple));
}

/* hq_simhash(input text) -> int8 */
Datum
pg_hq_simhash(PG_FUNCTION_ARGS)
{
    text *input = PG_GETARG_TEXT_PP(0);
    uint64_t h = hq_simhash_utf8((const uint8_t *) VARDATA_ANY(input),
                                 (size_t) VARSIZE_ANY_EXHDR(input));
    PG_FREE_IF_COPY(input, 0);
    PG_RETURN_INT64((int64) h);
}

/* hq_hamming(a int8, b int8) -> int4 */
Datum
pg_hq_hamming(PG_FUNCTION_ARGS)
{
    uint64_t a = (uint64_t) PG_GETARG_INT64(0);
    uint64_t b = (uint64_t) PG_GETARG_INT64(1);
    PG_RETURN_INT32((int32) hq_hamming_u64(a, b));
}

/* hq_mih_tokens(hash int8) -> int4[] (4 tagged 16-bit sub-block tokens for GIN) */
Datum
pg_hq_mih_tokens(PG_FUNCTION_ARGS)
{
    uint64_t key = (uint64_t) PG_GETARG_INT64(0);
    int32_t raw[4];
    Datum elems[4];
    ArrayType *arr;

    hq_mih_tokens(key, raw);
    elems[0] = Int32GetDatum(raw[0]);
    elems[1] = Int32GetDatum(raw[1]);
    elems[2] = Int32GetDatum(raw[2]);
    elems[3] = Int32GetDatum(raw[3]);

    arr = construct_array(elems, 4, INT4OID, sizeof(int32), true, TYPALIGN_INT);
    PG_RETURN_ARRAYTYPE_P(arr);
}

/* hq_mih_probes(query int8, max_k int4) -> int4[] (Pigeonhole 0% FN GIN probes) */
Datum
pg_hq_mih_probes(PG_FUNCTION_ARGS)
{
    uint64_t query = (uint64_t) PG_GETARG_INT64(0);
    int32 max_k = PG_GETARG_INT32(1);
    size_t count;
    int32_t *raw;
    Datum *elems;
    size_t written;
    size_t i;
    ArrayType *arr;

    if (max_k < 0 || max_k > 15)
    {
        ereport(ERROR,
                (errcode(ERRCODE_INVALID_PARAMETER_VALUE),
                 errmsg("max_k must be between 0 and 15 for exact 4x16-bit MIH GIN probes (got %d)",
                        max_k),
                 errhint("For max_k >= 16, query directly with `WHERE hq_hamming(hash, query) <= max_k`.")));
    }

    count = hq_mih_probe_count((uint32_t) max_k);
    raw = (int32_t *) palloc(sizeof(int32_t) * count);
    written = hq_mih_probes(query, (uint32_t) max_k, raw, count);

    elems = (Datum *) palloc(sizeof(Datum) * written);
    for (i = 0; i < written; i++)
        elems[i] = Int32GetDatum(raw[i]);

    arr = construct_array(elems, (int) written, INT4OID, sizeof(int32), true, TYPALIGN_INT);
    pfree(raw);
    pfree(elems);

    PG_RETURN_ARRAYTYPE_P(arr);
}

/*
 * hq_mih_overlap(a int4[], b int4[]) -> boolean
 * Underlying implementation for the `&?` MIH probe operator (delegates to PG arrayoverlap).
 */
Datum
pg_hq_mih_overlap(PG_FUNCTION_ARGS)
{
    return arrayoverlap(fcinfo);
}

/*
 * hq_mih_selectivity(root, operatorid, args, varRelid) -> float8
 *
 * Exact mathematical selectivity estimator for 4x16-bit tagged MIH probes:
 * each probe matches 1 / 65536 of uniform 64-bit hashes, so for M probes:
 *   P(match) = 1 - (1 - 1/65536)^M.
 *
 * Handles both:
 *   1. Constant-folded probe arrays (`hq_mih_probes(literal, k)` -> Const int4[])
 *   2. Parameterized prepared queries (`hq_mih_probes($1, k)` -> FuncExpr with Const max_k)
 */
Datum
pg_hq_mih_selectivity(PG_FUNCTION_ARGS)
{
    PlannerInfo *root = (PlannerInfo *) PG_GETARG_POINTER(0);
    List       *args = (List *) PG_GETARG_POINTER(2);
    int         varRelid = PG_GETARG_INT32(3);
    VariableStatData vardata;
    Node       *other;
    bool        varonleft;
    double      n_probes = -1.0;
    double      sel;

    if (!get_restriction_variable(root, args, varRelid, &vardata, &other, &varonleft))
        PG_RETURN_FLOAT8(0.001);

    ReleaseVariableStats(vardata);

    if (IsA(other, Const))
    {
        Const *c = (Const *) other;

        if (c->constisnull)
            PG_RETURN_FLOAT8(0.0);

        if (c->consttype == INT4ARRAYOID)
        {
            ArrayType *arr = DatumGetArrayTypeP(c->constvalue);
            int        nitems = ArrayGetNItems(ARR_NDIM(arr), ARR_DIMS(arr));

            if (nitems <= 0)
                PG_RETURN_FLOAT8(0.0);
            n_probes = (double) nitems;
        }
    }
    else if (IsA(other, FuncExpr))
    {
        FuncExpr *fexpr = (FuncExpr *) other;

        /* Parameterized hq_mih_probes($1, max_k): inspect 2nd argument if Const */
        if (list_length(fexpr->args) == 2)
        {
            Node *second = (Node *) lsecond(fexpr->args);

            if (IsA(second, Const))
            {
                Const *k_const = (Const *) second;

                if (!k_const->constisnull && k_const->consttype == INT4OID)
                {
                    int32 max_k = DatumGetInt32(k_const->constvalue);

                    if (max_k >= 0 && max_k <= 15)
                        n_probes = (double) hq_mih_probe_count((uint32_t) max_k);
                }
            }
        }
    }

    if (n_probes <= 0.0)
        sel = 0.001; /* Safe default (~k=4..7, 68 probes) */
    else
        sel = 1.0 - pow(1.0 - (1.0 / 65536.0), n_probes);

    CLAMP_PROBABILITY(sel);
    PG_RETURN_FLOAT8(sel);
}

static const char *
media_format_name(uint32_t code)
{
    switch (code)
    {
        case 1: return "png";
        case 2: return "webp_lossless";
        case 3: return "webp_lossy";
        case 4: return "bmp";
        case 5: return "wav_pcm";
        case 6: return "jpeg";
        default: return "unknown";
    }
}

/*
 * hq_scan_media(data bytea) -> RECORD(
 *   format text, width int4, height int4, trailing_bytes int8,
 *   lsb_applicable bool, is_flat_synthetic bool,
 *   chi2_seq_prob float8, rs_payload_est float8, lsb_suspicious bool
 * )
 */
Datum
pg_hq_scan_media(PG_FUNCTION_ARGS)
{
    bytea         *input = PG_GETARG_BYTEA_PP(0);
    const uint8_t *data = (const uint8_t *) VARDATA_ANY(input);
    size_t         len = (size_t) VARSIZE_ANY_EXHDR(input);
    HQMediaStegoC  rep;
    TupleDesc      tupdesc;
    Datum          values[9];
    bool           nulls[9] = {false, false, false, false, false, false, false, false, false};
    HeapTuple      tuple;

    if (hq_scan_media(data, len, &rep) != 0)
    {
        PG_FREE_IF_COPY(input, 0);
        ereport(ERROR,
                (errcode(ERRCODE_INTERNAL_ERROR),
                 errmsg("hq_scan_media failed")));
    }
    PG_FREE_IF_COPY(input, 0);

    if (get_call_result_type(fcinfo, NULL, &tupdesc) != TYPEFUNC_COMPOSITE)
        ereport(ERROR,
                (errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
                 errmsg("hq_scan_media must return a composite type")));

    tupdesc = BlessTupleDesc(tupdesc);
    values[0] = CStringGetTextDatum(media_format_name(rep.format_code));
    values[1] = Int32GetDatum((int32) rep.width);
    values[2] = Int32GetDatum((int32) rep.height);
    values[3] = Int64GetDatum((int64) rep.trailing_bytes);
    values[4] = BoolGetDatum(rep.lsb_applicable != 0);
    values[5] = BoolGetDatum(rep.is_flat_synthetic != 0);
    values[6] = Float8GetDatum(rep.chi2_seq_prob);
    values[7] = Float8GetDatum(rep.rs_payload_est);
    values[8] = BoolGetDatum(rep.lsb_suspicious != 0);

    tuple = heap_form_tuple(tupdesc, values, nulls);
    PG_RETURN_DATUM(HeapTupleGetDatum(tuple));
}
