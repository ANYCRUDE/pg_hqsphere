/*
 * pg_hqsphere — PostgreSQL extension for HQ-Sphere:
 *   - Exact 0% False-Negative Hamming / Perceptual-Hash Indexing (4x16-bit MIH + GIN)
 *   - 7+ GB/s 56-byte Binary Structural + Quaternion Fingerprinting (HQS1)
 *   - Dipole-gated streaming analysis and media inspection
 *
 * Dual-Licensed under GNU AGPL-3.0 or HQ-Sphere Commercial License.
 */

#include <math.h>

#include "postgres.h"
#include "fmgr.h"
#include "funcapi.h"
#include "catalog/pg_language.h"
#include "catalog/pg_proc.h"
#include "catalog/pg_operator_d.h"
#include "catalog/pg_collation_d.h"
#include "miscadmin.h"
#include "catalog/pg_type.h"
#include "mb/pg_wchar.h"
#include "nodes/pg_list.h"
#include "nodes/primnodes.h"
#include "utils/array.h"
#include "utils/builtins.h"
#include "utils/fmgrprotos.h"
#include "utils/selfuncs.h"
#include "utils/syscache.h"

#include "hq_sphere.h"

PG_MODULE_MAGIC;

PG_FUNCTION_INFO_V1(pg_hq_fingerprint);
PG_FUNCTION_INFO_V1(pg_hq_d_full);
PG_FUNCTION_INFO_V1(pg_hq_d_inv);
PG_FUNCTION_INFO_V1(pg_hq_delta_theta);
PG_FUNCTION_INFO_V1(pg_hq_energies);
PG_FUNCTION_INFO_V1(pg_hq_scan);
PG_FUNCTION_INFO_V1(pg_hq_simhash);
PG_FUNCTION_INFO_V1(pg_hq_simhash_v2);
PG_FUNCTION_INFO_V1(pg_hq_hamming);
PG_FUNCTION_INFO_V1(pg_hq_mih_tokens);
PG_FUNCTION_INFO_V1(pg_hq_mih_probes);
PG_FUNCTION_INFO_V1(pg_hq_mih_probes_tight);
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

/* Keep 0.1.0 semantics until ALTER EXTENSION switches the SQL function.
 * Replacing the shared library alone must not invalidate legacy index keys. */
Datum
pg_hq_simhash(PG_FUNCTION_ARGS)
{
    text *input = PG_GETARG_TEXT_PP(0);
    uint64_t h = hq_simhash_utf8((const uint8_t *) VARDATA_ANY(input),
                                 (size_t) VARSIZE_ANY_EXHDR(input));

    PG_FREE_IF_COPY(input, 0);
    PG_RETURN_INT64((int64) h);
}

/* hq_simhash(input text) -> int8, version 0.2.0 and later */
Datum
pg_hq_simhash_v2(PG_FUNCTION_ARGS)
{
    text    *input = PG_GETARG_TEXT_PP(0);
    int      enc = GetDatabaseEncoding();
    uint64_t h;

    if (enc == PG_UTF8)
    {
        h = hq_simhash_utf8((const uint8_t *) VARDATA_ANY(input),
                            (size_t) VARSIZE_ANY_EXHDR(input));
    }
    else if (enc == PG_SQL_ASCII)
    {
        const uint8_t *raw = (const uint8_t *) VARDATA_ANY(input);
        size_t         len = (size_t) VARSIZE_ANY_EXHDR(input);
        size_t         i;

        for (i = 0; i < len; i++)
        {
            if (raw[i] >= 0x80)
            {
                PG_FREE_IF_COPY(input, 0);
                ereport(ERROR,
                        (errcode(ERRCODE_CHARACTER_NOT_IN_REPERTOIRE),
                         errmsg("hq_simhash cannot convert non-ASCII bytes in a SQL_ASCII database"),
                         errhint("Use a UTF8 or explicit server encoding (such as LATIN1) so text can be normalized to UTF-8.")));
            }
        }
        h = hq_simhash_utf8(raw, len);
    }
    else
    {
        char *cstr = text_to_cstring(input);
        int   clen = (int) strlen(cstr);
        char *utf8 = pg_server_to_any(cstr, clen, PG_UTF8);

        h = hq_simhash_utf8((const uint8_t *) utf8, strlen(utf8));
        if (utf8 != cstr)
            pfree(utf8);
        pfree(cstr);
    }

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
static Datum
mih_probes(FunctionCallInfo fcinfo, bool tight)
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

    count = tight ? hq_mih_tight_probe_count((uint32_t) max_k) : hq_mih_probe_count((uint32_t) max_k);
    raw = (int32_t *) palloc(sizeof(int32_t) * count);
    written = tight ? hq_mih_probes_tight(query, (uint32_t) max_k, raw, count)
                    : hq_mih_probes(query, (uint32_t) max_k, raw, count);
    if (written != count || count == 0)
        elog(ERROR, "unexpected MIH probe count");

    elems = (Datum *) palloc(sizeof(Datum) * written);
    for (i = 0; i < written; i++)
        elems[i] = Int32GetDatum(raw[i]);

    arr = construct_array(elems, (int) written, INT4OID, sizeof(int32), true, TYPALIGN_INT);
    pfree(raw);
    pfree(elems);

    PG_RETURN_ARRAYTYPE_P(arr);
}

Datum
pg_hq_mih_probes(PG_FUNCTION_ARGS)
{
    return mih_probes(fcinfo, false);
}

Datum
pg_hq_mih_probes_tight(PG_FUNCTION_ARGS)
{
    return mih_probes(fcinfo, true);
}

/*
 * hq_mih_overlap(a int4[], b int4[]) -> boolean
 * Fast direct int32 comparison for 1-D non-null MIH token/probe arrays,
 * falling back to PostgreSQL's arrayoverlap for NULL-bearing or multi-dim arrays.
 */
Datum
pg_hq_mih_overlap(PG_FUNCTION_ARGS)
{
    ArrayType *arr_a = PG_GETARG_ARRAYTYPE_P(0);
    ArrayType *arr_b = PG_GETARG_ARRAYTYPE_P(1);

    if (!ARR_HASNULL(arr_a) && !ARR_HASNULL(arr_b)
        && ARR_NDIM(arr_a) == 1 && ARR_NDIM(arr_b) == 1
        && ARR_ELEMTYPE(arr_a) == INT4OID && ARR_ELEMTYPE(arr_b) == INT4OID
        && (ARR_DIMS(arr_a)[0] == 4 || ARR_DIMS(arr_b)[0] == 4))
    {
        int    na = ARR_DIMS(arr_a)[0];
        int    nb = ARR_DIMS(arr_b)[0];
        int32 *a = (int32 *) ARR_DATA_PTR(arr_a);
        int32 *b = (int32 *) ARR_DATA_PTR(arr_b);
        bool   found = false;
        int    i, j;

        if (na > nb)
        {
            int32 *tmp_p = a;
            int    tmp_n = na;
            a = b;
            na = nb;
            b = tmp_p;
            nb = tmp_n;
        }

        for (i = 0; i < na && !found; i++)
        {
            int32 needle = a[i];

            CHECK_FOR_INTERRUPTS();
            for (j = 0; j < nb; j++)
            {
                if (b[j] == needle)
                {
                    found = true;
                    break;
                }
            }
        }

        PG_FREE_IF_COPY(arr_a, 0);
        PG_FREE_IF_COPY(arr_b, 1);
        PG_RETURN_BOOL(found);
    }

    PG_FREE_IF_COPY(arr_a, 0);
    PG_FREE_IF_COPY(arr_b, 1);
    return arrayoverlap(fcinfo);
}

/* Compare the C symbol and module, independently of search_path and schema.
 * A lookalike name or signature is not enough to identify a probe generator. */
static bool
is_mih_function(Node *node, Oid self_oid, const char *symbol, int nargs)
{
    FuncExpr   *expr;
    HeapTuple   tuple;
    Form_pg_proc proc;
    Datum       src, bin;
    bool        isnull;
    bool        matched = false;

    if (!IsA(node, FuncExpr))
        return false;
    expr = (FuncExpr *) node;
    if (list_length(expr->args) != nargs)
        return false;

    tuple = SearchSysCache1(PROCOID, ObjectIdGetDatum(expr->funcid));
    if (!HeapTupleIsValid(tuple))
        return false;
    proc = (Form_pg_proc) GETSTRUCT(tuple);
    if (proc->prolang != ClanguageId || proc->prorettype != INT4ARRAYOID ||
        proc->pronargs != nargs || proc->proargtypes.values[0] != INT8OID ||
        (nargs == 2 && proc->proargtypes.values[1] != INT4OID))
        goto done;

    src = SysCacheGetAttr(PROCOID, tuple, Anum_pg_proc_prosrc, &isnull);
    if (!isnull)
    {
        char *name = TextDatumGetCString(src);
        bool same_symbol = strcmp(name, symbol) == 0;

        pfree(name);
        if (!same_symbol)
            goto done;
    }
    else
        goto done;

    bin = SysCacheGetAttr(PROCOID, tuple, Anum_pg_proc_probin, &isnull);
    if (!isnull)
    {
        HeapTuple self = SearchSysCache1(PROCOID, ObjectIdGetDatum(self_oid));

        if (HeapTupleIsValid(self))
        {
            Datum self_bin = SysCacheGetAttr(PROCOID, self, Anum_pg_proc_probin, &isnull);

            if (!isnull)
                matched = DatumGetBool(DirectFunctionCall2Coll(texteq, C_COLLATION_OID, bin, self_bin));
            ReleaseSysCache(self);
        }
    }
done:
    ReleaseSysCache(tuple);
    return matched;
}

/* Count distinct valid tokens with a fixed 32 KiB bitmap. Iteration also
 * handles NULL elements and unusual array lower bounds without copying them. */
static double
constant_probe_selectivity(ArrayType *arr)
{
    uint32 counts[4] = {0};
    uint8 *seen = palloc0(4 * 65536 / 8);
    ArrayIterator iter = array_create_iterator(arr, 0, NULL);
    Datum elem;
    bool isnull;
    double miss = 1.0;
    int i;

    while (array_iterate(iter, &elem, &isnull))
    {
        uint32 token;
        uint8 bit;

        if (isnull)
            continue;
        token = DatumGetUInt32(elem);
        if (token >= 4 * 65536)
            continue;
        bit = 1u << (token & 7);
        if (!(seen[token >> 3] & bit))
        {
            seen[token >> 3] |= bit;
            counts[token >> 16]++;
        }
    }
    array_free_iterator(iter);
    pfree(seen);
    for (i = 0; i < 4; i++)
        miss *= 1.0 - counts[i] / 65536.0;
    return 1.0 - miss;
}

/* Tokens in one block are mutually exclusive. Independence is an estimate
 * across blocks only. Actual selectivity depends on the hash distribution. */
Datum
pg_hq_mih_selectivity(PG_FUNCTION_ARGS)
{
    PlannerInfo *root = (PlannerInfo *) PG_GETARG_POINTER(0);
    List *args = (List *) PG_GETARG_POINTER(2);
    int varRelid = PG_GETARG_INT32(3);
    Oid self = fcinfo->flinfo->fn_oid;
    VariableStatData vardata;
    Node *other;
    bool varonleft;
    bool tokens;
    bool tight;

    if (!get_restriction_variable(root, args, varRelid, &vardata, &other, &varonleft))
        goto fallback;
    tokens = is_mih_function(vardata.var, self, "pg_hq_mih_tokens", 1);
    ReleaseVariableStats(vardata);
    if (!tokens)
        goto fallback;

    if (IsA(other, Const))
    {
        Const *c = (Const *) other;

        if (c->constisnull)
            PG_RETURN_FLOAT8(0.0);
        if (c->consttype == INT4ARRAYOID)
        {
            ArrayType *arr = DatumGetArrayTypeP(c->constvalue);
            double sel = constant_probe_selectivity(arr);

            if ((Pointer) arr != DatumGetPointer(c->constvalue))
                pfree(arr);
            PG_RETURN_FLOAT8(sel);
        }
    }
    tight = is_mih_function(other, self, "pg_hq_mih_probes_tight", 2);
    if (tight || is_mih_function(other, self, "pg_hq_mih_probes", 2))
    {
        Node *second = (Node *) lsecond(((FuncExpr *) other)->args);

        if (IsA(second, Const))
        {
            Const *radius = (Const *) second;
            int32 k;

            if (radius->constisnull)
                PG_RETURN_FLOAT8(0.0);
            k = DatumGetInt32(radius->constvalue);
            if (k >= 0 && k <= 15)
            {
                double per_block = hq_mih_probe_count((uint32) k) / 4.0;

                double miss = 1.0 - per_block / 65536.0;

                if (tight)
                {
                    /* First k%4+1 blocks use q, the rest q-1. The stable
                     * uniform count gives each ball size without enumeration. */
                    int wide = k % 4 + 1;
                    double smaller = k < 4 ? 0.0 : hq_mih_probe_count((uint32) (k - 4)) / 4.0;

                    PG_RETURN_FLOAT8(1.0 - pow(miss, wide) * pow(1.0 - smaller / 65536.0, 4 - wide));
                }
                PG_RETURN_FLOAT8(1.0 - pow(miss, 4.0));
            }
        }
    }

fallback:
    /* arraycontsel dispatches on the built-in operator OID, not our &? OID. */
    return DirectFunctionCall4(arraycontsel, PG_GETARG_DATUM(0),
                               ObjectIdGetDatum(OID_ARRAY_OVERLAP_OP),
                               PG_GETARG_DATUM(2), PG_GETARG_DATUM(3));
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
