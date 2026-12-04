/* libdtob test suite.  Build and run with `make test`. */

#include "dtob.h"
#include "dtob_types.h"
#include "dtob_internal.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks = 0;
static int failures = 0;

#define CHECK(cond, ...)                                       \
    do {                                                       \
        checks++;                                              \
        if (!(cond)) {                                         \
            failures++;                                        \
            printf("  FAIL %s:%d: ", __FILE__, __LINE__);      \
            printf(__VA_ARGS__);                               \
            printf("\n");                                      \
        }                                                      \
    } while (0)

static void section(const char *name) { printf("\n== %s ==\n", name); }

/* ------------------------------------------------------------------ */
/*  trit codec                                                        */
/* ------------------------------------------------------------------ */

static void test_trit_roundtrip(void)
{
    section("trit codec");

    /* every payload length from 0 to 96 bytes */
    for (size_t len = 0; len <= 96; len++) {
        uint8_t *in = malloc(len ? len : 1);
        for (size_t i = 0; i < len; i++)
            in[i] = (uint8_t)((i * 37 + len * 11) & 0xFF);

        uint8_t *enc = NULL;
        size_t enc_len = trit_encode_padded(in, len, &enc);

        if (len == 0) {
            CHECK(enc_len == 0 && enc == NULL, "len 0 should encode to nothing");
            free(in);
            continue;
        }

        CHECK(enc_len % 2 == 0, "len %zu: encoded size %zu is not even "
              "(breaks 2-byte alignment)", len, enc_len);

        /* no encoded byte at an even offset may look like a control word,
         * otherwise the lexer's payload scan would stop early */
        for (size_t i = 0; i < enc_len; i += 2)
            CHECK(!DTOB_IS_CTRL(enc[i]), "len %zu: byte %zu = 0x%02X looks "
                  "like a control word", len, i, enc[i]);

        uint8_t *dec = NULL;
        size_t dec_len = trit_decode_padded(enc, enc_len, &dec);
        CHECK(dec_len == len, "len %zu: decoded to %zu bytes", len, dec_len);
        CHECK(dec && memcmp(dec, in, len) == 0, "len %zu: payload mismatch", len);

        /* test non-allocating trit_decode_into */
        uint8_t into_buf[256];
        size_t into_len = trit_decode_into(enc, enc_len, into_buf);
        CHECK(into_len == len, "len %zu: decode_into wrote %zu bytes", len, into_len);
        CHECK(memcmp(into_buf, in, len) == 0, "len %zu: decode_into payload mismatch", len);

        free(in); free(enc); free(dec);
    }

    /* all 256 byte values survive a round trip */
    uint8_t all[256];
    for (int i = 0; i < 256; i++) all[i] = (uint8_t)i;
    uint8_t *enc = NULL, *dec = NULL;
    size_t enc_len = trit_encode_padded(all, 256, &enc);
    size_t dec_len = trit_decode_padded(enc, enc_len, &dec);
    CHECK(dec_len == 256 && memcmp(dec, all, 256) == 0,
          "all 256 byte values round-trip");

    uint8_t dec_into[256];
    size_t into_len = trit_decode_into(enc, enc_len, dec_into);
    CHECK(into_len == 256 && memcmp(dec_into, all, 256) == 0,
          "all 256 byte values round-trip with decode_into");

    /* edge cases */
    CHECK(trit_decode_into(NULL, 0, dec_into) == 0, "decode_into NULL buf returns 0");
    CHECK(trit_decode_into(enc, enc_len, NULL) == 0, "decode_into NULL dest returns 0");

    free(enc); free(dec);
}

/* ------------------------------------------------------------------ */
/*  integers                                                          */
/* ------------------------------------------------------------------ */

static void test_uint_roundtrip(void)
{
    section("unsigned integers");

    /* 0x8000000000000000 and above regressed: dtob_uint emitted a 9-byte
     * payload that the encoder truncated to 8, dropping the low byte. */
    const uint64_t vals[] = {
        0, 1, 127, 128, 255, 256, 65535, 65536,
        0x7FFFFFFFFFFFFFFFULL, 0x8000000000000000ULL,
        0x8000000000000001ULL, 0xFFFFFFFFFFFFFFFFULL,
        0xDEADBEEFCAFEBABEULL,
    };

    for (size_t k = 0; k < sizeof(vals) / sizeof(*vals); k++) {
        DtobValue *root = dtob_kvset();
        dtob_kvset_put(root, "v", dtob_uint(vals[k]));

        size_t n = 0;
        uint8_t *buf = dtob_encode(root, &n);
        CHECK(buf != NULL, "0x%" PRIx64 ": encode failed", vals[k]);

        DtobValue *got = dtob_decode(buf, n);
        CHECK(got != NULL, "0x%" PRIx64 ": decode failed", vals[k]);

        uint64_t out = got ? dtob_kvset_uint(got, "v") : 0;
        CHECK(out == vals[k], "uint 0x%" PRIx64 " round-tripped as 0x%" PRIx64,
              vals[k], out);

        dtob_free(root); dtob_free(got); free(buf);
    }
}

static void test_int_roundtrip(void)
{
    section("signed integers");

    const int64_t vals[] = {
        0, 1, -1, 127, -128, 255, -256, 32767, -32768,
        INT64_MAX, INT64_MIN, -1234567890123LL,
    };

    for (size_t k = 0; k < sizeof(vals) / sizeof(*vals); k++) {
        DtobValue *root = dtob_kvset();
        dtob_kvset_put(root, "v", dtob_int(vals[k]));

        size_t n = 0;
        uint8_t *buf = dtob_encode(root, &n);
        DtobValue *got = dtob_decode(buf, n);
        int64_t out = got ? dtob_kvset_int(got, "v") : 0;
        CHECK(out == vals[k], "int %" PRId64 " round-tripped as %" PRId64,
              vals[k], out);

        dtob_free(root); dtob_free(got); free(buf);
    }
}

static void test_floats(void)
{
    section("floats");

    DtobValue *root = dtob_kvset();
    dtob_kvset_put(root, "f", dtob_float(3.5f));
    dtob_kvset_put(root, "d", dtob_double(-2.718281828459045));
    dtob_kvset_put(root, "z", dtob_double(0.0));

    size_t n = 0;
    uint8_t *buf = dtob_encode(root, &n);
    DtobValue *got = dtob_decode(buf, n);
    CHECK(got != NULL, "float document decoded");

    if (got) {
        CHECK(fabs(dtob_kvset_float(got, "f") - 3.5) < 1e-9, "float 3.5");
        CHECK(fabs(dtob_kvset_float(got, "d") + 2.718281828459045) < 1e-12,
              "double -e");
        CHECK(dtob_kvset_float(got, "z") == 0.0, "double 0.0");
    }
    dtob_free(root); dtob_free(got); free(buf);
}

/* ------------------------------------------------------------------ */
/*  raw, keys, collections                                            */
/* ------------------------------------------------------------------ */

static void test_raw_and_keys(void)
{
    section("raw values and keys");

    /* keys longer than 128 bytes used to be silently dropped (and leaked
     * their value) inside ast_add_pair */
    char longkey[512];
    memset(longkey, 'k', sizeof(longkey) - 1);
    longkey[sizeof(longkey) - 1] = '\0';

    DtobValue *root = dtob_kvset();
    dtob_kvset_put(root, "short", dtob_raw((const uint8_t *)"abc", 3));
    dtob_kvset_put(root, longkey, dtob_uint(99));
    dtob_kvset_put(root, "empty", dtob_raw((const uint8_t *)"", 0));

    CHECK(root->num_elements == 3, "all 3 pairs stored, got %zu",
          root->num_elements);

    size_t n = 0;
    uint8_t *buf = dtob_encode(root, &n);
    DtobValue *got = dtob_decode(buf, n);
    CHECK(got != NULL, "long-key document decoded");

    if (got) {
        char out[16] = {0};
        dtob_kvset_str(got, "short", out, sizeof(out));
        CHECK(strcmp(out, "abc") == 0, "short key value = '%s'", out);
        CHECK(dtob_kvset_uint(got, longkey) == 99,
              "511-byte key survives the round trip");
    }

    /* binary payload with embedded NULs and high bytes */
    const uint8_t blob[] = {0x00, 0xFF, 0xC0, 0x11, 0x00, 0xDF};
    DtobValue *r2 = dtob_kvset();
    dtob_kvset_put(r2, "b", dtob_raw(blob, sizeof(blob)));
    size_t n2 = 0;
    uint8_t *b2 = dtob_encode(r2, &n2);
    DtobValue *g2 = dtob_decode(b2, n2);
    size_t got_len = 0;
    const uint8_t *back = g2 ? dtob_kvset_raw(g2, "b", &got_len) : NULL;
    CHECK(back && got_len == sizeof(blob) &&
          memcmp(back, blob, sizeof(blob)) == 0,
          "binary blob with 0x00/0xC0/0xDF round-trips (%zu bytes)", got_len);

    dtob_free(root); dtob_free(got); free(buf);
    dtob_free(r2); dtob_free(g2); free(b2);
}

static void test_collections(void)
{
    section("collections");

    /* empty array and empty kvset must still emit open..close */
    DtobValue *empty_arr = dtob_array();
    size_t n = 0;
    uint8_t *buf = dtob_encode(empty_arr, &n);
    CHECK(n == DTOB_HEADER_LEN + 4, "empty array encodes to magic+open+close "
          "(%zu bytes)", n);
    DtobValue *got = dtob_decode(buf, n);
    CHECK(got && got->code == DTOB_OPEN_ARR && got->num_elements == 0,
          "empty array decodes back to an empty array");
    dtob_free(empty_arr); dtob_free(got); free(buf);

    DtobValue *empty_kv = dtob_kvset();
    buf = dtob_encode(empty_kv, &n);
    got = dtob_decode(buf, n);
    CHECK(got && got->code == DTOB_OPEN_KV && got->num_elements == 0,
          "empty kvset decodes back to an empty kvset");
    dtob_free(empty_kv); dtob_free(got); free(buf);

    /* nested: array of kvsets containing arrays */
    DtobValue *root = dtob_array();
    for (int i = 0; i < 5; i++) {
        DtobValue *kv = dtob_kvset();
        DtobValue *inner = dtob_array();
        for (int j = 0; j < 3; j++)
            dtob_array_push(inner, dtob_int(i * 10 + j));
        dtob_kvset_put(kv, "idx", dtob_uint((uint64_t)i));
        dtob_kvset_put(kv, "items", inner);
        dtob_array_push(root, kv);
    }
    buf = dtob_encode(root, &n);
    got = dtob_decode(buf, n);
    CHECK(got && got->num_elements == 5, "nested doc has 5 elements");
    if (got && got->num_elements == 5) {
        DtobValue *third = got->elements[2].data.val;
        CHECK(dtob_kvset_uint(third, "idx") == 2, "nested idx == 2");
        DtobValue *items = dtob_kvset_get(third, "items");
        CHECK(items && items->num_elements == 3, "nested inner array has 3");
        if (items && items->num_elements == 3)
            CHECK(dtob_val_to_i64(items->elements[1].data.val) == 21,
                  "nested inner[1] == 21");
    }
    dtob_free(root); dtob_free(got); free(buf);
}

static void test_deep_copy_and_chunk(void)
{
    section("deep copy and chunk encoding");

    DtobValue *root = dtob_kvset();
    dtob_kvset_put(root, "n", dtob_uint(7));
    DtobValue *arr = dtob_array();
    dtob_array_push(arr, dtob_raw((const uint8_t *)"xy", 2));
    dtob_kvset_put(root, "a", arr);

    DtobValue *copy = dtob_deep_copy(root);
    CHECK(copy && copy->num_elements == 2, "deep copy has both pairs");
    CHECK(copy && dtob_kvset_uint(copy, "n") == 7, "deep copy value intact");
    dtob_free(root);   /* free the original first: copy must be independent */
    CHECK(copy && dtob_kvset_uint(copy, "n") == 7,
          "deep copy still valid after original is freed");

    size_t n = 0;
    uint8_t *chunk = dtob_encode_chunk(copy, NULL, 0, &n);
    CHECK(chunk != NULL && n > 0, "chunk encoded (%zu bytes)", n);
    CHECK(n < 4 || memcmp(chunk, DTOB_HEADER_MAGIC, 4) != 0,
          "chunk carries no magic header");
    DtobValue *back = dtob_decode_chunk(chunk, n, NULL);
    CHECK(back && dtob_kvset_uint(back, "n") == 7, "chunk decodes via decode_chunk");

    dtob_free(copy); dtob_free(back); free(chunk);
}

/* ------------------------------------------------------------------ */
/*  malformed input                                                   */
/* ------------------------------------------------------------------ */

static void test_malformed(void)
{
    section("malformed input");

    printf("  (the dtob: ... lines below are expected)\n");

    CHECK(dtob_decode((const uint8_t *)"", 0) == NULL, "empty input rejected");
    CHECK(dtob_decode((const uint8_t *)"short", 5) == NULL,
          "input shorter than the magic rejected");
    CHECK(dtob_decode((const uint8_t *)"99999999\xC0\x01\xC0\x03", 12) == NULL,
          "bad magic rejected");

    /* magic then a truncated control word */
    uint8_t trunc[DTOB_HEADER_LEN + 1];
    memcpy(trunc, DTOB_HEADER_MAGIC "\0\0\0\0\0\0\0\0", DTOB_HEADER_LEN);
    trunc[DTOB_HEADER_LEN] = 0xC0;
    CHECK(dtob_decode(trunc, DTOB_HEADER_LEN + 1) == NULL, "truncated control word rejected");

    /* reserved bit 5 of the high byte must be zero (the "110" prefix) */
    uint8_t reserved[DTOB_HEADER_LEN + 4];
    memcpy(reserved, DTOB_HEADER_MAGIC "\0\0\0\0\0\0\0\0", DTOB_HEADER_LEN);
    reserved[DTOB_HEADER_LEN] = 0xE0; reserved[DTOB_HEADER_LEN + 1] = 0x01;   /* 1110 0000 -> bit 5 set */
    reserved[DTOB_HEADER_LEN + 2] = 0xC0; reserved[DTOB_HEADER_LEN + 3] = DTOB_CLOSE;
    CHECK(dtob_decode(reserved, DTOB_HEADER_LEN + 4) == NULL,
          "control word with the reserved bit set is rejected");

    /* custom code with no types header */
    uint8_t nocustom[DTOB_HEADER_LEN + 4];
    memcpy(nocustom, DTOB_HEADER_MAGIC "\0\0\0\0\0\0\0\0", DTOB_HEADER_LEN);
    nocustom[DTOB_HEADER_LEN] = 0xC0; nocustom[DTOB_HEADER_LEN + 1] = 0x01;          /* open_arr */
    nocustom[DTOB_HEADER_LEN + 2] = 0xC0; nocustom[DTOB_HEADER_LEN + 3] = 0x20;      /* code 32, undeclared */
    CHECK(dtob_decode(nocustom, DTOB_HEADER_LEN + 4) == NULL,
          "undeclared custom code rejected");
}

static void test_depth_limit(void)
{
    section("nesting depth");

    /* just under the limit must still decode */
    size_t ok_depth = DTOB_MAX_DEPTH - 1;
    size_t n = DTOB_HEADER_LEN + ok_depth * 4;
    uint8_t *buf = malloc(n);
    memcpy(buf, DTOB_HEADER_MAGIC "\0\0\0\0\0\0\0\0", DTOB_HEADER_LEN);
    size_t p = DTOB_HEADER_LEN;
    for (size_t i = 0; i < ok_depth; i++) { buf[p++] = 0xC0; buf[p++] = DTOB_OPEN_ARR; }
    for (size_t i = 0; i < ok_depth; i++) { buf[p++] = 0xC0; buf[p++] = DTOB_CLOSE; }
    DtobValue *got = dtob_decode(buf, p);
    CHECK(got != NULL, "%zu levels of nesting decode fine", ok_depth);
    dtob_free(got); free(buf);

    /* far past the limit must be rejected rather than blowing the stack */
    size_t deep = 200000;
    n = DTOB_HEADER_LEN + deep * 4;
    buf = malloc(n);
    memcpy(buf, DTOB_HEADER_MAGIC "\0\0\0\0\0\0\0\0", DTOB_HEADER_LEN);
    p = DTOB_HEADER_LEN;
    for (size_t i = 0; i < deep; i++) { buf[p++] = 0xC0; buf[p++] = DTOB_OPEN_ARR; }
    for (size_t i = 0; i < deep; i++) { buf[p++] = 0xC0; buf[p++] = DTOB_CLOSE; }
    printf("  (decoding %zu nested arrays; must not crash)\n", deep);
    fflush(stdout);
    got = dtob_decode(buf, p);
    CHECK(got == NULL, "%zu levels of nesting rejected", deep);
    dtob_free(got); free(buf);
}

static void test_blast(void)
{
    section("blast code");

    /* magic, open_arr, blast, uint8(5), blast, close */
    uint8_t doc[32];
    size_t p = 0;
    memcpy(doc, DTOB_HEADER_MAGIC "\0\0\0\0\0\0\0\0", DTOB_HEADER_LEN); p = DTOB_HEADER_LEN;
    doc[p++] = 0xC0; doc[p++] = DTOB_OPEN_ARR;
    doc[p++] = 0xDF; doc[p++] = 0xFF;             /* blast = 8191 */
    doc[p++] = 0xC0; doc[p++] = DTOB_UINT8;
    /* uint8 payload 5 -> trit-encoded, 2 bytes */
    uint8_t five = 5;
    uint8_t *enc = NULL;
    size_t enc_len = trit_encode_padded(&five, 1, &enc);
    memcpy(doc + p, enc, enc_len); p += enc_len;
    free(enc);
    doc[p++] = 0xDF; doc[p++] = 0xFF;             /* blast again */
    doc[p++] = 0xC0; doc[p++] = DTOB_CLOSE;

    DtobValue *got = dtob_decode(doc, p);
    CHECK(got && got->num_elements == 1,
          "blast words are skipped, 1 element left");
    if (got && got->num_elements == 1)
        CHECK(dtob_val_to_u64(got->elements[0].data.val) == 5,
              "value after blast is 5");
    dtob_free(got);
}

static void test_rubout(void)
{
    section("rubout code");

    /* rubout words are skipped like blast */
    uint8_t doc[32];
    size_t p = 0;
    memcpy(doc, DTOB_HEADER_MAGIC "\0\0\0\0\0\0\0\0", DTOB_HEADER_LEN); p = DTOB_HEADER_LEN;
    doc[p++] = 0xC0; doc[p++] = DTOB_OPEN_ARR;
    doc[p++] = 0xDF; doc[p++] = 0xFE;             /* rubout = 8190 */
    doc[p++] = 0xC0; doc[p++] = DTOB_UINT8;
    uint8_t five = 5;
    uint8_t *enc = NULL;
    size_t enc_len = trit_encode_padded(&five, 1, &enc);
    memcpy(doc + p, enc, enc_len); p += enc_len;
    free(enc);
    doc[p++] = 0xDF; doc[p++] = 0xFE;
    doc[p++] = 0xC0; doc[p++] = DTOB_CLOSE;
    DtobValue *got = dtob_decode(doc, p);
    CHECK(got && got->num_elements == 1 && dtob_val_to_u64(got->elements[0].data.val) == 5,
          "rubout words are skipped, value 5 left");
    dtob_free(got);

    /* files and wire messages alike carry the 16-byte header */
    DtobValue *arr = dtob_array();
    dtob_array_push(arr, dtob_uint(1));
    size_t out_len = 0;
    uint8_t *out = dtob_encode(arr, &out_len);
    CHECK(out && out_len > DTOB_HEADER_LEN &&
          memcmp(out, DTOB_HEADER_MAGIC "\0\0\0\0\0\0\0\0", DTOB_HEADER_LEN) == 0 && out[DTOB_HEADER_LEN] == 0xC0,
          "encoder writes %s and a zeroed stamp", DTOB_HEADER_MAGIC);
    size_t magic_len = 0;
    CHECK(out && dtob_magic(out, out_len, &magic_len) == DTOB_MAGIC_KIND_HEADER &&
          magic_len == DTOB_HEADER_LEN, "dtob_magic reports the header and its length");
    CHECK(out && dtob_stamp(out, out_len) == out + DTOB_HEADER_MAGIC_LEN, "dtob_stamp finds the stamp");
    CHECK(out && dtob_set_stamp(out, out_len, (const uint8_t *)"\0\x01nab\xFF\xC0\x03") == 0 &&
          memcmp(out + DTOB_HEADER_MAGIC_LEN, "\0\x01nab\xFF\xC0\x03", DTOB_STAMP_LEN) == 0,
          "dtob_set_stamp writes any 8 bytes");
    DtobValue *back = out ? dtob_decode(out, out_len) : NULL;
    CHECK(back && dtob_val_to_u64(back->elements[0].data.val) == 1, "stamped document decodes");
    dtob_free(back);
    CHECK(out && dtob_magic(out, DTOB_HEADER_LEN - 1, NULL) == DTOB_MAGIC_KIND_NONE &&
          dtob_decode(out, DTOB_HEADER_LEN - 1) == NULL, "a header cut short of its stamp is rejected");
    free(out);
    out = dtob_encode_wire(arr, &out_len);
    CHECK(out && out_len > DTOB_HEADER_LEN && memcmp(out, DTOB_HEADER_MAGIC, DTOB_HEADER_MAGIC_LEN) == 0,
          "dtob_encode_wire writes the same header");
    free(out); dtob_free(arr);

    /* the older magics are still read, and carry no stamp */
    static const struct { const char *magic; size_t len; int kind; } legacy[] = {
        { DTOB_MAGIC_LEGACY_FILE, DTOB_MAGIC_LEGACY_FILE_LEN, DTOB_MAGIC_KIND_LEGACY_FILE },
        { DTOB_MAGIC_LEGACY_WIRE, DTOB_MAGIC_LEGACY_WIRE_LEN, DTOB_MAGIC_KIND_LEGACY_WIRE },
        { DTOB_MAGIC_PRE_RUBOUT,  DTOB_MAGIC_PRE_RUBOUT_LEN,  DTOB_MAGIC_KIND_PRE_RUBOUT },
    };
    for (size_t i = 0; i < sizeof legacy / sizeof legacy[0]; i++) {
        uint8_t old[DTOB_MAGIC_MAX_LEN + 4];
        memcpy(old, legacy[i].magic, legacy[i].len);
        memcpy(old + legacy[i].len, "\xC0\x01\xC0\x03", 4);
        DtobValue *v = dtob_decode(old, legacy[i].len + 4);
        CHECK(v && v->code == DTOB_OPEN_ARR && v->num_elements == 0, "%s still decodes", legacy[i].magic);
        dtob_free(v);
        CHECK(dtob_magic(old, legacy[i].len + 4, &magic_len) == legacy[i].kind && magic_len == legacy[i].len &&
              dtob_stamp(old, legacy[i].len + 4) == NULL, "%s: kind, length, no stamp", legacy[i].magic);
    }
    CHECK(dtob_decode((const uint8_t *)"29092026\xC0\x01\xC0\x03", 12) == NULL,
          "the uncommitted 8-digit magic is not accepted");

    /* erasing an element in place: every element spans whole words, so
     * overwriting each of its words with rubout removes it; nothing moves */
    for (size_t payload = 0; payload <= 20; payload++) {
        uint8_t bytes[20];
        for (size_t i = 0; i < payload; i++) bytes[i] = (uint8_t)(i * 37 + payload);
        DtobValue *list = dtob_array();
        dtob_array_push(list, dtob_raw(bytes, payload));
        dtob_array_push(list, dtob_uint(7));
        size_t n = 0;
        uint8_t *buf = dtob_encode(list, &n);
        dtob_free(list);
        size_t start = DTOB_HEADER_LEN + 2, end = start; /* after magic and open_arr */
        size_t first_len = 0;
        free(dtob_decode_chunk_prefix(buf + start, n - start, NULL, &first_len));
        end = start + first_len;
        CHECK(first_len > 0 && first_len % 2 == 0, "raw(%zu) spans whole words (%zu bytes)", payload, first_len);
        for (size_t i = start; i + 1 < end; i += 2) { buf[i] = 0xDF; buf[i + 1] = 0xFE; }
        DtobValue *left = dtob_decode(buf, n);
        CHECK(left && left->num_elements == 1 && dtob_val_to_u64(left->elements[0].data.val) == 7,
              "raw(%zu) rubbed out in place, uint 7 left", payload);
        dtob_free(left); free(buf);
    }

    printf("  (the dtob: ... lines below are expected)\n");

    /* 8190 is reserved for new custom types */
    DtobTypesHeader th;
    dtob_types_init(&th);
    CHECK(dtob_types_add(&th, DTOB_RUBOUT, "rubout", NULL, 0) != 0, "rubout code rejected as a custom code");
    CHECK(dtob_types_add(&th, DTOB_CUSTOM_MAX, "top", NULL, 0) == 0, "8189 is still a custom code");
    dtob_types_cleanup(&th);

    /* documents with the pre-rubout magic are still read */
    memcpy(doc, DTOB_MAGIC_PRE_RUBOUT, 8);
    p = 8;
    doc[p++] = 0xC0; doc[p++] = DTOB_OPEN_ARR;
    doc[p++] = 0xC0; doc[p++] = DTOB_UINT8;
    enc_len = trit_encode_padded(&five, 1, &enc);
    memcpy(doc + p, enc, enc_len); p += enc_len;
    free(enc);
    doc[p++] = 0xC0; doc[p++] = DTOB_CLOSE;
    got = dtob_decode(doc, p);
    CHECK(got && got->num_elements == 1 && dtob_val_to_u64(got->elements[0].data.val) == 5,
          "pre-rubout magic still decodes");
    dtob_free(got);

    /* ... where 8190 is not rubout: a stray 8190 is not skipped */
    memcpy(doc, DTOB_MAGIC_PRE_RUBOUT, 8);
    p = 8;
    doc[p++] = 0xC0; doc[p++] = DTOB_OPEN_ARR;
    doc[p++] = 0xDF; doc[p++] = 0xFE;
    doc[p++] = 0xC0; doc[p++] = DTOB_CLOSE;
    got = dtob_decode(doc, p);
    CHECK(got == NULL, "8190 in a pre-rubout document is not treated as rubout");
    dtob_free(got);

    /* ... and a pre-rubout types header declaring 8190 is refused */
    p = 0;
    memcpy(doc, DTOB_MAGIC_PRE_RUBOUT, 8); p = 8;
    doc[p++] = 0xC0; doc[p++] = DTOB_OPEN_TYPES;
    doc[p++] = 0xC0; doc[p++] = DTOB_OPEN_KV;
    doc[p++] = 0xDF; doc[p++] = 0xFE;             /* type def with code 8190 */
    doc[p++] = 0xC0; doc[p++] = DTOB_CLOSE;
    doc[p++] = 0xC0; doc[p++] = DTOB_CLOSE;
    doc[p++] = 0xC0; doc[p++] = DTOB_OPEN_ARR;
    doc[p++] = 0xC0; doc[p++] = DTOB_CLOSE;
    DtobTypesHeader got_types;
    dtob_types_init(&got_types);
    got = dtob_decode_with_types(doc, p, &got_types);
    CHECK(got == NULL, "pre-rubout document declaring 8190 is refused");
    dtob_free(got); dtob_types_cleanup(&got_types);
}

/* ------------------------------------------------------------------ */
/*  custom types                                                      */
/* ------------------------------------------------------------------ */

#define T_TEXT (DTOB_CUSTOM_MIN + 0)
#define T_NONE (DTOB_CUSTOM_MIN + 1)
#define T_VAL  (DTOB_CUSTOM_MIN + 2)
#define T_ID   (DTOB_CUSTOM_MIN + 3)
#define T_REC  (DTOB_CUSTOM_MIN + 4)

DTOB_DEFINE_CUSTOM_TYPES(test,
    DTOB_CUSTOM_TYPE_RAW     (T_TEXT, "text")
    DTOB_CUSTOM_TYPE_NULLABLE(T_NONE, "none")
    DTOB_CUSTOM_TYPE_ENUM    (T_VAL,  "value", T_NONE, T_TEXT)
    DTOB_CUSTOM_TYPE_UINT64  (T_ID,   "id")
    DTOB_CUSTOM_TYPE_STRUCT  (T_REC,  "record", T_TEXT, T_ID)
)

static void test_custom_types(void)
{
    section("custom types");

    DtobTypesHeader types;
    build_custom_types_test(&types);
    CHECK(types.count == 5, "5 custom types registered, got %zu", types.count);
    CHECK(dtob_types_get(&types, T_REC) != NULL, "record type present");
    CHECK(dtob_types_get(&types, T_REC)->kind == DTOB_STRUCT,
          "record is marked as a struct");

    /* a struct: record { text, id } */
    DtobValue *rec = dtob_custom_nullable(T_REC);
    dtob_array_push(rec, dtob_custom(T_TEXT, (const uint8_t *)"hello", 5));
    const uint8_t id_be[8] = {0, 0, 0, 0, 0, 0, 0, 42};
    dtob_array_push(rec, dtob_custom(T_ID, id_be, 8));

    /* an enum selecting the text arm */
    DtobValue *sel = dtob_custom(T_VAL, (const uint8_t *)"pick", 4);
    sel->member_code = T_TEXT;

    DtobValue *root = dtob_array();
    dtob_array_push(root, rec);
    dtob_array_push(root, sel);
    dtob_array_push(root, dtob_custom_nullable(T_NONE));

    size_t n = 0;
    uint8_t *buf = dtob_encode_with_types(root, &types, 1, &n);
    CHECK(buf != NULL, "typed document encoded");

    DtobTypesHeader back_types;
    dtob_types_init(&back_types);
    DtobValue *got = dtob_decode_with_types(buf, n, &back_types);
    CHECK(got != NULL, "typed document decoded");
    CHECK(back_types.count == 5, "types header round-trips (%zu entries)",
          back_types.count);
    CHECK(dtob_types_get_name(&back_types, T_REC) &&
          strcmp(dtob_types_get_name(&back_types, T_REC), "record") == 0,
          "type name 'record' survives");

    if (got && got->num_elements == 3) {
        DtobValue *g_rec = got->elements[0].data.val;
        DtobValue *text = dtob_get_struct_val_from_name(&back_types, g_rec, "text");
        DtobValue *idv  = dtob_get_struct_val_from_code(&back_types, g_rec, T_ID);
        CHECK(text != NULL, "struct member found by name");
        CHECK(idv != NULL, "struct member found by code");
        if (text) {
            char out[16] = {0};
            dtob_val_to_str(text, out, sizeof(out));
            CHECK(strcmp(out, "hello") == 0, "struct text member = '%s'", out);
        }
        if (idv)
            CHECK(idv->data_len == 8 && idv->data[7] == 42,
                  "struct id member = 42");

        DtobValue *g_sel = got->elements[1].data.val;
        CHECK(g_sel->member_code == T_TEXT, "enum member_code preserved");

        DtobValue *g_none = got->elements[2].data.val;
        CHECK(g_none->code == T_NONE && g_none->data_len == 0,
              "nullable carries no payload");
    } else {
        CHECK(0, "expected 3 root elements, got %zu",
              got ? got->num_elements : 0);
    }

    /* types-header-only decode */
    DtobTypesHeader only;
    dtob_types_init(&only);
    CHECK(dtob_decode_types_only(buf, n, &only) == 0, "types-only decode ok");
    CHECK(only.count == 5, "types-only found 5 entries, got %zu", only.count);
    dtob_types_cleanup(&only);

    dtob_free(root); dtob_free(got); free(buf);
    dtob_types_cleanup(&types);
    dtob_types_cleanup(&back_types);
}

static void test_types_add_validation(void)
{
    section("types header validation");

    printf("  (the dtob: ... lines below are expected)\n");

    DtobTypesHeader th;
    dtob_types_init(&th);

    CHECK(dtob_types_add(&th, DTOB_RAW, "bad", NULL, 0) != 0,
          "built-in code 5 rejected as a custom code");
    CHECK(dtob_types_add(&th, DTOB_BLAST, "blast", NULL, 0) != 0,
          "blast code rejected as a custom code");
    CHECK(dtob_types_add(&th, DTOB_CUSTOM_MIN, NULL, NULL, 0) != 0,
          "NULL name rejected");
    CHECK(th.count == 0, "no bad entry was stored, count = %zu", th.count);
    CHECK(dtob_types_add(&th, DTOB_CUSTOM_MIN, "good", NULL, 0) == 0,
          "valid custom code accepted");
    CHECK(th.count == 1, "one entry stored");

    /* names longer than the 128-byte field are truncated, not overflowed */
    char longname[400];
    memset(longname, 'n', sizeof(longname) - 1);
    longname[sizeof(longname) - 1] = '\0';
    CHECK(dtob_types_add(&th, DTOB_CUSTOM_MIN + 1, longname, NULL, 0) == 0,
          "long type name accepted");
    CHECK(strlen(dtob_types_get(&th, DTOB_CUSTOM_MIN + 1)->name) == 128,
          "long type name truncated to 128 bytes");

    /* growth past the initial capacity of 16 */
    for (uint16_t c = DTOB_CUSTOM_MIN + 2; c < DTOB_CUSTOM_MIN + 80; c++)
        dtob_types_add(&th, c, "bulk", NULL, 0);
    CHECK(th.count == 80, "types header grew to 80 entries, got %zu", th.count);

    dtob_types_cleanup(&th);
}

/* ------------------------------------------------------------------ */
/*  prefix decoding                                                   */
/* ------------------------------------------------------------------ */

static uint8_t *kv_chunk(uint64_t n, size_t *len)
{
    DtobValue *v = dtob_kvset();
    dtob_kvset_put(v, "n", dtob_uint(n));
    dtob_kvset_put(v, "s", dtob_raw((const uint8_t *)"abc", 3));
    uint8_t *out = dtob_encode_chunk(v, NULL, 0, len);
    dtob_free(v);
    return out;
}

static void test_prefix(void)
{
    section("prefix decoding");

    printf("  (the dtob: ... lines below are expected)\n");

    /* two headerless values back to back */
    size_t a_len = 0, b_len = 0, used = 0;
    uint8_t *a = kv_chunk(1, &a_len), *b = kv_chunk(300, &b_len);
    uint8_t *both = malloc(a_len + b_len);
    memcpy(both, a, a_len);
    memcpy(both + a_len, b, b_len);

    DtobValue *v = dtob_decode_chunk_prefix(both, a_len + b_len, NULL, &used);
    CHECK(v && dtob_kvset_uint(v, "n") == 1 && used == a_len,
          "first value decoded, used %zu of %zu", used, a_len);
    dtob_free(v);
    v = dtob_decode_chunk_prefix(both + used, a_len + b_len - used, NULL, &used);
    CHECK(v && dtob_kvset_uint(v, "n") == 300 && used == b_len,
          "second value decoded, used %zu of %zu", used, b_len);
    dtob_free(v);

    /* every truncation of a value is rejected */
    int all_rejected = 1;
    for (size_t n = 0; n < a_len; n++) {
        used = 99;
        v = dtob_decode_chunk_prefix(both, n, NULL, &used);
        if (v || used != 0) { all_rejected = 0; dtob_free(v); }
    }
    CHECK(all_rejected, "every truncation of a value rejected");

    /* a scalar followed by more data */
    DtobValue *raw = dtob_raw((const uint8_t *)"xyz", 3);
    size_t raw_len = 0;
    uint8_t *raw_buf = dtob_encode_chunk(raw, NULL, 0, &raw_len);
    uint8_t *raw_then = malloc(raw_len + a_len);
    memcpy(raw_then, raw_buf, raw_len);
    memcpy(raw_then + raw_len, a, a_len);
    v = dtob_decode_chunk_prefix(raw_then, raw_len + a_len, NULL, &used);
    CHECK(v && v->code == DTOB_RAW && v->data_len == 3 && used == raw_len,
          "scalar prefix used %zu of %zu", used, raw_len);
    dtob_free(v); dtob_free(raw); free(raw_buf); free(raw_then);

    CHECK(dtob_decode_chunk_prefix(both, a_len, NULL, NULL) == NULL,
          "NULL consumed rejected");

    /* a typed document: the header ends where the root begins */
    DtobTypesHeader types;
    build_custom_types_test(&types);
    DtobValue *rec = dtob_custom_nullable(T_REC);
    dtob_array_push(rec, dtob_custom(T_TEXT, (const uint8_t *)"hi", 2));
    const uint8_t id_be[8] = {0, 0, 0, 0, 0, 0, 1, 0};
    dtob_array_push(rec, dtob_custom(T_ID, id_be, 8));
    DtobValue *root = dtob_array();
    dtob_array_push(root, rec);
    dtob_array_push(root, dtob_custom_nullable(T_NONE));
    size_t doc_len = 0;
    uint8_t *doc = dtob_encode_with_types(root, &types, 1, &doc_len);
    dtob_free(root);

    DtobTypesHeader got_types;
    dtob_types_init(&got_types);
    size_t header = 0;
    CHECK(dtob_decode_magic_and_types(doc, doc_len, &got_types, &header) == 0,
          "magic and types read");
    CHECK(got_types.count == types.count, "types header has %zu entries",
          got_types.count);
    CHECK(header > DTOB_HEADER_LEN && header < doc_len &&
          doc[header] == 0xC0 && doc[header + 1] == DTOB_OPEN_ARR,
          "root begins at %zu", header);

    /* walk the root list item by item */
    size_t pos = header + 2, items = 0;
    while (pos + 2 <= doc_len && !(doc[pos] == 0xC0 && doc[pos + 1] == DTOB_CLOSE)) {
        v = dtob_decode_chunk_prefix(doc + pos, doc_len - pos, &got_types, &used);
        if (!v) break;
        items++;
        pos += used;
        dtob_free(v);
    }
    CHECK(items == 2 && pos + 2 == doc_len, "walked %zu items to the close", items);

    /* every truncation inside the types header is rejected */
    all_rejected = 1;
    for (size_t n = DTOB_HEADER_LEN + 2; n < header; n++) {
        DtobTypesHeader t;
        dtob_types_init(&t);
        used = 99;
        if (dtob_decode_magic_and_types(doc, n, &t, &used) == 0 || used != 0)
            all_rejected = 0;
        dtob_types_cleanup(&t);
    }
    CHECK(all_rejected, "every truncation of the types header rejected");
    CHECK(dtob_decode_magic_and_types(doc, header, NULL, &used) == 0 && used == header,
          "header alone is enough, without out_types");

    /* no types header: the root begins right after the magic */
    uint8_t plain[DTOB_HEADER_LEN + 4];
    memcpy(plain, DTOB_HEADER_MAGIC "\0\0\0\0\0\0\0\0", DTOB_HEADER_LEN);
    plain[DTOB_HEADER_LEN] = 0xC0; plain[DTOB_HEADER_LEN + 1] = DTOB_OPEN_ARR; plain[DTOB_HEADER_LEN + 2] = 0xC0; plain[DTOB_HEADER_LEN + 3] = DTOB_CLOSE;
    CHECK(dtob_decode_magic_and_types(plain, DTOB_HEADER_LEN + 4, NULL, &used) == 0 && used == DTOB_HEADER_LEN,
          "no types header: root at %zu", used);
    CHECK(dtob_decode_magic_and_types(plain, DTOB_HEADER_LEN, NULL, &used) == 0 && used == DTOB_HEADER_LEN,
          "magic alone: root at %zu", used);
    CHECK(dtob_decode_magic_and_types((const uint8_t *)"99999999", 8, NULL, &used) == -1 && used == 0,
          "bad magic rejected");
    CHECK(dtob_decode_magic_and_types(plain, 5, NULL, &used) == -1,
          "short input rejected");

    dtob_types_cleanup(&types); dtob_types_cleanup(&got_types);
    free(doc); free(a); free(b); free(both);
}

/* ------------------------------------------------------------------ */

int main(void)
{
    printf("libdtob test suite\n");

    test_trit_roundtrip();
    test_uint_roundtrip();
    test_int_roundtrip();
    test_floats();
    test_raw_and_keys();
    test_collections();
    test_deep_copy_and_chunk();
    test_malformed();
    test_depth_limit();
    test_blast();
    test_rubout();
    test_custom_types();
    test_types_add_validation();
    test_prefix();

    printf("\n----------------------------------------\n");
    printf("%d checks, %d failure(s)\n", checks, failures);
    return failures ? 1 : 0;
}
