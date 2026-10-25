#include "mtc_codec.h"
static unsigned extended_profile;
void mtc_codec_set_extended_profile(unsigned enabled){extended_profile=enabled?1u:0u;}
unsigned mtc_codec_extended_profile(void){return extended_profile;}
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <string.h>

typedef struct { MtcSlice raw, body; uint8_t tag; } DerValue;
typedef struct { MtcSlice rest, previous; uint8_t tag; } DerFrame;

static int take(MtcSlice *s, size_t n, MtcSlice *out)
{
    if (n > s->len) return 0;
    out->data = s->data; out->len = n;
    s->data += n; s->len -= n;
    return 1;
}
static int number(MtcSlice *s, unsigned width, uint64_t *out)
{
    MtcSlice value;
    unsigned i;
    uint64_t n = 0;
    if (!take(s, width, &value)) return 0;
    for (i = 0; i < width; ++i) n = (n << 8) | value.data[i];
    *out = n; return 1;
}
static int vector(MtcSlice *s, unsigned width, MtcSlice *out)
{
    uint64_t n;
    return number(s, width, &n) && n <= s->len && take(s, (size_t)n, out);
}
static int compare(MtcSlice a, MtcSlice b)
{
    size_t n = a.len < b.len ? a.len : b.len;
    int order = memcmp(a.data, b.data, n);
    return order ? order : (a.len > b.len) - (a.len < b.len);
}
static int extensions_valid(MtcSlice s)
{
    uint64_t type, previous = 0;
    int first = 1;
    MtcSlice value;
    if (s.len > MTC_CODEC_MAX_EXTENSIONS) return MTC_CODEC_ERR_LIMIT;
    while (s.len != 0) {
        if (!number(&s, 2, &type) || !vector(&s, 2, &value)) return MTC_CODEC_ERR_WIRE;
        if (!first && type <= previous) return MTC_CODEC_ERR_CANONICAL;
        first = 0; previous = type;
    }
    return 0;
}
static int identifier_valid(MtcSlice s)
{
    size_t i = 0;
    while (i < s.len) {
        uint64_t value = 0;
        uint8_t octet;
        if (s.data[i] == 0x80) return 0;
        do {
            if (i == s.len) return 0;
            octet = s.data[i++];
            if (value > (UINT64_MAX - (octet & 127u)) / 128u) return 0;
            value = value * 128u + (octet & 127u);
        } while ((octet & 128u) != 0);
    }
    return s.len != 0;
}
int mtc_proof_parse(const uint8_t *wire, size_t len, MtcProofView *out)
{
    MtcProofView value = {0};
    MtcSlice s, block, previous = {NULL, 0};
    uint64_t alignment = 1;
    int result;
    if (wire == NULL || out == NULL) return MTC_CODEC_ERR_ARGUMENT;
    if (len > (extended_profile?MTC_CODEC_MAX_PROOF:8192u)) return MTC_CODEC_ERR_LIMIT;
    s.data = wire; s.len = len;
    if (!vector(&s, 2, &value.extensions)) return MTC_CODEC_ERR_WIRE;
    result = extensions_valid(value.extensions);
    if (result != 0) return result;
    if (!number(&s, 6, &value.start) || !number(&s, 6, &value.end) ||
        !vector(&s, 2, &value.inclusion) || !vector(&s, 3, &block) || s.len != 0)
        return MTC_CODEC_ERR_WIRE;
    if (value.start >= value.end) return MTC_CODEC_ERR_PROFILE;
    while (alignment < value.end - value.start) alignment <<= 1;
    if (value.start % alignment != 0) return MTC_CODEC_ERR_PROFILE;
    if (value.inclusion.len > MTC_MERKLE_MAX_PROOF_BYTES) return MTC_CODEC_ERR_LIMIT;
    if (value.inclusion.len % 32 != 0) return MTC_CODEC_ERR_WIRE;
    while (block.len != 0) {
        MtcCosignature *signature;
        if (value.signature_count == MTC_CODEC_MAX_SIGNERS) return MTC_CODEC_ERR_LIMIT;
        signature = &value.signatures[value.signature_count];
        if (!vector(&block, 1, &signature->identity) ||
            !vector(&block, 2, &signature->signature)) return MTC_CODEC_ERR_WIRE;
        if (signature->identity.len > MTC_CODEC_MAX_SIGNER_ID ||
            signature->signature.len > (extended_profile?MTC_CODEC_MAX_SIGNATURE:512u)) return MTC_CODEC_ERR_LIMIT;
        if (!identifier_valid(signature->identity)) return MTC_CODEC_ERR_CANONICAL;
        if (previous.data != NULL &&
            (signature->identity.len < previous.len ||
             (signature->identity.len == previous.len && compare(signature->identity, previous) <= 0)))
            return MTC_CODEC_ERR_CANONICAL;
        previous = signature->identity;
        ++value.signature_count;
    }
    *out = value;
    return 0;
}

static int der_take(MtcSlice *s, DerValue *out)
{
    const uint8_t *begin = s->data;
    uint64_t tag, length, width;
    if (!number(s, 1, &tag) || tag == 0 || (tag & 31u) == 31u ||
        !number(s, 1, &length)) return 0;
    if ((length & 128u) != 0) {
        width = length & 127u;
        if (width == 0 || width > 4 || width > s->len || s->data[0] == 0 ||
            !number(s, (unsigned)width, &length) || length < 128) return 0;
    }
    if (length > s->len || !take(s, (size_t)length, &out->body)) return 0;
    out->tag = (uint8_t)tag;
    out->raw.data = begin; out->raw.len = (size_t)(s->data - begin);
    return 1;
}
static int bit_string_valid(MtcSlice s)
{
    if (s.len == 0 || s.data[0] > 7) return 0;
    if (s.len == 1 && s.data[0] != 0) return 0;
    return s.data[0] == 0 || (s.data[s.len - 1] & ((1u << s.data[0]) - 1)) == 0;
}
static int string_valid(uint8_t tag, MtcSlice b)
{
    size_t i = 0;
    while (i < b.len) {
        uint32_t scalar;
        unsigned extra = 0, j;
        uint8_t first = b.data[i++];
        if (tag == 12) {
            if (first < 128) continue;
            if (first >= 0xc2 && first <= 0xdf) { scalar = first & 31u; extra = 1; }
            else if (first >= 0xe0 && first <= 0xef) { scalar = first & 15u; extra = 2; }
            else if (first >= 0xf0 && first <= 0xf4) { scalar = first & 7u; extra = 3; }
            else return 0;
            if (extra > b.len - i) return 0;
            for (j = 0; j < extra; ++j) {
                uint8_t next = b.data[i++];
                if ((next & 0xc0u) != 0x80) return 0;
                scalar = (scalar << 6) | (next & 63u);
            }
            if ((extra == 2 && scalar < 0x800) || (extra == 3 && scalar < 0x10000)) return 0;
        } else if (tag == 28 || tag == 30) {
            extra = tag == 28 ? 3 : 1;
            if (extra > b.len - i) return 0;
            scalar = first;
            for (j = 0; j < extra; ++j) scalar = (scalar << 8) | b.data[i++];
        } else if (tag == 19) {
            if (!((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') ||
                  (first >= '0' && first <= '9') || first == ' ' ||
                  (first != 0 && strchr("'()+,-./:=?", first) != NULL))) return 0;
            continue;
        } else if (tag == 18) {
            if (first != ' ' && (first < '0' || first > '9')) return 0;
            continue;
        } else { if (first >= 128) return 0; continue; }
        if (scalar > 0x10ffff || (scalar >= 0xd800 && scalar <= 0xdfff)) return 0;
    }
    return 1;
}
static int primitive_valid(DerValue v)
{
    size_t i;
    MtcSlice b = v.body;
    if ((v.tag & 0xc0u) == 0 &&
        (((v.tag & 0x20u) != 0) != (v.tag == 0x30 || v.tag == 0x31))) return 0;
    if ((v.tag & 0xc0u) == 0) {
        switch (v.tag) {
            case 1: case 2: case 3: case 4: case 5: case 6: case 10:
            case 12: case 13: case 18: case 19: case 20: case 21: case 22:
            case 23: case 24: case 25: case 26: case 27: case 28: case 30:
            case 0x30: case 0x31: break;
            default: return 0; /* Unsupported universal type in this profile. */
        }
    }
    switch (v.tag) {
        case 12: case 18: case 19: case 22: case 28: case 30:
            return string_valid(v.tag, b);
        case 2: case 10:
            return b.len != 0 && !(b.len > 1 &&
                ((b.data[0] == 0 && (b.data[1] & 128u) == 0) ||
                 (b.data[0] == 255 && (b.data[1] & 128u) != 0)));
        case 1: return b.len == 1 && (b.data[0] == 0 || b.data[0] == 255);
        case 3: return bit_string_valid(b);
        case 5: return b.len == 0;
        case 6: case 13:
            if (b.len == 0) return 0;
            i = 0;
            while (i < b.len) {
                if (b.data[i] == 0x80) return 0;
                do { if (i == b.len) return 0; } while ((b.data[i++] & 128u) != 0);
            }
            return 1;
        case 23: case 24:
            if (b.len != (v.tag == 23 ? 13u : 15u) || b.data[b.len - 1] != 'Z') return 0;
            for (i = 0; i < b.len - 1; ++i)
                if (b.data[i] < '0' || b.data[i] > '9') return 0;
            return 1;
        default: return 1;
    }
}
static int der_valid(MtcSlice input)
{
    DerFrame frames[MTC_CODEC_MAX_DER_DEPTH];
    size_t depth = 1, nodes = 0;
    memset(frames, 0, sizeof(frames)); frames[0].rest = input;
    while (depth != 0) {
        DerFrame *frame = &frames[depth - 1];
        DerValue v;
        if (frame->rest.len == 0) { --depth; continue; }
        if (++nodes > MTC_CODEC_MAX_DER_NODES) return 0;
        if (!der_take(&frame->rest, &v) || !primitive_valid(v)) return 0;
        if (frame->tag == 0x31 && frame->previous.data != NULL && compare(frame->previous, v.raw) > 0)
            return 0;
        frame->previous = v.raw;
        if ((v.tag & 0x20u) != 0) {
            if (depth == MTC_CODEC_MAX_DER_DEPTH) return 0;
            frames[depth].rest = v.body; frames[depth].tag = v.tag;
            frames[depth].previous.data = NULL; frames[depth].previous.len = 0;
            ++depth;
        }
    }
    return 1;
}
static int next_tag(MtcSlice *s, uint8_t tag, DerValue *v)
{ return der_take(s, v) && v->tag == tag; }
static int version_valid(DerValue v)
{
    static const uint8_t version[] = {0xa0, 3, 2, 1, 2};
    return v.raw.len == sizeof(version) && memcmp(v.raw.data, version, sizeof(version)) == 0;
}
static int algorithm_valid(DerValue v)
{
    MtcSlice rest = v.body;
    DerValue oid, parameters;
    return next_tag(&rest, 6, &oid) &&
           (rest.len == 0 || (der_take(&rest, &parameters) && rest.len == 0));
}
static int validity_valid(DerValue v)
{
    MtcSlice rest = v.body;
    DerValue before, after;
    return der_take(&rest, &before) && der_take(&rest, &after) && rest.len == 0 &&
           (before.tag == 23 || before.tag == 24) && (after.tag == 23 || after.tag == 24);
}
static int name_valid(DerValue name)
{
    MtcSlice rest = name.body;
    while (rest.len != 0) {
        DerValue rdn, attribute, oid, value;
        MtcSlice attributes, fields;
        if (!next_tag(&rest, 0x31, &rdn) || rdn.body.len == 0) return 0;
        attributes = rdn.body;
        while (attributes.len != 0) {
            if (!next_tag(&attributes, 0x30, &attribute)) return 0;
            fields = attribute.body;
            if (!next_tag(&fields, 6, &oid) || !der_take(&fields, &value) || fields.len != 0) return 0;
        }
    }
    return 1;
}
static int x509_extensions_valid(DerValue sequence)
{
    MtcSlice rest = sequence.body, seen[MTC_CODEC_MAX_X509_EXTENSIONS];
    size_t count = 0, i;
    if (rest.len == 0) return 0;
    while (rest.len != 0) {
        DerValue extension, oid, critical, octets;
        MtcSlice fields;
        if (count == MTC_CODEC_MAX_X509_EXTENSIONS || !next_tag(&rest, 0x30, &extension)) return 0;
        fields = extension.body;
        if (!next_tag(&fields, 6, &oid)) return 0;
        for (i = 0; i < count; ++i)
            if (compare(seen[i], oid.body) == 0) return 0;
        seen[count++] = oid.body;
        if (fields.len != 0 && fields.data[0] == 1) {
            /* critical has DEFAULT FALSE: explicit FALSE is not DER. */
            if (!next_tag(&fields, 1, &critical) || critical.body.len != 1 ||
                critical.body.data[0] != 255) return 0;
        }
        if (!next_tag(&fields, 4, &octets) || fields.len != 0) return 0;
    }
    return 1;
}
static int optional_valid(MtcSlice rest)
{
    unsigned previous = 0x80;
    while (rest.len != 0) {
        DerValue v, sequence;
        MtcSlice body;
        if (!der_take(&rest, &v) || v.tag <= previous) return 0;
        previous = v.tag;
        if (v.tag == 0x81 || v.tag == 0x82) {
            if (!bit_string_valid(v.body)) return 0;
        } else if (v.tag == 0xa3) {
            body = v.body;
            if (!next_tag(&body, 0x30, &sequence) || body.len != 0 ||
                !x509_extensions_valid(sequence)) return 0;
        } else return 0;
    }
    return 1;
}
static int log_payload_valid(MtcSlice rest)
{
    DerValue version, issuer, validity, subject, algorithm, hash;
    return next_tag(&rest, 0xa0, &version) && version_valid(version) &&
           next_tag(&rest, 0x30, &issuer) && name_valid(issuer) &&
           next_tag(&rest, 0x30, &validity) &&
           validity_valid(validity) && next_tag(&rest, 0x30, &subject) && name_valid(subject) &&
           next_tag(&rest, 0x30, &algorithm) && algorithm_valid(algorithm) &&
           next_tag(&rest, 4, &hash) && hash.body.len == 32 && optional_valid(rest);
}
int mtc_log_entry_parse(const uint8_t *wire, size_t len, MtcLogEntryView *out)
{
    MtcSlice rest;
    MtcLogEntryView value;
    uint64_t type;
    int result;
    if (wire == NULL || out == NULL) return MTC_CODEC_ERR_ARGUMENT;
    if (len > MTC_MERKLE_MAX_ENTRY_BYTES) return MTC_CODEC_ERR_LIMIT;
    rest.data = wire; rest.len = len;
    if (!vector(&rest, 2, &value.extensions) || !number(&rest, 2, &type)) return MTC_CODEC_ERR_WIRE;
    result = extensions_valid(value.extensions); if (result != 0) return result;
    value.entry_type = (uint16_t)type; value.payload = rest;
    if (type == 0) { if (rest.len != 0) return MTC_CODEC_ERR_WIRE; }
    else if (type == 1) {
        if (!der_valid(rest) || !log_payload_valid(rest)) return MTC_CODEC_ERR_DER;
    } else return MTC_CODEC_ERR_PROFILE;
    *out = value; return 0;
}
int mtc_log_entry_from_tbs(const uint8_t *tbs, size_t tbs_len,
                           const uint8_t *mtc_extensions, size_t extensions_len,
                           uint8_t *out, size_t capacity, size_t *written)
{
    MtcSlice rest, ext, fields[6], spki_rest;
    DerValue outer, version, serial, signature, issuer, validity, subject, spki, algorithm, key;
    wc_Sha256 sha;
    uint8_t digest[32];
    size_t i, needed, offset;
    int result;
    if (tbs == NULL || out == NULL || written == NULL ||
        (mtc_extensions == NULL && extensions_len != 0)) return MTC_CODEC_ERR_ARGUMENT;
    if (tbs_len > MTC_CODEC_MAX_TBS) return MTC_CODEC_ERR_LIMIT;
    ext.data = mtc_extensions; ext.len = extensions_len;
    result = extensions_valid(ext); if (result != 0) return result;
    rest.data = tbs; rest.len = tbs_len;
    if (!der_valid(rest) || !next_tag(&rest, 0x30, &outer) || rest.len != 0) return MTC_CODEC_ERR_DER;
    rest = outer.body;
    if (!next_tag(&rest, 0xa0, &version) || !version_valid(version) ||
        !next_tag(&rest, 2, &serial) || (serial.body.data[0] & 128u) != 0 ||
        !next_tag(&rest, 0x30, &signature) || !algorithm_valid(signature) ||
        !next_tag(&rest, 0x30, &issuer) || !name_valid(issuer) ||
        !next_tag(&rest, 0x30, &validity) ||
        !validity_valid(validity) || !next_tag(&rest, 0x30, &subject) || !name_valid(subject) ||
        !next_tag(&rest, 0x30, &spki) || !optional_valid(rest)) return MTC_CODEC_ERR_DER;
    spki_rest = spki.body;
    if (!next_tag(&spki_rest, 0x30, &algorithm) || !algorithm_valid(algorithm) ||
        !next_tag(&spki_rest, 3, &key) || spki_rest.len != 0 ||
        key.body.len < 2 || key.body.data[0] != 0) return MTC_CODEC_ERR_DER;
    fields[0] = version.raw; fields[1] = issuer.raw; fields[2] = validity.raw;
    fields[3] = subject.raw; fields[4] = algorithm.raw; fields[5] = rest;
    needed = 4 + extensions_len + 34;
    for (i = 0; i < 6; ++i) needed += fields[i].len;
    if (needed > MTC_MERKLE_MAX_ENTRY_BYTES) return MTC_CODEC_ERR_LIMIT;
    if (needed > capacity) return MTC_CODEC_ERR_CAPACITY;
    result = wc_InitSha256(&sha);
    if (result != 0) return MTC_CODEC_ERR_CRYPTO;
    result = wc_Sha256Update(&sha, spki.raw.data, (word32)spki.raw.len);
    if (result == 0) result = wc_Sha256Final(&sha, digest);
    wc_Sha256Free(&sha);
    if (result != 0) return MTC_CODEC_ERR_CRYPTO;
    /* No operation below this point can fail: commit output only now. */
    out[0] = (uint8_t)(extensions_len >> 8); out[1] = (uint8_t)extensions_len;
    if (extensions_len != 0) memcpy(out + 2, mtc_extensions, extensions_len);
    offset = 2 + extensions_len; out[offset++] = 0; out[offset++] = 1;
    for (i = 0; i < 5; ++i) { memcpy(out + offset, fields[i].data, fields[i].len); offset += fields[i].len; }
    out[offset++] = 4; out[offset++] = 32;
    memcpy(out + offset, digest, 32); offset += 32;
    if (fields[5].len != 0) memcpy(out + offset, fields[5].data, fields[5].len);
    *written = needed;
    return 0;
}
