# libdtob

`libdtob` is the C implementation of DTOB: **Delineated Trinary Over
Binary**, a self-delimiting binary data format built around an explicit
separation symbol.

DTOB represents payload bytes with the three two-bit symbols `00`, `01`, and
`10`. The remaining symbol, `11`, is reserved for delineation and padding.
Byte-aligned control words begin with `110`, followed by a 13-bit type code, so
a decoder can distinguish structure from payload without a length prefix on
every value.

The library provides:

- raw byte strings, signed and unsigned integers, floats, doubles, arrays, and
  key/value sets;
- application-defined nullable, enum, single-payload, and struct types;
- self-describing type headers embedded in DTOB documents;
- an in-memory `DtobValue` tree with constructors and accessors;
- whole-document and headerless-chunk encoding/decoding;
- strict custom-schema validation during encoding;
- a static library and `pkg-config` metadata.

The normative grammar is in [`spec.bnf`](spec.bnf).

## Why delineated trinary?

The motivating question is: **how can two pieces of information be separated
in an unknown, unbounded bit sequence when no out-of-band length or language is
available?**

Suppose a sender transmits a binary sequence of unknown length:

$$
\{n_1,n_2,\ldots,n_l \mid n_i \in \{0,1\}\}.
$$

If it contains two logically separate values, the receiver must discover a
boundary at some unknown position $k$. A conventional length prefix moves the
problem: if the payload length is unbounded and the width of the prefix is not
already shared protocol knowledge, the receiver must also discover where that
prefix ends.

A fixed-width chunking rule works, but only after both parties agree on the
chunk width and marker interpretation. With a $j$-bit marker, the natural
chunk span is $2^j-1$: the zero marker means “no boundary in this chunk,” while
the other values identify positions. Without knowing $j$, a receiver may have
to try an unbounded family of scans.

The smallest alphabet that can reserve one atomic symbol for separation while
retaining at least two states for information has three symbols:

```text
data 0    data 1    delineator
```

A binary alphabet cannot do this atomically. Reserving one of its two symbols
for separation leaves only one data symbol, which has no choice and therefore
cannot carry information. Adding a third symbol yields trinary: two states can
still represent a binary distinction, and one state can delineate values.

Modern hardware is binary, so DTOB maps trinary onto pairs of bits:

```text
00  data trit 0
01  data trit 1
10  data trit 2
11  delineator / padding
```

There are four possible bit-pairs, so this uses the complete binary pair
alphabet rather than pretending the hardware is natively ternary. Every source
byte is converted to six base-3 digits—five trits are insufficient because
$3^5=243<256$, while $3^6=729$—and each trit is stored as one of the three data
pairs. This makes ordinary payload data incapable of containing the reserved
`11` pair.

Pure bit-level DTOB would require frequent shifting and unaligned reads. The
implemented format therefore makes an engineering tradeoff: values and control
words are aligned for ordinary byte-oriented hardware. A control word occupies
two bytes:

```text
110xxxxx xxxxxxxx
^^ ^              
|| +-- 13-bit code
|+---- reserved control bit, currently 0
+----- delineator pair
```

This provides 8,192 control codes. Codes `0` through `15` are built in, `16`
through `8189` are available to schemas, and `8190` (`rubout`) and `8191`
(`blast`) are skipped by readers.

This design optimizes for recognizable framing, not compression: the trinary
payload transform expands each source byte from 8 to 12 bits before alignment
and framing overhead. DTOB also does not currently provide error correction,
checksums, or a proof of recovery after arbitrary channel corruption. The
noisy-channel thought experiment motivates the delineation scheme; it should
not be confused with a complete noise-resistant transport protocol.

## Wire format

A complete document has this shape:

```text
header: ASCII "DTOB50F6", then 8 stamp bytes
optional custom-types header
root value
```

Files and wire messages share the 16-byte header. `"DTOB50F6"` is `"DTOB"` and
the format's date, 2026-09-30, as days since 1970-01-01 in uppercase hex
(`0x50F6` = 20726). The next 8 bytes are the stamp, and belong to whatever
program writes the document: a version or date stamp, say. libdtob never reads
it. The encoders write it as zero bytes; `dtob_set_stamp` replaces it and
`dtob_stamp` returns it. `dtob_magic` reports which magic a buffer starts with
and where its content begins (16 for the header, stamp included).

```text
00000000: 4454 4f42 3530 4636 0000 0000 0000 0000  DTOB50F6........
```

Documents with an older magic are still read, and carry no stamp:

| Magic | Written by |
| --- | --- |
| `"DTOB290926"` | files, 2.x |
| `"290926"` | wire messages, 2.x |
| `"01052026"` | 1.x; code `8190` is not `rubout` in them, and a types header that declares `8190` is rejected |

The root is normally an array or key/value set. The implementation can also
encode and decode a single primitive value.

All payload bytes are trit-encoded and padded to the library's word boundary.
All multi-byte integers are big-endian. Floats and doubles are IEEE 754
binary32 and binary64, also big-endian.

### Built-in codes

| Code | Name | Meaning |
| ---: | --- | --- |
| 0 | `open_types` | open the custom-types header |
| 1 | `open_arr` | open an array or struct member list |
| 2 | `open_kv` | open a key/value set or enum definition |
| 3 | `close` | close the current container |
| 4 | `uqt` | reserved; currently unimplemented |
| 5 | `raw` | arbitrary bytes |
| 6 | `float` | 32-bit floating point |
| 7 | `double` | 64-bit floating point |
| 8–11 | `int8`…`int64` | signed big-endian integers |
| 12–15 | `uint8`…`uint64` | unsigned big-endian integers |
| 16–8189 | custom | types declared in the document header |
| 8190 | `rubout` | a word overwritten in place; ignored by the lexer as a non-token |
| 8191 | `blast` | ignored by the lexer as a non-token |

Every element spans whole words, because payloads are padded to a word, so an
element can be rubbed out in place by overwriting each of its words with `rubout`
(`0xDF 0xFE`). Nothing after it moves, and readers skip it as if it were never
written. It is named after the RUB OUT key that sent ASCII `DEL`, which
overpunched a character on paper tape instead of removing it.

Integer code bit 2 is the unsigned flag, and the low two bits choose widths of
1, 2, 4, or 8 bytes. The encoder sign- or zero-extends constructor data to the
declared width.

### Collections

Arrays contain a sequence of values:

```text
open_arr value value ... close
```

Key/value sets encode every key as `raw`, followed immediately by its value:

```text
open_kv raw(key) value raw(key) value ... close
```

Keys are heap-copied and have no fixed length limit.

### Custom types

Custom codes are declared in a types header before the root. A definition has
a name and zero or more permitted member codes:

- **nullable**: zero member codes and no payload;
- **single-payload type**: one member code; the inner code is implied;
- **enum**: multiple permitted member codes; the chosen code is written with
  the value;
- **struct**: an ordered list of required member codes.

The on-wire forms are:

```text
nullable      custom_code
single type   custom_code payload
enum          custom_code chosen_member [payload]
struct        custom_code open_arr member... close
```

Type names are limited to 128 bytes.

## Build and install

The default target builds and installs the static library into `~/.local`:

```sh
make
```

That installs:

```text
~/.local/lib/libdtob.a
~/.local/include/dtob/dtob.h
~/.local/include/dtob/dtob_types.h
~/.local/lib/pkgconfig/dtob.pc
```

Use another prefix if needed:

```sh
make PREFIX=/usr/local
```

Other targets:

```sh
make libdtob.a   # build locally without installing
make test        # build and run the test suite
make clean       # remove local objects, dependencies, and library
make uninstall   # remove files under PREFIX
```

For the default installation, make sure pkg-config can find `dtob.pc`:

```sh
export PKG_CONFIG_PATH="$HOME/.local/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
pkg-config --cflags --libs dtob
```

Compile a consumer with:

```sh
cc example.c $(pkg-config --cflags --libs dtob) -o example
```

The public headers are C++-safe through `extern "C"`, although the library is
implemented in C11.

## Basic example

This builds a key/value document, encodes it in memory, decodes it, and reads
the values back:

```c
#include <dtob.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    DtobValue *root = dtob_kvset();
    const char *name = "Ada";

    dtob_kvset_put(root, "name",
        dtob_raw((const uint8_t *)name, strlen(name)));
    dtob_kvset_put(root, "count", dtob_uint(42));

    size_t encoded_len = 0;
    uint8_t *encoded = dtob_encode(root, &encoded_len);
    if (!encoded) {
        dtob_free(root);
        return 1;
    }

    DtobValue *decoded = dtob_decode(encoded, encoded_len);
    if (!decoded) {
        free(encoded);
        dtob_free(root);
        return 1;
    }

    char decoded_name[64];
    dtob_kvset_str(decoded, "name", decoded_name, sizeof(decoded_name));
    printf("%s: %llu\n", decoded_name,
           (unsigned long long)dtob_kvset_uint(decoded, "count"));

    dtob_free(decoded);
    free(encoded);
    dtob_free(root);
    return 0;
}
```

`dtob_encode` does not consume the input tree. The caller owns the returned
buffer and must release it with `free`.

## Defining custom types

`dtob_types.h` provides macros that generate a schema-builder function. This
example defines a raw text type, a nullable `none` type, and an enum that can
contain either:

```c
#include <dtob.h>
#include <dtob_types.h>

#define EX_TEXT  (DTOB_CUSTOM_MIN + 0)
#define EX_NONE  (DTOB_CUSTOM_MIN + 1)
#define EX_VALUE (DTOB_CUSTOM_MIN + 2)

DTOB_DEFINE_CUSTOM_TYPES(example,
    DTOB_CUSTOM_TYPE_RAW     (EX_TEXT,  "text")
    DTOB_CUSTOM_TYPE_NULLABLE(EX_NONE,  "none")
    DTOB_CUSTOM_TYPE_ENUM    (EX_VALUE, "value", EX_NONE, EX_TEXT)
)
```

The macro generates `build_custom_types_example`. Construct and write a value
selected as `text` like this:

```c
const char *message = "hello";
DtobValue *selected = dtob_custom(
    EX_VALUE, (const uint8_t *)message, strlen(message));
selected->member_code = EX_TEXT;

DtobValue *root = dtob_array();
dtob_array_push(root, selected);

if (dtob_write_file("example.dtob", root, build_custom_types_example) != 0)
    return 1;
```

`dtob_write_file` builds and embeds the types header, enables strict schema
validation, writes the document, and consumes the root tree even on the normal
call path. `dtob_encode_typed` offers the same schema-building and ownership
behavior while returning a memory buffer instead of writing a file.

For structs, list the required member custom codes in order:

```c
#define EX_ID     (DTOB_CUSTOM_MIN + 3)
#define EX_RECORD (DTOB_CUSTOM_MIN + 4)

DTOB_DEFINE_CUSTOM_TYPES(records,
    DTOB_CUSTOM_TYPE_RAW   (EX_TEXT,   "text")
    DTOB_CUSTOM_TYPE_UINT64(EX_ID,     "id")
    DTOB_CUSTOM_TYPE_STRUCT(EX_RECORD, "record", EX_TEXT, EX_ID)
)
```

Create a struct with `dtob_custom_nullable(EX_RECORD)` and append its members
with `dtob_array_push` in schema order. Custom integer payloads must be supplied
as big-endian bytes of the declared type.

The macro header also provides `_WITH` variants for adding definitions to an
explicit `DtobTypesHeader *` instead of using the generated builder.

## Encoding API

| Function | Output | Types header | Ownership |
| --- | --- | --- | --- |
| `dtob_encode` | allocated document buffer | none | root retained |
| `dtob_encode_with_types` | allocated document buffer | embedded when supplied | root retained |
| `dtob_encode_wire`, `dtob_encode_wire_with_types` | the same functions, kept from when wire messages had their own magic | as above | root retained |
| `dtob_encode_typed` | allocated document buffer | built and embedded | root consumed |
| `dtob_encode_chunk` | allocated value buffer | omitted | value retained |
| `dtob_write_file` | file | built and embedded | root consumed |

`dtob_encode_with_types` and `dtob_encode_chunk` accept a
`strict_validation` flag. When enabled, encoding fails if a custom type is
undefined, a struct has the wrong number of members, or an enum selects a code
outside its schema.

Chunk encoding is useful when an application has already stored or separately
loaded the types header. It writes only the selected value—no magic and no
schema—and can be decoded with `dtob_decode_chunk` plus the same types table.

For low-level streaming or format work, `DtobWriter` exposes control-word and
trit-data writes directly. Callers own `writer.buf` after initialization and
must `free` it.

## Decoding API

| Function | Expected input | Types result |
| --- | --- | --- |
| `dtob_decode` | complete document | types used internally |
| `dtob_decode_with_types` | complete document | optionally returned to caller |
| `dtob_decode_types_only` | complete document beginning with a types header | header only |
| `dtob_decode_chunk` | headerless value/chunk | uses caller-supplied types |
| `dtob_decode_chunk_prefix` | headerless value/chunk, possibly followed by more bytes | uses caller-supplied types; reports the bytes the value used |
| `dtob_decode_magic_and_types` | start of a document | optionally returned to caller; reports where the root begins |

`dtob_decode_raw` is the old name of `dtob_decode_chunk`, kept as a macro for
legacy callers, and `dtob_decode_types_only` is kept as a wrapper around
`dtob_decode_magic_and_types` that requires a types header. Do not use either
in new code.

Use `dtob_decode_with_types` when you need type names or struct-field lookup
after decoding:

```c
DtobTypesHeader types;
dtob_types_init(&types);

DtobValue *root = dtob_decode_with_types(buf, len, &types);
if (!root) {
    dtob_types_cleanup(&types);
    return 1;
}

/* use root and types */

dtob_free(root);
dtob_types_cleanup(&types);
```

`dtob_decode_chunk` does not expect a magic. Custom values require a
matching types table; primitives and ordinary arrays/key-value sets can be
decoded with a null types pointer.

## AST and accessors

Constructors copy supplied payload bytes:

```text
dtob_int             signed integer
dtob_uint            unsigned integer
dtob_float           float
dtob_double          double
dtob_raw             arbitrary bytes
dtob_array           array
dtob_kvset           key/value set
dtob_custom          custom payload
dtob_custom_nullable payload-free custom value
```

`dtob_array_push` and `dtob_kvset_put` transfer ownership of the child value to
the parent. `dtob_free` recursively frees a complete tree.

General conversion helpers are `dtob_val_to_i64`, `dtob_val_to_u64`, and
`dtob_val_to_str`. Typed integer getters such as `dtob_get_u32` require the
value's exact integer code. Key/value convenience functions include:

```text
dtob_kvset_get
dtob_kvset_int
dtob_kvset_uint
dtob_kvset_float
dtob_kvset_str
dtob_kvset_raw
```

Custom struct members can be located by schema code or name with
`dtob_get_struct_val_from_code` and `dtob_get_struct_val_from_name`.
`dtob_deep_copy` duplicates a complete value tree.

## File append helper

`dtob_array_append_to_file(path, entry)` appends an encoded untyped value to
a top-level, untyped DTOB array. It creates the document when the path does not
exist and otherwise replaces the final close word with the new element plus a
new close word.

Before writing, it reads and checks the existing file: the magic and any types
header, a root array, every element, and the array's close as the last two
bytes. If the file is empty, cut off, or not such an array, nothing is written
and it returns nonzero. The check reads the whole file, so every append costs
a full read. This helper does not consume `entry` and does not embed a types
header.

## Memory and ownership summary

- Constructors return heap-owned `DtobValue *` values.
- Parents own children after `dtob_array_push` or `dtob_kvset_put`.
- `dtob_free` recursively releases values and their copied data.
- Encode buffers and writer buffers are freed with standard `free`.
- `dtob_encode` and `dtob_encode_with_types` retain the input tree.
- `dtob_encode_typed` and `dtob_write_file` consume the input tree.
- A caller receiving a `DtobTypesHeader` must call `dtob_types_cleanup`.
- Pointers returned by `dtob_kvset_get`, `dtob_kvset_raw`, and struct accessors
  are borrowed from the decoded tree.

## Current limitations

- DTOB is a framing/serialization format, not an error-correcting channel code.
- `uqt` is reserved but unimplemented.
- The optimized lexer uses ARM NEON on Apple Silicon and a scalar path
  elsewhere.
- Payload encoding expands data by at least 50% before container, control-word,
  and alignment overhead.
- Custom type names are capped at 128 bytes and truncated beyond that.
- The decoder rejects documents nested deeper than `DTOB_MAX_DEPTH` (256)
  to bound recursion on untrusted input.
- There is currently no versioned shared library or command-line utility; the
  build installs a static C library.

## ISSUES

- Error codes are inconsistent: `dtob_array_append_to_file` returns `1` on
  failure, while `dtob_write_file` and the decoders return `-1`.

## Source layout

```text
lib/dtob.h          public values, encoding, decoding, and accessor API
lib/dtob_types.h    custom-schema declaration macros
src/trit.c          LUT-based binary ↔ trinary payload transform
src/lexer.c         word-aligned control/payload lexer
src/parser.c        document, collection, and custom-type decoder
src/ast.c           value tree constructors, accessors, and schema storage
src/serialize.c     writer and document/chunk encoder
src/extra.c         deep copy, struct lookup, file helpers, typed getters
src/dec_tbl.inc     generated 12-bit trit decode table
tests/test_dtob.c   test suite (make test)
spec.bnf            format grammar and opcode allocation
dtob.pc.in          pkg-config metadata template
```

The trit codec uses a 256-entry encode table and a 4,096-entry decode table, so
the normal transform avoids per-byte division and modulo. Apple Silicon builds
also use NEON scanning to find word-aligned control boundaries.
