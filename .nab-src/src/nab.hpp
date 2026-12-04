#ifndef NAB_HPP
#define NAB_HPP
#include <array>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ostream>
#include <stdexcept>
#include <vector>
#include <zstd.h>
#if defined(__aarch64__) && defined(__ARM_FEATURE_CRC32) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__ && !defined(NAB_FORCE_SCALAR_CRC)
#include <arm_acle.h>
#define NAB_ARM_CRC32C 1
#endif
#if defined(__x86_64__) && defined(__SSE4_2__) && !defined(NAB_FORCE_SCALAR_CRC)
#include <nmmintrin.h>
#define NAB_X86_CRC32C 1
#endif

namespace nab {
static_assert(sizeof(std::size_t) * CHAR_BIT == 64, "NAB requires a 64-bit size_t");
// Layout 20775 (2026-11-18): a `DC\0NAB` archive prefix, little-endian header
// fields, BLAKE3-256, varint COPY/ADD and zstd ZADD. Layout 20760 is rejected
// and has no migration. SHA-256 layouts 20755/20756/20757 are read only by
// `migrate`.
inline constexpr uint32_t layout=20775;
inline constexpr size_t archive_header_size=10;
inline constexpr char archive_magic[]="DC\0NAB" "\x27\x51\x00\x00";
inline constexpr size_t header_size=64;
inline constexpr char magic[]="\x27\x51\x00\x00";
// Record header offsets: all multi-byte integers are little-endian.
inline constexpr size_t hash_at=4,time_at=36,index_at=44,distance_at=52,length_at=53,crc_at=60;
// Older layouts used a 12-byte `NAB\0`, datestamp, `LEXI` prefix (20755: 8 bytes).
inline constexpr size_t archive_header_size_lexi=12;
inline constexpr char archive_magic_20760[]="NAB\0" "\x18\x51\x00\x00" "LEXI";
inline constexpr char magic_20760[]="\x18\x51\x00\x00";
inline constexpr char archive_magic_20757[]="NAB\0" "\x15\x51\x00\x00" "LEXI";
inline constexpr char magic_20757[]="\x15\x51\x00\x00";
inline constexpr char archive_magic_20756[]="NAB\0" "\x14\x51\x00\x00" "LEXI";
inline constexpr char magic_20756[]="\x14\x51\x00\x00";
inline constexpr size_t archive_header_size_20755=8;
inline constexpr char archive_magic_20755[]="NAB\0" "\x13\x51\x00\x00";
inline constexpr char magic_20755[]="LEXI" "\x13\x51\x00\x00";
using Hash=std::array<uint8_t,32>;
struct Record {
    // base is the selected base index, or index itself for a snapshot.
    uint64_t index=0,base=0;
    int64_t timestamp=0;
    Hash content_hash{};
    std::vector<uint8_t> operands;
};
inline uint64_t get64(const uint8_t *p){uint64_t v=0;for(unsigned i=0;i<8;++i)v|=uint64_t(p[i])<<(8*i);return v;}
inline uint32_t get32(const uint8_t *p){uint32_t v=0;for(unsigned i=0;i<4;++i)v|=uint32_t(p[i])<<(8*i);return v;}
inline void put64(uint8_t *p,uint64_t v){for(unsigned i=0;i<8;++i)p[i]=uint8_t(v>>(8*i));}
inline void put32(uint8_t *p,uint32_t v){for(unsigned i=0;i<4;++i)p[i]=uint8_t(v>>(8*i));}
inline uint64_t get56(const uint8_t *p){uint64_t v=0;for(unsigned i=0;i<7;++i)v|=uint64_t(p[i])<<(8*i);return v;}
inline void put56(uint8_t *p,uint64_t v){
    if(v>=(uint64_t(1)<<56))throw std::runtime_error("operand byte count exceeds u56");
    for(unsigned i=0;i<7;++i)p[i]=uint8_t(v>>(8*i));
}
inline int64_t get_i64(const uint8_t *p){uint64_t u=get64(p);int64_t v;std::memcpy(&v,&u,sizeof(v));return v;}

// Reflected Castagnoli polynomial, conventional initial/final complement.
inline uint32_t crc32c_extend(uint32_t previous,const uint8_t *p,size_t n){
    uint32_t crc=~previous;
#ifdef NAB_ARM_CRC32C
    while(n>=8){uint64_t word;std::memcpy(&word,p,8);crc=__crc32cd(crc,word);p+=8;n-=8;}
    while(n--)crc=__crc32cb(crc,*p++);
#elif defined(NAB_X86_CRC32C)
    while(n>=8){uint64_t word;std::memcpy(&word,p,8);crc=uint32_t(_mm_crc32_u64(crc,word));p+=8;n-=8;}
    while(n--)crc=_mm_crc32_u8(crc,*p++);
#else
    static const std::array<uint32_t,256> table=[] {
        std::array<uint32_t,256> t{};
        for(unsigned i=0;i<256;++i){uint32_t v=i;for(unsigned b=0;b<8;++b)v=(v>>1)^(0x82f63b78u&(0u-(v&1)));t[i]=v;}
        return t;
    }();
    while(n--)crc=table[(crc^*p++)&255]^(crc>>8);
#endif
    return ~crc;
}
inline uint32_t crc32c(const uint8_t *p,size_t n){return crc32c_extend(0,p,n);}
// CRC32C of record header bytes 0-59 followed by the operands.
inline uint32_t record_crc(const uint8_t *header,const uint8_t *ops,size_t n){
    return crc32c_extend(crc32c(header,crc_at),ops,n);
}
// Unsigned LEB128. Readers accept only the shortest encoding of a u64.
inline size_t varint_size(uint64_t v){size_t n=1;while(v>=128){v>>=7;++n;}return n;}
inline void put_varint(std::vector<uint8_t> &out,uint64_t v){
    while(v>=128){out.push_back(uint8_t(v|128));v>>=7;}
    out.push_back(uint8_t(v));
}
inline bool get_varint(const uint8_t *p,size_t size,size_t &at,uint64_t &v){
    v=0;
    for(unsigned shift=0;at<size;shift+=7){
        uint8_t b=p[at++];
        if(shift==63&&b>1)return false;
        v|=uint64_t(b&127)<<shift;
        if(!(b&128))return b||!shift;
    }
    return false;
}

// COPY: 0, varint start, varint count. ADD: 1, varint count, literal bytes.
// ZADD: 2, varint count, varint packed size, one zstd frame of `count` bytes.
// Opcode 3 is reserved for RUN, should it return; readers reject 3 and above.
enum : uint8_t {copy_op=0,add_op=1,zadd_op=2};
// Literals at least this long are stored as ZADD when that is strictly smaller.
inline constexpr size_t compress_threshold=512;
// Reading needs only RFC 8878, so any recent zstd works. Byte-identical
// archives also need the same compressor; the reference is zstd 1.5.7 at
// level 3, and `nab --version` reports the library actually linked.
inline constexpr int compress_level=3;
// Largest reconstructed version. COPY can repeat earlier output, so a forged
// chain could otherwise double its size at every one of 255 levels.
inline constexpr uint64_t max_content_size=uint64_t(1)<<32;
static_assert(ZSTD_VERSION_NUMBER>=10400,"nab needs zstd 1.4.0 or later (ZSTD_compress2)");
struct Op {
    unsigned kind=0;
    uint64_t start=0,count=0; // count is always the operand's output bytes
    const uint8_t *data=nullptr;size_t size=0; // stored ADD literal or ZADD frame
};
// ZADD holds exactly one RFC 8878 Zstandard frame, never a skippable frame.
// Its Frame_Header_Descriptor must have no Dictionary_ID and no
// Content_Checksum (CRC32C and BLAKE3 cover the data), and must carry
// Frame_Content_Size equal to `count`. The frame must fill the packed bytes.
// Each block costs at least three bytes and yields at most 128 KiB, which
// bounds the allocation a forged size can demand.
inline bool canonical_frame(const uint8_t *frame,size_t size,uint64_t count){
    if(size<5||get32(frame)!=0xfd2fb528u)return false;
    const uint8_t descriptor=frame[4];
    const bool has_size=(descriptor>>6)||(descriptor&0x20);
    // Bits 0-1 Dictionary_ID_Flag, 2 Content_Checksum_Flag, 3 reserved and 4
    // unused must all be zero, so equal frames have equal descriptor bytes.
    if((descriptor&0x1f)||!has_size)return false;
    unsigned long long declared=ZSTD_getFrameContentSize(frame,size);
    return ZSTD_findFrameCompressedSize(frame,size)==size&&declared==count&&(count>>17)<=size/3;
}
// Parses the operand at `at` (which must be below `size`) and advances past it.
inline bool next_op(const uint8_t *ops,size_t size,size_t &at,Op &op){
    op=Op{};op.kind=ops[at++];
    if(op.kind==copy_op)
        return get_varint(ops,size,at,op.start)&&get_varint(ops,size,at,op.count)&&op.count<=UINT64_MAX-op.start;
    if(op.kind==add_op){
        if(!get_varint(ops,size,at,op.count)||op.count>size-at)return false;
        op.data=ops+at;op.size=size_t(op.count);at+=op.size;return true;
    }
    uint64_t packed=0;
    if(op.kind!=zadd_op||!get_varint(ops,size,at,op.count)||!get_varint(ops,size,at,packed)||packed>size-at)return false;
    op.data=ops+at;op.size=size_t(packed);at+=op.size;
    return canonical_frame(op.data,op.size,op.count);
}
inline bool valid_operands(const uint8_t *ops,size_t size){
    Op op;
    for(size_t p=0;p<size;)if(!next_op(ops,size,p,op))return false;
    return true;
}
inline bool valid_operands(const std::vector<uint8_t> &ops){return valid_operands(ops.data(),ops.size());}
struct Zstd {
    ZSTD_CCtx *compress=ZSTD_createCCtx();
    ZSTD_DCtx *decompress=ZSTD_createDCtx();
    // Canonical ZADD frames: content size, no checksum, no dictionary ID.
    Zstd(){
        if(!compress)return;
        if(ZSTD_isError(ZSTD_CCtx_setParameter(compress,ZSTD_c_compressionLevel,compress_level))||
           ZSTD_isError(ZSTD_CCtx_setParameter(compress,ZSTD_c_contentSizeFlag,1))||
           ZSTD_isError(ZSTD_CCtx_setParameter(compress,ZSTD_c_checksumFlag,0))||
           ZSTD_isError(ZSTD_CCtx_setParameter(compress,ZSTD_c_dictIDFlag,0))){
            ZSTD_freeCCtx(compress);compress=nullptr;
        }
    }
    Zstd(const Zstd &)=delete;
    Zstd &operator=(const Zstd &)=delete;
    ~Zstd(){ZSTD_freeCCtx(compress);ZSTD_freeDCtx(decompress);}
};
inline Zstd &zstd(){static Zstd contexts;return contexts;}
// Decompresses a parsed ZADD into exactly op.count bytes at `out`.
inline void inflate(const Op &op,uint8_t *out){
    auto *context=zstd().decompress;
    if(!context||ZSTD_decompressDCtx(context,out,size_t(op.count),op.data,op.size)!=op.count)
        throw std::runtime_error("corrupt compressed literal");
}
inline std::vector<uint8_t> encode(const Record &r){
    if(r.base>r.index||r.index-r.base>255||!valid_operands(r.operands)||r.operands.size()>SIZE_MAX-header_size||uint64_t(r.operands.size())>=(uint64_t(1)<<56))
        throw std::runtime_error("invalid nab record");
    std::vector<uint8_t> out(header_size+r.operands.size(),0);auto *h=out.data();
    std::memcpy(h,magic,4);std::memcpy(h+hash_at,r.content_hash.data(),32);
    put64(h+time_at,uint64_t(r.timestamp));put64(h+index_at,r.index);
    h[distance_at]=uint8_t(r.index-r.base);put56(h+length_at,r.operands.size());
    if(!r.operands.empty())std::memcpy(h+header_size,r.operands.data(),r.operands.size());
    put32(h+crc_at,record_crc(h,r.operands.data(),r.operands.size()));return out;
}
inline bool decode(const uint8_t *p,size_t available,Record &r,size_t &consumed){
    consumed=0;if(available<header_size||std::memcmp(p,magic,4))return false;
    uint64_t n=get56(p+length_at),index=get64(p+index_at);
    if(n>available-header_size||p[distance_at]>index)return false;
    if(record_crc(p,p+header_size,size_t(n))!=get32(p+crc_at))return false;
    r.index=index;r.base=index-p[distance_at];r.timestamp=get_i64(p+time_at);
    std::memcpy(r.content_hash.data(),p+hash_at,32);
    r.operands.assign(p+header_size,p+header_size+size_t(n));
    if(!valid_operands(r.operands))return false;
    consumed=header_size+size_t(n);return true;
}
inline void append_copy(std::vector<uint8_t> &ops,uint64_t start,uint64_t count){
    ops.push_back(copy_op);put_varint(ops,start);put_varint(ops,count);
}
inline void append_literal(std::vector<uint8_t> &ops,const uint8_t *data,size_t n){
    if(n>SIZE_MAX-21||ops.size()>SIZE_MAX-21-n)throw std::runtime_error("literal size overflow");
    if(n>=compress_threshold){
        auto *context=zstd().compress;
        if(!context)throw std::runtime_error("cannot allocate zstd context");
        std::vector<uint8_t> packed(ZSTD_compressBound(n));
        size_t m=ZSTD_compress2(context,packed.data(),packed.size(),data,n);
        if(!ZSTD_isError(m)&&varint_size(m)+m<n){
            ops.push_back(zadd_op);put_varint(ops,n);put_varint(ops,m);
            ops.insert(ops.end(),packed.data(),packed.data()+m);return;
        }
    }
    ops.push_back(add_op);put_varint(ops,n);
    if(n)ops.insert(ops.end(),data,data+n);
}
inline std::vector<uint8_t> apply(const std::vector<uint8_t> &previous,const uint8_t *ops,size_t size){
    if(!valid_operands(ops,size))throw std::runtime_error("invalid patch operands");
    std::vector<uint8_t> out;Op op;
    for(size_t p=0;p<size;){
        next_op(ops,size,p,op);
        if(op.count>max_content_size-out.size())throw std::runtime_error("reconstructed size exceeds 4 GiB");
        if(op.kind==copy_op){
            if(op.start>previous.size()||op.count>previous.size()-size_t(op.start))throw std::runtime_error("COPY exceeds previous content");
            out.insert(out.end(),previous.begin()+size_t(op.start),previous.begin()+size_t(op.start+op.count));
        }else if(op.kind==add_op)out.insert(out.end(),op.data,op.data+op.size);
        else{size_t at=out.size();out.resize(at+size_t(op.count));inflate(op,out.data()+at);}
    }
    return out;
}
inline std::vector<uint8_t> apply(const std::vector<uint8_t> &previous,const std::vector<uint8_t> &ops){
    return apply(previous,ops.data(),ops.size());
}
} // namespace nab
#endif
