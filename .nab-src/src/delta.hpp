#ifndef NAB_DELTA_HPP
#define NAB_DELTA_HPP
#include "nab.hpp"
#include <algorithm>
#include <limits>

namespace nab {
namespace delta_detail {
inline constexpr size_t block_size=16;
inline constexpr size_t no_cost=std::numeric_limits<size_t>::max();
inline size_t add_cost(size_t a,size_t b){return a>no_cost-b?no_cost:a+b;}
// Raw varint costs; ZADD can only make a long literal cheaper than this.
inline size_t literal_cost(size_t n){return n?add_cost(n,1+varint_size(n)):0;}
inline size_t copy_cost(size_t start,size_t count){return 1+varint_size(start)+varint_size(count);}

struct Edges {
    size_t prefix=0,suffix=0,middle=0,cost=0;
    Edges(const std::vector<uint8_t> &previous,const std::vector<uint8_t> &content){
        size_t common=std::min(previous.size(),content.size());
        while(prefix<common&&previous[prefix]==content[prefix])++prefix;
        while(suffix<common-prefix&&previous[previous.size()-suffix-1]==content[content.size()-suffix-1])++suffix;
        middle=content.size()-prefix-suffix;
        cost=add_cost(literal_cost(middle),(prefix?copy_cost(0,prefix):0)+
                      (suffix?copy_cost(previous.size()-suffix,suffix):0));
    }
};

// Adapted from DNAB src/xbdiff.c and src/dnab.c: 16-byte polynomial rolling
// windows, a flat block index, at most 32 bucket candidates, and forward/backward
// extension. This writer emits native nab COPY(start,count)/ADD, not DTOB.
inline uint32_t hash16(const uint8_t *p){
    uint32_t hash=0;
    for(size_t i=0;i<block_size;++i)hash=hash*31u+p[i];
    return hash;
}
struct BlockIndex {
    unsigned bits=8;
    std::vector<size_t> head,chain;
    std::vector<uint32_t> fingerprints;
    explicit BlockIndex(const std::vector<uint8_t> &previous){
        size_t count=previous.size()/block_size;
        while(bits<20&&(size_t(1)<<bits)<count+1)++bits;
        head.resize(size_t(1)<<bits,0);
        chain.resize(count+1);
        fingerprints.resize(count+1);
        for(size_t b=1;b<=count;++b){
            uint32_t hash=hash16(previous.data()+(b-1)*block_size);
            size_t bucket=bucket_for(hash);
            fingerprints[b]=hash;chain[b]=head[bucket];head[bucket]=b;
        }
    }
    size_t bucket_for(uint32_t hash)const{return uint32_t(hash*0x9e3779b9u)>>(32-bits);}
};
struct Operand {bool copy;size_t start,count;};
struct BlockPlan {
    std::vector<Operand> operands;
    size_t cost=0;
    bool append(bool copy,size_t start,size_t count,size_t ceiling){
        if(!count)return true;
        cost=add_cost(cost,copy?copy_cost(start,count):literal_cost(count));
        if(cost>=ceiling)return false;
        operands.push_back({copy,start,count});
        return true;
    }
};
inline size_t forward_match(const uint8_t *a,const uint8_t *b,size_t limit){
    size_t n=0;
    while(limit-n>=sizeof(uint64_t)){
        uint64_t left,right;
        std::memcpy(&left,a+n,sizeof(left));std::memcpy(&right,b+n,sizeof(right));
        if(left!=right)break;
        n+=sizeof(uint64_t);
    }
    // Byte comparison after the first unequal word is independent of endianness.
    while(n<limit&&a[n]==b[n])++n;
    return n;
}
inline bool block_plan(const std::vector<uint8_t> &previous,const std::vector<uint8_t> &content,
                       size_t ceiling,BlockPlan &plan){
    if(previous.size()<block_size||content.size()<block_size||ceiling<=copy_cost(0,block_size))return false;
    BlockIndex index(previous);
    size_t at=0,pending=0,last_window=content.size()-block_size;
    uint32_t hash=hash16(content.data());
    while(at<=last_window){
        size_t best_offset=0,best_length=0;
        unsigned candidates=0;
        for(size_t b=index.head[index.bucket_for(hash)];b&&candidates<32;b=index.chain[b],++candidates){
            if(index.fingerprints[b]!=hash)continue;
            size_t offset=(b-1)*block_size;
            size_t limit=std::min(content.size()-at,previous.size()-offset);
            size_t length=forward_match(previous.data()+offset,content.data()+at,limit);
            if(length>best_length){best_offset=offset;best_length=length;}
        }
        if(best_length>=block_size){
            size_t back=0;
            while(back<at-pending&&back<best_offset&&previous[best_offset-back-1]==content[at-back-1])++back;
            size_t start=at-back;
            if(!plan.append(false,pending,start-pending,ceiling)||
               !plan.append(true,best_offset-back,best_length+back,ceiling))return false;
            // best_length <= content.size()-at, so neither addition can wrap.
            at+=best_length;pending=at;
            if(at<=last_window)hash=hash16(content.data()+at);
        }else{
            // There is no incoming byte after the last complete window.
            if(at==last_window)break;
            hash=(hash-uint32_t(content[at])*0xe191dddfu)*31u+content[at+block_size];
            ++at;
        }
    }
    return plan.append(false,pending,content.size()-pending,ceiling);
}
} // namespace delta_detail

// Build operands against one selected base; a snapshot resets base to index.
// Candidate plans hold ranges, never copies of literal payloads. Ties retain the
// prefix/suffix choice (or a full snapshot if no delta is strictly smaller).
// With `encode_fallback` false, a losing delta returns a snapshot record with
// no operands, so a caller already holding the full literal skips recompressing.
inline void content_operands(Record &record,const std::vector<uint8_t> &previous,
                             const std::vector<uint8_t> &content,bool full,bool encode_fallback=true){
    using namespace delta_detail;
    record.operands.clear();
    size_t cost=literal_cost(content.size());
    if(full){
        record.base=record.index;
        if(!content.empty())append_literal(record.operands,content.data(),content.size());
        return;
    }
    Edges edges(previous,content);
    bool use_edges=edges.cost<cost;
    if(use_edges)cost=edges.cost;
    BlockPlan blocks;
    bool use_blocks=block_plan(previous,content,cost,blocks);
    if(use_blocks)cost=blocks.cost;
    if(cost==no_cost)throw std::runtime_error("operand size overflow");
    record.operands.reserve(cost);
    if(use_blocks){
        for(const auto &op:blocks.operands){
            if(op.copy)append_copy(record.operands,op.start,op.count);
            else append_literal(record.operands,content.data()+op.start,op.count);
        }
    }else if(use_edges){
        if(edges.prefix)append_copy(record.operands,0,edges.prefix);
        if(edges.middle)append_literal(record.operands,content.data()+edges.prefix,edges.middle);
        if(edges.suffix)append_copy(record.operands,previous.size()-edges.suffix,edges.suffix);
    }else{
        record.base=record.index;
        if(encode_fallback&&!content.empty())append_literal(record.operands,content.data(),content.size());
    }
}
} // namespace nab
#endif
