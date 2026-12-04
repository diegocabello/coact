// `nab migrate IN OUT [--timestamps FILE]`: converts a legacy SHA-256 archive
// (layouts 20755, 20756 and 20757) to the current BLAKE3 layout. Built only
// with NAB_MIGRATE (`make NAB_MIGRATE=1`), the one part of nab that needs
// SHA-256, from CommonCrypto on macOS or libcrypto elsewhere. nab.cc includes
// this file after its archive and record definitions.
#ifdef __APPLE__
#include <CommonCrypto/CommonDigest.h>
#else
#include <openssl/sha.h>
#endif

// SHA-256 authenticates the legacy migration input only.
static nab::Hash legacy_sha256(const std::vector<uint8_t> &data){
    nab::Hash out{};
#ifdef __APPLE__
    CC_SHA256_CTX ctx;CC_SHA256_Init(&ctx);size_t at=0;
    while(at<data.size()){size_t n=std::min(size_t(UINT32_MAX),data.size()-at);CC_SHA256_Update(&ctx,data.data()+at,CC_LONG(n));at+=n;}
    CC_SHA256_Final(out.data(),&ctx);
#else
    SHA256(data.data(),data.size(),out.data());
#endif
    return out;
}
static std::map<uint64_t,int64_t> timestamp_file(const char *path){
    std::ifstream in(path);if(!in)throw std::runtime_error("cannot open timestamps file");
    std::map<uint64_t,int64_t> times;std::string line;
    while(std::getline(in,line)){
        std::istringstream fields(line);std::string index,time,extra;
        if(!(fields>>index>>time)||(fields>>extra))throw std::runtime_error("malformed timestamps entry");
        uint64_t n;
        int64_t t;
        try{n=index_arg(index.c_str());t=timestamp_arg(time);}
        catch(const std::exception &){throw std::runtime_error("malformed timestamps entry");}
        if(!times.emplace(n,t).second)throw std::runtime_error("duplicate timestamps index");
    }
    if(in.bad())throw std::runtime_error("timestamps file read failed");
    return times;
}
// Re-encodes the fixed-width COPY(u64 start,u64 count)/ADD(u64 count) operands
// of layouts 20755 and 20756; long literals become ZADD where that is smaller.
static bool fixed_operands(const uint8_t *ops,size_t size,std::vector<uint8_t> &out){
    for(size_t p=0;p<size;){
        unsigned kind=ops[p++];if(kind>1||size-p<(kind?8u:16u))return false;
        uint64_t start=0;if(!kind){start=nab::get64(ops+p);p+=8;}
        uint64_t n=nab::get64(ops+p);p+=8;
        if(kind){if(n>size-p)return false;nab::append_literal(out,ops+p,size_t(n));p+=size_t(n);}
        else{if(n>UINT64_MAX-start)return false;nab::append_copy(out,start,n);}
    }
    return true;
}
static void migrate_command(int argc,char **argv){
    if(argc!=4&&!(argc==6&&std::string(argv[4])=="--timestamps"))
        throw std::runtime_error("migrate requires IN OUT [--timestamps FILE]");
    auto times=argc==6?timestamp_file(argv[5]):std::map<uint64_t,int64_t>{};
    int fd=lock_path(argv[2],O_RDONLY,0,LOCK_SH);
    if(fd<0)throw std::runtime_error("cannot open archive");
    struct Input {
        int fd;const uint8_t *data=nullptr;size_t size=0;
        ~Input(){if(data)munmap(const_cast<uint8_t*>(data),size);close(fd);}
    } old{fd,nullptr,0};
    struct stat st{};
    if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size<0||uintmax_t(st.st_size)>SIZE_MAX)
        throw std::runtime_error("invalid archive file");
    old.size=size_t(st.st_size);
    if(old.size){
        void *p=mmap(nullptr,old.size,PROT_READ,MAP_SHARED,fd,0);
        if(p==MAP_FAILED)throw std::runtime_error("archive read failed");
        old.data=static_cast<const uint8_t*>(p);
    }
    const bool v20755=old.size>=nab::archive_header_size_20755&&
                      !std::memcmp(old.data,nab::archive_magic_20755,nab::archive_header_size_20755);
    const size_t lexi=nab::archive_header_size_lexi;
    const bool v20756=old.size>=lexi&&!std::memcmp(old.data,nab::archive_magic_20756,lexi);
    const bool v20757=old.size>=lexi&&!std::memcmp(old.data,nab::archive_magic_20757,lexi);
    if(!v20755&&!v20756&&!v20757)throw std::runtime_error("migrate requires a 20755, 20756, or 20757 archive");
    const std::string layout=v20755?"20755":v20756?"20756":"20757";
    if(!v20755&&argc==6)throw std::runtime_error(layout+" archives already carry timestamps");
    std::vector<uint8_t> converted(nab::archive_magic,nab::archive_magic+nab::archive_header_size);
    for(size_t p=v20755?nab::archive_header_size_20755:lexi;p<old.size;){
        const size_t left=old.size-p;const uint8_t *h=old.data+p;
        // 20755: LEXI tag, u64 index at 8, u64 length at 16, distance at 24 and
        // three zero bytes. 20756/20757: four-byte tag, u64 index at 4, u56
        // length at 12, distance at 19, signed timestamp at 20. All use SHA-256
        // at 28 and CRC32C at 60; only 20757 has varint/ZADD operands.
        bool valid=left>=nab::header_size;
        uint64_t index=0,n=0;unsigned distance=0;
        if(valid&&v20755){
            valid=!std::memcmp(h,nab::magic_20755,8)&&!h[25]&&!h[26]&&!h[27];
            index=nab::get64(h+8);n=nab::get64(h+16);distance=h[24];
        }else if(valid){
            valid=!std::memcmp(h,v20757?nab::magic_20757:nab::magic_20756,4);
            index=nab::get64(h+4);n=nab::get56(h+12);distance=h[19];
        }
        if(!valid||distance>index||n>left-nab::header_size)
            throw std::runtime_error("bad "+layout+" record at byte "+std::to_string(p));
        const uint8_t *ops=h+nab::header_size;nab::Record r;
        if(nab::crc32c_extend(nab::crc32c(h,60),ops,size_t(n))!=nab::get32(h+60)||
           (v20757?!nab::valid_operands(ops,size_t(n)):!fixed_operands(ops,size_t(n),r.operands)))
            throw std::runtime_error("bad "+layout+" operands or CRC32C at byte "+std::to_string(p));
        if(v20757)r.operands.assign(ops,ops+size_t(n));
        r.index=index;r.base=index-distance;
        if(!v20755)r.timestamp=nab::get_i64(h+20);
        else if(auto time=times.find(r.index);time!=times.end())r.timestamp=time->second;
        std::memcpy(r.content_hash.data(),h+28,32);
        auto bytes=nab::encode(r);converted.insert(converted.end(),bytes.begin(),bytes.end());
        p+=nab::header_size+size_t(n);
    }
    // Normalized records are private migration input: their legacy hashes
    // remain SHA-256 until every version is authenticated in one graph pass.
    Archive source(std::move(converted),false,legacy_sha256);
    source.depths();std::vector<nab::Hash> hashes;
    source.reconstruct({},true,&hashes);
    AtomicOutput out(argv[3]);
    out.bytes(reinterpret_cast<const uint8_t*>(nab::archive_magic),nab::archive_header_size);
    for(size_t i=0;i<source.records.size();++i){
        auto bytes=source.record_bytes(i);
        std::memcpy(bytes.data()+nab::hash_at,hashes[i].data(),hashes[i].size());
        nab::put32(bytes.data()+nab::crc_at,nab::record_crc(bytes.data(),bytes.data()+nab::header_size,bytes.size()-nab::header_size));
        out.bytes(bytes.data(),bytes.size());
    }
    out.flush();
    {
        // Validate the unpublished file with the normal BLAKE3 policy before
        // making it visible. The destination must not exist (including IN).
        Archive result(out.fd);result.validate();
        if(result.records.size()!=source.records.size())throw std::runtime_error("migrated record count mismatch");
        for(size_t i=0;i<source.records.size();++i){
            const auto &a=source.records[i],&b=result.records[i];
            if(a.index!=b.index||a.base!=b.base||a.timestamp!=b.timestamp||hashes[i]!=b.content_hash)
                throw std::runtime_error("migrated record mismatch");
        }
    }
    out.finish();
    std::cout<<"{\"records\":"<<source.records.size()<<",\"content_blake3\":true}\n";
}
