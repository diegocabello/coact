#include "delta.hpp"
#include "cli_paths.hpp"
#include "blake3.h"
#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <map>
#include <string>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <ctime>
#include <sstream>
#include <cstdlib>
#include <cstdio>
#include <unistd.h>

// Reads in 64 KiB chunks; a stream iterator copied one byte at a time and
// dominated patch time on large inputs.
static std::vector<uint8_t> read_file(const char *path){
    int fd=open(path,O_RDONLY);if(fd<0)throw std::runtime_error("cannot open input");
    std::vector<uint8_t> data;struct stat st{};
    if(!fstat(fd,&st)&&st.st_size>0&&uintmax_t(st.st_size)<=SIZE_MAX)data.reserve(size_t(st.st_size));
    std::vector<uint8_t> buffer(size_t(1)<<16);
    for(;;){
        ssize_t n=read(fd,buffer.data(),buffer.size());
        if(n<0&&errno==EINTR)continue;
        if(n<0){close(fd);throw std::runtime_error("input read failed");}
        if(!n)break;
        data.insert(data.end(),buffer.data(),buffer.data()+n);
    }
    close(fd);return data;
}
static nab::Hash blake3(const std::vector<uint8_t> &data){
    nab::Hash out{};blake3_hasher state;
    blake3_hasher_init(&state);
    blake3_hasher_update(&state,data.data(),data.size());
    blake3_hasher_finalize(&state,out.data(),out.size());
    return out;
}
static std::string hex(const nab::Hash &hash){
    const char *digits="0123456789abcdef";std::string s;
    for(uint8_t b:hash){s+=digits[b>>4];s+=digits[b&15];}return s;
}
static bool sync_fd(int fd){
    int result;do{result=fsync(fd);}while(result<0&&errno==EINTR);
    return result==0;
}
static std::string parent_path(const std::string &path){
    auto p=path.find_last_of('/');
    return p==std::string::npos?".":p==0?"/":path.substr(0,p);
}
static void sync_parent(const std::string &path){
    int fd=open(parent_path(path).c_str(),O_RDONLY);
    if(fd<0)throw std::runtime_error("cannot open parent directory");
    bool ok=sync_fd(fd);close(fd);
    if(!ok)throw std::runtime_error("parent directory fsync failed");
}
// Rename replaces an inode. A waiter that opened the old inode must retry
// after locking, rather than reading or modifying the unlinked old file.
static int lock_path(const char *path,int flags,mode_t mode,int lock){
    for(;;){
        int fd=open(path,flags,mode);
        if(fd<0)return -1;
        int result;do{result=flock(fd,lock);}while(result<0&&errno==EINTR);
        if(result<0){close(fd);throw std::runtime_error("cannot lock archive");}
        struct stat held{},current{};
        if(fstat(fd,&held)){close(fd);throw std::runtime_error("cannot stat archive");}
        if(stat(path,&current)==0){
            if(held.st_dev==current.st_dev&&held.st_ino==current.st_ino)return fd;
        }else if(errno!=ENOENT){close(fd);throw std::runtime_error("cannot stat archive path");}
        close(fd);
    }
}
// Readers map the archive and hold a shared inode lock for the Archive's
// lifetime. Parsing hops from header to header using each header's operand
// length; a record's CRC32C and operand structure are checked only when its
// operands are first used (`operands`, `record_bytes`, `check_all`).
struct Archive {
    struct Entry {
        uint64_t index=0,base=0;int64_t timestamp=0;nab::Hash content_hash{};
        const uint8_t *header=nullptr;size_t operand_size=0,offset=0;mutable bool checked=false;
    };
    std::vector<Entry> records;
    std::map<uint64_t,size_t> versions;
    size_t last_record_offset=nab::archive_header_size,file_size=0;
    Archive()=default;
    Archive(const Archive &)=delete;
    Archive &operator=(const Archive &)=delete;
    explicit Archive(const char *path,bool recover=false){
        owned_fd=lock_path(path,O_RDONLY,0,LOCK_SH);
        if(owned_fd<0)throw std::runtime_error("cannot open archive");
        try{
            map(owned_fd);parse(mapped,file_size,recover);
        }catch(...){release();throw;}
    }
    // Maps a descriptor the caller holds an exclusive lock on. An empty file
    // is an archive with no records and no prefix yet.
    explicit Archive(int locked_fd){
        map(locked_fd);
        if(file_size)parse(mapped,file_size,false);
    }
    using ContentHasher=nab::Hash (*)(const std::vector<uint8_t> &);
    // Only migration's private normalized input uses the legacy digest policy.
    explicit Archive(std::vector<uint8_t> bytes,bool recover=false,ContentHasher hasher=blake3):hash_content(hasher){
        buffers.push_back(std::move(bytes));const auto &b=buffers.back();
        file_size=b.size();parse(b.data(),b.size(),recover);
    }
    ~Archive(){release();}
    // Unmaps and drops the reader lock; the Archive must not be used afterward.
    void release(){
        if(mapped){munmap(const_cast<uint8_t*>(mapped),file_size);mapped=nullptr;}
        if(owned_fd>=0){close(owned_fd);owned_fd=-1;}
    }
    const uint8_t *operands(size_t row)const{
        const auto &e=records[row];
        if(!e.checked){
            const uint8_t *h=e.header,*ops=h+nab::header_size;
            if(nab::record_crc(h,ops,e.operand_size)!=nab::get32(h+nab::crc_at)||!nab::valid_operands(ops,e.operand_size))
                throw std::runtime_error("bad nab header, operands, or CRC32C at "+location(e.offset));
            e.checked=true;
        }
        return e.header+nab::header_size;
    }
    void check_all()const{for(size_t i=0;i<records.size();++i)operands(i);}
    std::vector<uint8_t> record_bytes(size_t row)const{
        operands(row);const auto &e=records[row];
        return std::vector<uint8_t>(e.header,e.header+nab::header_size+e.operand_size);
    }
    uint64_t content_size(size_t row)const{
        const uint8_t *ops=operands(row);const size_t size=records[row].operand_size;uint64_t total=0;nab::Op op;
        for(size_t p=0;p<size;){
            nab::next_op(ops,size,p,op);
            if(op.count>nab::max_content_size-total)throw std::runtime_error("reconstructed size exceeds 4 GiB");
            total+=op.count;
        }
        return total;
    }
    std::vector<size_t> chain(uint64_t target)const{
        std::vector<size_t> out;
        for(;;){
            auto it=versions.find(target);
            if(it==versions.end())throw std::runtime_error("missing delta dependency at version "+std::to_string(target));
            const auto &r=records[it->second];out.push_back(it->second);
            if(r.base==r.index)break;
            if(r.base>r.index||r.index-r.base>255)throw std::runtime_error("invalid base distance");
            if(out.size()>255)throw std::runtime_error("delta chain depth exceeds 255");
            target=r.base;
        }
        std::reverse(out.begin(),out.end());
        return out;
    }
    // Adapted from DNAB src/rebuild.c recipe composition: each version is a list
    // of ranges into stored literal operands; COPY slices the previous recipe,
    // trimming its two boundary pieces and bulk-copying the whole pieces between
    // them, since per-piece appends dominated rebuilds of deep chains.
    // Only the final bytes are materialized and checked against their BLAKE3.
    // Raw literals stay in the mapped file; each ZADD literal is decompressed
    // once per Archive and shared by later rebuilds, such as several candidate
    // bases that descend from the same snapshot.
    std::vector<uint8_t> rebuild(uint64_t target)const{
        struct Piece {const uint8_t *data;size_t size;};
        std::vector<Piece> current,next;std::vector<size_t> ends;size_t current_size=0;
        auto push=[&](const uint8_t *data,size_t size){
            if(!size)return;
            if(!next.empty()&&next.back().data+next.back().size==data)next.back().size+=size;
            else next.push_back({data,size});
        };
        const auto links=chain(target);
        for(size_t row:links){
            const uint8_t *ops=operands(row);const size_t size=records[row].operand_size;
            next.clear();size_t next_size=0;nab::Op op;
            for(size_t p=0;p<size;){
                nab::next_op(ops,size,p,op);
                uint64_t start=op.start;
                if(op.count>nab::max_content_size-next_size)throw std::runtime_error("reconstructed size exceeds 4 GiB");
                size_t n=size_t(op.count);
                if(op.kind==nab::add_op)push(op.data,n);
                else if(op.kind==nab::zadd_op){
                    auto cached=inflated.find(op.data);
                    if(cached==inflated.end()){
                        // Decompress before caching, so a failed frame is never cached.
                        std::vector<uint8_t> bytes(n);nab::inflate(op,bytes.data());
                        cached=inflated.emplace(op.data,std::move(bytes)).first;
                    }
                    push(cached->second.data(),n);
                }else{
                    if(start>current_size||n>current_size-size_t(start))throw std::runtime_error("COPY exceeds previous content");
                    if(n){
                        const size_t at=size_t(start),stop=at+n;
                        const size_t first=size_t(std::upper_bound(ends.begin(),ends.end(),at)-ends.begin());
                        const size_t last=size_t(std::upper_bound(ends.begin()+std::ptrdiff_t(first),ends.end(),stop-1)-ends.begin());
                        const size_t first_start=ends[first]-current[first].size;
                        if(first==last)push(current[first].data+(at-first_start),n);
                        else{
                            push(current[first].data+(at-first_start),ends[first]-at);
                            next.insert(next.end(),current.begin()+std::ptrdiff_t(first+1),current.begin()+std::ptrdiff_t(last));
                            push(current[last].data,stop-(ends[last]-current[last].size));
                        }
                        // Repeated COPYs can multiply ranges faster than bytes; past
                        // this many, materializing each version costs less memory.
                        if(next.size()>rebuild_piece_limit){
                            auto result=reconstruct({links.back()},false);
                            if(!result[0].error.empty())throw std::runtime_error(result[0].error);
                            return std::move(result[0].content);
                        }
                    }
                }
                next_size+=n;
            }
            current.swap(next);current_size=next_size;
            ends.resize(current.size());size_t end=0;
            for(size_t i=0;i<current.size();++i){end+=current[i].size;ends[i]=end;}
        }
        std::vector<uint8_t> data;data.reserve(current_size);
        for(const auto &piece:current)data.insert(data.end(),piece.data,piece.data+piece.size);
        const auto &last=records[links.back()];
        check_content(data,last);
        return data;
    }
    std::vector<unsigned> depths()const{
        std::vector<unsigned> depth;depth.reserve(records.size());
        uint64_t last=0;bool first=true;
        for(const auto &r:records){
            if(!first&&r.index<=last)throw std::runtime_error("version indices must increase");
            unsigned d=0;
            if(r.base!=r.index){
                auto base=versions.find(r.base);
                if(r.base>r.index||r.index-r.base>255||base==versions.end()||base->second>=depth.size())
                    throw std::runtime_error("missing delta dependency or invalid base distance");
                d=depth[base->second]+1;
                if(d>255)throw std::runtime_error("delta chain depth exceeds 255");
            }
            depth.push_back(d);last=r.index;first=false;
        }
        return depth;
    }
    // Stored operand bytes a rebuild replays: each row plus its whole base
    // chain back to the snapshot. Requires the graph that `depths` validated.
    std::vector<uint64_t> spans()const{
        std::vector<uint64_t> span;span.reserve(records.size());
        for(const auto &r:records){
            uint64_t s=r.operand_size;
            if(r.base!=r.index){
                uint64_t below=span[versions.at(r.base)];
                s=below>UINT64_MAX-s?UINT64_MAX:s+below;
            }
            span.push_back(s);
        }
        return span;
    }
    struct Reconstruction {std::vector<uint8_t> content;std::string error;};
    // One pass in record order over the targets' ancestors (or every row with
    // `verify_all`); each version is cached only until its last visited
    // dependent. With `verify_all`, every stored content digest is checked and
    // the first failure throws. Otherwise only targets are hashed, and a failure
    // is recorded for every target that depends on it. Requires a valid graph.
    // Migration also requests BLAKE3 hashes of the authenticated legacy content.
    std::vector<Reconstruction> reconstruct(const std::vector<size_t> &targets,bool verify_all,std::vector<nab::Hash> *blake3_hashes=nullptr)const{
        if(blake3_hashes)blake3_hashes->resize(records.size());
        const size_t n=records.size();
        std::vector<size_t> base(n,SIZE_MAX),last_use(n,0);
        std::vector<char> needed(n,verify_all),target(n,0);
        for(size_t t:targets){
            target[t]=1;
            for(size_t r=t;!needed[r];){
                needed[r]=1;
                if(records[r].base==records[r].index)break;
                r=versions.at(records[r].base);
            }
        }
        for(size_t i=0;i<n;++i)if(needed[i]&&records[i].base!=records[i].index){
            base[i]=versions.at(records[i].base);last_use[base[i]]=i;
        }
        std::vector<std::vector<uint8_t>> live(n);std::vector<std::string> error(n);
        std::vector<Reconstruction> out(targets.size());
        const std::vector<uint8_t> empty;
        for(size_t i=0;i<n;++i){
            if(!needed[i])continue;
            std::vector<uint8_t> data;
            if(base[i]!=SIZE_MAX&&!error[base[i]].empty())error[i]=error[base[i]];
            else try{
                data=nab::apply(base[i]==SIZE_MAX?empty:live[base[i]],operands(i),records[i].operand_size);
                if(verify_all||target[i])check_content(data,records[i]);
                // Migration hashes each authenticated version while it is live;
                // no repeated ancestor reconstruction or retained content copies.
                if(blake3_hashes)(*blake3_hashes)[i]=blake3(data);
            }catch(const std::runtime_error &e){if(verify_all)throw;error[i]=e.what();}
            if(base[i]!=SIZE_MAX&&last_use[base[i]]==i)std::vector<uint8_t>().swap(live[base[i]]);
            if(target[i])for(size_t k=0;k<targets.size();++k)if(targets[k]==i)out[k]={data,error[i]};
            if(last_use[i]>i&&error[i].empty())live[i]=std::move(data);
        }
        return out;
    }
    void validate()const{depths();reconstruct({},true);}
private:
    static constexpr size_t rebuild_piece_limit=size_t(1)<<22;
    ContentHasher hash_content=blake3;
    static std::string location(size_t offset){return "byte "+std::to_string(offset);}
    void check_content(const std::vector<uint8_t> &data,const Entry &record)const{
        if(hash_content(data)!=record.content_hash)
            throw std::runtime_error(std::string("content ")+(hash_content==blake3?"BLAKE3":"SHA-256")+
                                     " mismatch at version "+std::to_string(record.index));
    }
    std::vector<std::vector<uint8_t>> buffers;
    // Decompressed ZADD literals keyed by their frame's address in the archive.
    mutable std::map<const uint8_t*,std::vector<uint8_t>> inflated;
    const uint8_t *mapped=nullptr;int owned_fd=-1;
    void map(int fd){
        struct stat st{};
        if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size<0||uintmax_t(st.st_size)>SIZE_MAX)
            throw std::runtime_error("invalid archive file");
        file_size=size_t(st.st_size);
        if(!file_size)return;
        void *p=mmap(nullptr,file_size,PROT_READ,MAP_SHARED,fd,0);
        if(p==MAP_FAILED)throw std::runtime_error("archive read failed");
        mapped=static_cast<const uint8_t*>(p);
    }
    void add(const uint8_t *h,size_t offset,size_t operand_size,bool checked){
        Entry e;e.index=nab::get64(h+nab::index_at);e.base=e.index-h[nab::distance_at];
        e.timestamp=nab::get_i64(h+nab::time_at);
        std::memcpy(e.content_hash.data(),h+nab::hash_at,32);
        e.header=h;e.operand_size=operand_size;e.offset=offset;e.checked=checked;
        if(!versions.emplace(e.index,records.size()).second)throw std::runtime_error("duplicate version index");
        last_record_offset=offset;records.push_back(e);
    }
    void parse(const uint8_t *data,size_t size,bool recover){
        size_t p=0;
        auto starts=[&](const char *bytes,size_t n){return size>=n&&!std::memcmp(data,bytes,n);};
        const size_t lexi=nab::archive_header_size_lexi;
        if(starts(nab::magic_20755,8)||starts(nab::magic_20756,4)||starts(nab::magic_20757,4)||
           starts(nab::archive_magic_20755,nab::archive_header_size_20755)||
           starts(nab::archive_magic_20756,lexi)||starts(nab::archive_magic_20757,lexi))
            throw std::runtime_error("old layout, run nab migrate");
        // 20760 has no migration; it is simply not readable.
        if(starts(nab::magic_20760,4)||starts(nab::archive_magic_20760,lexi))
            throw std::runtime_error("unsupported old layout 20760");
        if(!recover){
            if(size<nab::archive_header_size||std::memcmp(data,nab::archive_magic,nab::archive_header_size))
                throw std::runtime_error("bad nab archive prefix");
            p=nab::archive_header_size;
        }
        while(p<size){
            const uint8_t *h=data+p;const size_t left=size-p;
            if(recover){
                nab::Record r;size_t n=0;
                if(!nab::decode(h,left,r,n)){++p;continue;}
                if(versions.count(r.index))std::cerr<<"nab: skipped duplicate version index "<<r.index<<" at byte "<<p<<"\n";
                else add(h,p,n-nab::header_size,true);
                p+=n;continue;
            }
            bool valid=left>=nab::header_size&&!std::memcmp(h,nab::magic,4)&&
                       h[nab::distance_at]<=nab::get64(h+nab::index_at)&&
                       nab::get56(h+nab::length_at)<=left-nab::header_size;
            if(!valid)throw std::runtime_error("bad nab header, operands, or CRC32C at "+location(p));
            // Strict readers require increasing indices, so a base, when present,
            // always precedes its dependents. A missing base is left to the
            // commands that need it: recovered archives may have lost one.
            // Timestamps may repeat but never go backwards.
            if(!records.empty()){
                if(nab::get64(h+nab::index_at)<=records.back().index)
                    throw std::runtime_error("version indices must increase at "+location(p));
                if(nab::get_i64(h+nab::time_at)<records.back().timestamp)
                    throw std::runtime_error("version timestamps must not decrease at "+location(p));
            }
            const size_t n=size_t(nab::get56(h+nab::length_at));
            add(h,p,n,false);p+=nab::header_size+n;
        }
    }
};
// Keep incomplete output private; publish only after all bytes are durable.
struct AtomicOutput {
    static constexpr size_t buffer_size=size_t(1)<<20;
    std::string target;
    std::vector<char> temporary;
    std::vector<uint8_t> buffer;
    int fd=-1;
    explicit AtomicOutput(const std::string &path):target(path){
        buffer.reserve(buffer_size);
        std::string name=parent_path(target)+"/.nab-tmp-XXXXXX";
        temporary.assign(name.begin(),name.end());temporary.push_back('\0');
        fd=mkstemp(temporary.data());
        if(fd<0)throw std::runtime_error("cannot create temporary archive");
        int result;do{result=flock(fd,LOCK_EX);}while(result<0&&errno==EINTR);
        if(result<0){close(fd);unlink(temporary.data());throw std::runtime_error("cannot lock temporary archive");}
    }
    AtomicOutput(const AtomicOutput &)=delete;
    AtomicOutput &operator=(const AtomicOutput &)=delete;
    ~AtomicOutput(){if(fd>=0)close(fd);if(!temporary.empty())unlink(temporary.data());}
    void flush(){
        for(size_t at=0;at<buffer.size();){
            ssize_t n=write(fd,buffer.data()+at,buffer.size()-at);
            if(n<0&&errno==EINTR)continue;
            if(n<=0)throw std::runtime_error("temporary archive write failed");
            at+=size_t(n);
        }
        buffer.clear();
    }
    void bytes(const uint8_t *data,size_t size){
        while(size){
            size_t n=std::min(size,buffer_size-buffer.size());
            buffer.insert(buffer.end(),data,data+n);data+=n;size-=n;
            if(buffer.size()==buffer_size)flush();
        }
    }
    void record(const Archive &input,size_t row){auto raw=input.record_bytes(row);bytes(raw.data(),raw.size());}
    // Gives the temporary file the replaced file's owner; before `finish`, whose
    // fchmod then restores mode bits that a chown may clear.
    void owner(uid_t uid,gid_t gid){
        struct stat st{};
        if(fstat(fd,&st))throw std::runtime_error("cannot stat temporary archive");
        if((st.st_uid!=uid||st.st_gid!=gid)&&fchown(fd,uid,gid))
            throw std::runtime_error("cannot preserve archive owner");
    }
    void finish(bool replace,mode_t mode){
        flush();
        if(fchmod(fd,mode))throw std::runtime_error("cannot set archive permissions");
        if(!sync_fd(fd))throw std::runtime_error("temporary archive fsync failed");
        if(replace){
            if(rename(temporary.data(),target.c_str()))throw std::runtime_error("archive rename failed");
        }else{
#ifdef __APPLE__
            if(renamex_np(temporary.data(),target.c_str(),RENAME_EXCL))
                throw std::runtime_error("cannot publish output (destination must not already exist)");
#else
            // A hard link publishes the complete inode atomically without
            // replacing a concurrent creator, including a dangling symlink.
            if(link(temporary.data(),target.c_str()))
                throw std::runtime_error("cannot publish output (destination must not already exist)");
            if(unlink(temporary.data()))throw std::runtime_error("cannot remove temporary archive name");
#endif
        }
        temporary.clear();
        sync_parent(target);
    }
    void finish(){
        // Match open(..., 0644), honoring the process's umask.
        mode_t mask=umask(0);umask(mask);
        finish(false,0644&~mask);
    }
};
static uint64_t index_arg(const char *text){
    std::string s(text);if(s.empty()||s.find_first_not_of("0123456789")!=std::string::npos)throw std::runtime_error("invalid version index");
    try{size_t end=0;uint64_t n=std::stoull(s,&end);if(end!=s.size())throw std::runtime_error("invalid version index");return n;}
    catch(const std::out_of_range &){throw std::runtime_error("invalid version index");}
}
#include "diff.hpp"
struct LockedArchive {
    int fd=-1;off_t original_size=0;
    explicit LockedArchive(const char *path,bool create=true){
        fd=lock_path(path,O_RDWR|(create?O_CREAT:0),0644,LOCK_EX);
        if(fd<0)throw std::runtime_error("cannot open archive for mutation");
        struct stat st{};
        if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size<0){close(fd);fd=-1;throw std::runtime_error("invalid archive file");}
        original_size=st.st_size;
        // Only a file this call may have just created needs its directory entry
        // made durable; an existing archive's entry already is.
        try{
            if(create&&!original_size){
                char *resolved=realpath(path,nullptr);
                if(!resolved)throw std::runtime_error("cannot resolve archive path");
                std::string target(resolved);free(resolved);sync_parent(target);
            }
        }catch(...){close(fd);fd=-1;throw;}
    }
    LockedArchive(const LockedArchive &)=delete;
    LockedArchive &operator=(const LockedArchive &)=delete;
    ~LockedArchive(){if(fd>=0)close(fd);}
    void append(const std::vector<uint8_t> &bytes){
        if(uintmax_t(bytes.size())>uintmax_t(std::numeric_limits<off_t>::max()-original_size))
            throw std::runtime_error("archive size overflow");
        try{
            for(size_t p=0;p<bytes.size();){
                ssize_t n=pwrite(fd,bytes.data()+p,std::min(bytes.size()-p,size_t(1)<<20),original_size+off_t(p));
                if(n<0&&errno==EINTR)continue;
                if(n<=0)throw std::runtime_error("archive append failed");
                p+=size_t(n);
            }
            if(!sync_fd(fd))throw std::runtime_error("archive fsync failed");
        }catch(...){
            int result;do{result=ftruncate(fd,original_size);}while(result<0&&errno==EINTR);
            if(result<0||!sync_fd(fd))throw std::runtime_error("archive append failed and rollback could not be synced");
            throw;
        }
    }
    void replace_tail(const std::string &path,size_t offset,const std::vector<uint8_t> &replacement){
        if(uintmax_t(replacement.size())>uintmax_t(std::numeric_limits<off_t>::max())-offset)
            throw std::runtime_error("archive size overflow");
        // Resolve symlinks so the target, not the symlink, is atomically replaced.
        char *resolved=realpath(path.c_str(),nullptr);
        if(!resolved)throw std::runtime_error("cannot resolve archive path");
        std::string target(resolved);free(resolved);
        struct stat st{};
        if(fstat(fd,&st))throw std::runtime_error("cannot read archive permissions");
        AtomicOutput out(target);
        std::vector<uint8_t> buffer(AtomicOutput::buffer_size);
        for(size_t at=0;at<offset;){
            size_t want=std::min(buffer.size(),offset-at);
            ssize_t n=pread(fd,buffer.data(),want,off_t(at));
            if(n<0&&errno==EINTR)continue;
            if(n<=0)throw std::runtime_error("archive read failed");
            out.bytes(buffer.data(),size_t(n));at+=size_t(n);
        }
        out.bytes(replacement.data(),replacement.size());
        out.owner(st.st_uid,st.st_gid);
        out.finish(true,st.st_mode&07777);
    }
};
// New versions must stay within what readers will reconstruct.
static std::vector<uint8_t> read_content(const char *path){
    auto content=read_file(path);
    if(content.size()>nab::max_content_size)throw std::runtime_error("content exceeds 4 GiB");
    return content;
}
static int64_t timestamp_arg(const std::string &s){
    size_t start=!s.empty()&&(s[0]=='-'||s[0]=='+')?1:0;
    if(start==s.size()||s.find_first_not_of("0123456789",start)!=std::string::npos)
        throw std::runtime_error("invalid timestamp");
    try{size_t end=0;auto n=std::stoll(s,&end);if(end!=s.size())throw std::runtime_error("invalid timestamp");return int64_t(n);}
    catch(const std::out_of_range &){throw std::runtime_error("invalid timestamp");}
}
static int64_t current_timestamp(){
    std::time_t now=std::time(nullptr);
    if(now==std::time_t(-1))throw std::runtime_error("cannot read current time");
    return int64_t(now);
}
struct MutationArgs {std::string path;int64_t timestamp;bool force=false,overwrite=false,explicit_time=false,verbose=false;};
// Patch is silent on success; --verbose prints one line: what happened and the index.
static void report(const MutationArgs &args,const char *outcome,uint64_t index){
    if(args.verbose)std::cout<<outcome<<' '<<index<<'\n';
}
// Timestamps never go backwards: a new record's time must be at or after the
// record it follows. `previous` is null when there is no earlier record.
static void check_timestamp(const MutationArgs &args,const int64_t *previous){
    if(!previous||args.timestamp>=*previous)return;
    throw std::runtime_error((args.explicit_time?"--timestamp ":"the clock (")+std::to_string(args.timestamp)+
                             (args.explicit_time?"":")")+" is before the previous version's timestamp "+
                             std::to_string(*previous)+(args.explicit_time?"":"; pass --timestamp"));
}
static MutationArgs mutation_args(int argc,char **argv){
    if(argc<3)throw std::runtime_error("patch requires CONTENT [ARCHIVE] [--timestamp SECONDS] "
                                       "[--force-unadulterated-patch | --overwrite-last] [--verbose]");
    MutationArgs out{nab::cli::default_archive_path(argv[2]),current_timestamp()};
    bool path_set=false,time_set=false;
    for(int i=3;i<argc;++i){
        if(std::string(argv[i])=="--timestamp"){
            if(time_set||i+1>=argc)throw std::runtime_error("invalid timestamp option");
            out.timestamp=timestamp_arg(argv[++i]);time_set=out.explicit_time=true;
        }else if(std::string(argv[i])=="--force-unadulterated-patch"){
            if(out.force)throw std::runtime_error("invalid mutation arguments");
            out.force=true;
        }else if(std::string(argv[i])=="--overwrite-last"){
            if(out.overwrite)throw std::runtime_error("invalid mutation arguments");
            out.overwrite=true;
        }else if(std::string(argv[i])=="--verbose"){
            if(out.verbose)throw std::runtime_error("invalid mutation arguments");
            out.verbose=true;
        }else{
            if(path_set||std::string(argv[i]).compare(0,2,"--")==0)throw std::runtime_error("invalid mutation arguments");
            out.path=argv[i];path_set=true;
        }
    }
    // Replacing the last version never appends, so forcing an append is meaningless.
    if(out.force&&out.overwrite)
        throw std::runtime_error("--force-unadulterated-patch and --overwrite-last cannot be combined");
    return out;
}
// Mercurial's revlog rule: rebuild cost is the bytes replayed, not the number of
// hops. A delta is usable only while its chain's stored operand bytes, from the
// snapshot through the new delta, stay within this multiple of the new
// content's size, or the floor, whichever is larger; otherwise another base or
// a fresh snapshot is chosen. The floor keeps small files from re-snapshotting
// over a few KiB of deltas that replay in microseconds. Depth is bounded
// separately by the reader's format limit of 255.
constexpr uint64_t chain_span_factor=2;
constexpr uint64_t chain_span_floor=uint64_t(64)<<10;
// A fitting delta at most this fraction of the content is accepted without
// compressing the full snapshot to compare against it.
constexpr size_t snapshot_check_fraction=8;
// Ranks bases among the first `eligible` rows: identical content, then closest
// reconstructed size, then shallower and nearer. Returns at most the window.
// `depths` is `input.depths()`, computed once per mutation.
static std::vector<size_t> candidate_rows(const Archive &input,const std::vector<unsigned> &depths,size_t eligible,
                                          uint64_t index,const nab::Hash &hash,uint64_t wanted){
    struct Candidate {size_t row;bool identical;uint64_t size_difference;};
    std::vector<Candidate> candidates;
    for(size_t i=eligible;i>0;){
        --i;const auto &r=input.records[i];if(index-r.index>255)break;
        if(depths[i]>=255)continue;
        uint64_t size=input.content_size(i);
        candidates.push_back({i,r.content_hash==hash,size>wanted?size-wanted:wanted-size});
    }
    std::sort(candidates.begin(),candidates.end(),[&](const Candidate &a,const Candidate &b){
        if(a.identical!=b.identical)return a.identical;
        if(a.size_difference!=b.size_difference)return a.size_difference<b.size_difference;
        if(depths[a.row]!=depths[b.row])return depths[a.row]<depths[b.row];
        return input.records[a.row].index>input.records[b.row].index;
    });
    constexpr size_t similarity_window=3;
    std::vector<size_t> rows;
    for(size_t c=0;c<std::min(similarity_window,candidates.size());++c)rows.push_back(candidates[c].row);
    if(eligible&&index>input.records[eligible-1].index&&index-input.records[eligible-1].index<=255&&
       depths[eligible-1]<255&&std::find(rows.begin(),rows.end(),eligible-1)==rows.end())
        rows.push_back(eligible-1);
    return rows;
}
// Each candidate in `rows` is rebuilt by recipe composition, which materializes
// only the candidate itself rather than every ancestor, and checks its BLAKE3.
// It is diffed and released before the next is rebuilt, so peak memory holds one
// base rather than every candidate. A candidate that fails is reported and never
// becomes a base; other versions are left to `verify`.
static nab::Record select_record(const Archive &input,const std::vector<unsigned> &depths,uint64_t index,
                                 const std::vector<uint8_t> &content,const nab::Hash &hash,
                                 const std::vector<size_t> &rows){
    nab::Record record;record.index=record.base=index;record.content_hash=hash;
    const auto spans=input.spans();
    const uint64_t span_limit=std::max(chain_span_floor,
        content.size()>UINT64_MAX/chain_span_factor?UINT64_MAX:content.size()*chain_span_factor);
    auto better_base=[&](size_t a,size_t b){
        if(depths[a]!=depths[b])return depths[a]<depths[b];
        return input.records[a].index>input.records[b].index;
    };
    // The matcher falls back to the full literal when no delta is cheaper; keep
    // that encoding rather than compressing the content a second time.
    std::vector<uint8_t> full;bool have_full=false;
    size_t selected=SIZE_MAX;
    for(size_t row:rows){
        const auto &base=input.records[row];
        std::vector<uint8_t> previous;
        try{previous=input.rebuild(base.index);}
        catch(const std::runtime_error &e){
            std::cerr<<"nab: skipped base version "<<base.index<<": "<<e.what()<<"\n";
            continue;
        }
        nab::Record delta;delta.index=record.index;delta.base=base.index;
        nab::content_operands(delta,previous,content,false,!have_full);
        std::vector<uint8_t>().swap(previous);
        if(delta.base==delta.index){
            if(!have_full){full=std::move(delta.operands);have_full=true;}
            continue;
        }
        if(spans[row]>span_limit||delta.operands.size()>span_limit-spans[row])continue;
        if(selected==SIZE_MAX||delta.operands.size()<record.operands.size()||
           (delta.operands.size()==record.operands.size()&&better_base(row,selected))){
            record.base=base.index;record.operands=std::move(delta.operands);selected=row;
        }
    }
    // Compressing the snapshot dominates patch time, so a delta that fits the
    // budget and is small next to the content is taken without that check.
    if(selected!=SIZE_MAX&&record.operands.size()<=content.size()/snapshot_check_fraction)return record;
    if(!have_full){nab::Record snapshot;snapshot.index=index;nab::content_operands(snapshot,{},content,true);full=std::move(snapshot.operands);}
    // A tie with the full literal retains the snapshot.
    if(selected==SIZE_MAX||full.size()<=record.operands.size()){record.base=index;record.operands=std::move(full);}
    return record;
}
// `patch --overwrite-last` replaces the final record in place, keeping its index.
static void overwrite_last(const MutationArgs &args,const char *content_path){
    auto content=read_content(content_path);LockedArchive output(args.path.c_str(),false);
    Archive input(output.fd);input.check_all();const auto depths=input.depths();
    if(input.records.empty())throw std::runtime_error("cannot overwrite an empty archive");
    const auto hash=blake3(content);
    uint64_t index=input.records.back().index;
    // Identical content is a no-op.
    if(input.records.back().content_hash==hash){report(args,"unchanged",index);return;}
    // The replacement follows the second-to-last record, not the one it replaces.
    const size_t kept=input.records.size()-1;
    check_timestamp(args,kept?&input.records[kept-1].timestamp:nullptr);
    auto rows=candidate_rows(input,depths,kept,index,hash,content.size());
    size_t offset=input.last_record_offset;
    // Bases precede their dependents, so no candidate's chain uses the last record.
    input.records.pop_back();input.versions.erase(index);
    auto record=select_record(input,depths,index,content,hash,rows);record.timestamp=args.timestamp;auto encoded=nab::encode(record);
    output.replace_tail(args.path,offset,encoded);
    report(args,"overwrote",index);
}
// Mutators CRC-check every record and validate the whole base graph, but only
// reconstruct the candidate bases a new record may depend on.
// --force-unadulterated-patch appends a new version even when the content equals
// the latest one; base selection then prefers that identical version, so the
// record is a near-empty delta. Success prints nothing unless --verbose;
// failures go to stderr.
static void patch_command(int argc,char **argv){
    auto args=mutation_args(argc,argv);
    if(args.overwrite){overwrite_last(args,argv[2]);return;}
    auto content=read_content(argv[2]);LockedArchive output(args.path.c_str());
    const bool initialize=output.original_size==0;
    Archive input(output.fd);input.check_all();const auto depths=input.depths();const auto hash=blake3(content);
    const bool empty=input.records.empty();
    // Identical content is a no-op.
    if(!empty&&!args.force&&input.records.back().content_hash==hash){
        report(args,"unchanged",input.records.back().index);return;
    }
    if(!empty&&input.records.back().index==UINT64_MAX)throw std::runtime_error("version index overflow");
    check_timestamp(args,empty?nullptr:&input.records.back().timestamp);
    const uint64_t index=empty?0:input.records.back().index+1;
    std::vector<size_t> rows;
    if(!empty)rows=candidate_rows(input,depths,input.records.size(),index,hash,content.size());
    auto record=select_record(input,depths,index,content,hash,rows);record.timestamp=args.timestamp;auto encoded=nab::encode(record);
    if(initialize)encoded.insert(encoded.begin(),nab::archive_magic,nab::archive_magic+nab::archive_header_size);
    output.append(encoded);
    report(args,"appended",index);
}
#ifdef NAB_MIGRATE
// `nab migrate`, for legacy SHA-256 archives: off by default (make NAB_MIGRATE=1).
#include "migrate.inc"
#endif
// Byte-identical archives need the same zstd and level, so report the library
// actually linked; a shared system zstd can differ from the build headers.
static void version_command(){
    std::cout<<"nab layout "<<nab::get32(reinterpret_cast<const uint8_t*>(nab::magic))
             <<", zstd "<<ZSTD_versionString()<<" level "<<nab::compress_level;
    if(ZSTD_versionNumber()!=ZSTD_VERSION_NUMBER)std::cout<<" (built with zstd "<<ZSTD_VERSION_STRING<<" headers)";
    std::cout<<"\n";
}
static int run(int argc,char **argv){
    if(argc==2&&std::string(argv[1])=="--version"){version_command();return 0;}
    if(argc<3){std::cerr<<"nab: fixed-record CRC32C container\n"
        "  nab log ARCHIVE [--json]\n  nab verify ARCHIVE\n  nab rebuild ARCHIVE [VERSION]\n"
        "  nab patch CONTENT [ARCHIVE] [--timestamp SECONDS] [--force-unadulterated-patch | --overwrite-last] [--verbose]\n"
        "  nab diff ARCHIVE [VERSION [VERSION]]\n"
        "  nab recover DAMAGED OUTPUT\n"
#ifdef NAB_MIGRATE
        "  nab migrate IN OUT [--timestamps FILE]\n"
#endif
        "  nab --version\n";return 1;}
    std::string cmd=argv[1];
    if(cmd=="patch"){patch_command(argc,argv);return 0;}
#ifdef NAB_MIGRATE
    if(cmd=="migrate"){migrate_command(argc,argv);return 0;}
#endif
    if(cmd=="recover"){
        if(argc!=4)throw std::runtime_error("recover requires input and output");
        Archive input(argv[2],true);AtomicOutput out(argv[3]);
        out.bytes(reinterpret_cast<const uint8_t*>(nab::archive_magic),nab::archive_header_size);
        // Readers require increasing indices and non-decreasing timestamps:
        // salvaged records are written by index, and one whose timestamp is
        // before the last kept record's is reported and skipped.
        std::vector<size_t> order(input.records.size());
        for(size_t r=0;r<order.size();++r)order[r]=r;
        std::sort(order.begin(),order.end(),[&](size_t a,size_t b){return input.records[a].index<input.records[b].index;});
        size_t kept=0;const int64_t *last_time=nullptr;
        for(size_t r:order){
            const auto &e=input.records[r];
            if(last_time&&e.timestamp<*last_time){
                std::cerr<<"nab: skipped version index "<<e.index<<" at byte "<<e.offset<<": timestamp "<<e.timestamp
                         <<" is before the previous kept version's "<<*last_time<<"\n";
                continue;
            }
            out.record(input,r);last_time=&e.timestamp;++kept;
        }
        out.finish();
        std::cout<<"{\"records\":"<<kept<<"}\n";return 0;
    }
    bool log_json=cmd=="log"&&argc==4&&std::string(argv[3])=="--json";
    if(!((cmd=="log"&&(argc==3||log_json))||(cmd=="verify"&&argc==3)||
         (cmd=="rebuild"&&(argc==3||argc==4))||
         (cmd=="diff"&&argc>=3&&argc<=5)))
        throw std::runtime_error("invalid command or arguments");
    if(cmd=="rebuild"&&argc==4)index_arg(argv[3]);
    if(cmd=="diff")for(int i=3;i<argc;++i)index_arg(argv[i]);
    Archive input(argv[2]);
    if(cmd=="diff")return diff_command(input,argc,argv);
    if(cmd=="log"){
        if(!log_json)std::cout<<"INDEX\tBLAKE3\tBASE\tBASE_DISTANCE\tTIMESTAMP\tOPERAND_BYTES\n";
        for(const auto &r:input.records){
            if(!log_json){
                std::cout<<r.index<<'\t'<<hex(r.content_hash)<<'\t'<<r.base<<'\t'
                    <<(r.index-r.base)<<'\t'<<r.timestamp<<'\t'<<r.operand_size<<'\n';
                continue;
            }
            std::cout<<"{\"index\":"<<r.index<<",\"base\":"<<r.base
                <<",\"base_distance\":"<<(r.index-r.base)<<",\"timestamp\":"<<r.timestamp
                <<",\"blake3\":\""<<hex(r.content_hash)<<"\",\"operand_bytes\":"<<r.operand_size<<"}\n";
        }
    }else if(cmd=="verify"&&argc==3){
        input.validate();
        std::cout<<"{\"records\":"<<input.records.size()<<",\"crc32c\":true,\"content_blake3\":true}\n";
    }else if(cmd=="rebuild"&&(argc==3||argc==4)){
        if(input.records.empty())throw std::runtime_error("empty archive");uint64_t target=argc==4?index_arg(argv[3]):input.records.back().index;
        auto data=input.rebuild(target);std::cout.write((const char*)data.data(),std::streamsize(data.size()));
    }else throw std::runtime_error("invalid command or arguments");
    return 0;
}
int main(int argc,char **argv){try{
    const int status=run(argc,argv);
    // Buffered stdout otherwise reaches the descriptor only at exit, where a
    // full disk or closed pipe would be ignored after reporting success.
    std::cout.flush();
    if(!std::cout||std::fflush(stdout)!=0)throw std::runtime_error("stdout write failed");
    return status;
}catch(const std::exception &e){std::cerr<<"nab: "<<e.what()<<"\n";return 1;}}
