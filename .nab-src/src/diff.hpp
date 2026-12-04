#pragma once

#include "cli_paths.hpp"
#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fcntl.h>
#include <iostream>
#include <stdexcept>
#include <string>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

// Included after Archive, read_file, and index_arg in the native CLI.
namespace nab::cli {

class DiffTemporaryFiles {
    std::string directory_;
    std::string left_;
    std::string right_;

    static void write_bytes(const std::string &path,const std::vector<uint8_t> &bytes){
        const int fd=open(path.c_str(),O_WRONLY|O_CREAT|O_EXCL,0600);
        if(fd<0)throw std::runtime_error("cannot create diff temporary file: "+std::string(std::strerror(errno)));
        try{
            for(size_t offset=0;offset<bytes.size();){
                const ssize_t count=write(fd,bytes.data()+offset,std::min(bytes.size()-offset,size_t(1)<<20));
                if(count<0&&errno==EINTR)continue;
                if(count<=0)throw std::runtime_error("diff temporary file write failed");
                offset+=size_t(count);
            }
        }catch(...){close(fd);throw;}
        if(close(fd)<0)throw std::runtime_error("diff temporary file close failed");
    }

public:
    DiffTemporaryFiles(const std::string &left_name,const std::string &right_name)
        :directory_((std::filesystem::temp_directory_path()/"nab-diff-XXXXXX").string()),
         left_(directory_+"/"+left_name),right_(directory_+"/"+right_name){
        if(!mkdtemp(directory_.data()))
            throw std::runtime_error("cannot create diff temporary directory: "+std::string(std::strerror(errno)));
        // All storage is allocated before mkdtemp succeeds, so construction
        // cannot throw after the directory exists.
        std::copy(directory_.begin(),directory_.end(),left_.begin());
        std::copy(directory_.begin(),directory_.end(),right_.begin());
    }
    DiffTemporaryFiles(const DiffTemporaryFiles &)=delete;
    DiffTemporaryFiles &operator=(const DiffTemporaryFiles &)=delete;
    ~DiffTemporaryFiles(){
        unlink(left_.c_str());unlink(right_.c_str());rmdir(directory_.c_str());
    }
    const char *directory()const{return directory_.c_str();}
    void left(const std::vector<uint8_t> &bytes){write_bytes(left_,bytes);}
    void right(const std::vector<uint8_t> &bytes){write_bytes(right_,bytes);}
};

} // namespace nab::cli

static int diff_command(Archive &input,int argc,char **argv){
    if(argc<3||argc>5)throw std::runtime_error("diff requires ARCHIVE [FROM_VERSION] [TO_VERSION]");
    if(input.records.empty())throw std::runtime_error("cannot diff an empty archive");
    const uint64_t from=argc>=4?index_arg(argv[3]):input.records.back().index;
    const uint64_t to=argc==5?index_arg(argv[4]):0;
    std::string left_name=argc==3?"latest-version":"version-"+std::to_string(from);
    std::string right_name=argc==5?"version-"+std::to_string(to):"working-copy";
    if(argc==5&&from==to){left_name+="-from";right_name+="-to";}
    const std::string current_path=argc<5?nab::cli::current_path_from_archive(argv[2]):std::string{};
    nab::cli::DiffTemporaryFiles temporary(left_name,right_name);
    temporary.left(input.rebuild(from));
    if(argc==5)temporary.right(input.rebuild(to));
    else temporary.right(read_file(current_path.c_str()));
    input.release();  // Do not hold the reader lock while the external diff runs.

    std::cout.flush();std::cerr.flush();
    if(std::fflush(stdout)!=0||std::fflush(stderr)!=0)
        throw std::runtime_error("cannot flush output before diff");
    // Like system(3): Ctrl-C and Ctrl-\ go to the diff and its pager, and nab
    // survives them to remove the temporary directory holding both versions.
    struct sigaction ignore{},old_int{},old_quit{};
    ignore.sa_handler=SIG_IGN;sigemptyset(&ignore.sa_mask);
    sigaction(SIGINT,&ignore,&old_int);sigaction(SIGQUIT,&ignore,&old_quit);
    struct RestoreSignals {
        const struct sigaction &interrupt,&quit;
        ~RestoreSignals(){sigaction(SIGINT,&interrupt,nullptr);sigaction(SIGQUIT,&quit,nullptr);}
    } restore{old_int,old_quit};
    const pid_t child=fork();
    if(child<0)throw std::runtime_error("cannot start diff: "+std::string(std::strerror(errno)));
    if(child==0){
        sigaction(SIGINT,&old_int,nullptr);sigaction(SIGQUIT,&old_quit,nullptr);
        if(chdir(temporary.directory())!=0){
            std::fprintf(stderr,"nab: cannot enter diff temporary directory: %s\n",std::strerror(errno));
            _exit(126);
        }
        execlp("git","git","--paginate","diff","--no-index","--",left_name.c_str(),right_name.c_str(),static_cast<char*>(nullptr));
        if(errno!=ENOENT){
            std::fprintf(stderr,"nab: failed to run git diff: %s\n",std::strerror(errno));
            _exit(126);
        }
        execlp("diff","diff","-u",left_name.c_str(),right_name.c_str(),static_cast<char*>(nullptr));
        const int error=errno;
        if(error==ENOENT)std::fprintf(stderr,"nab: neither git nor diff is available in PATH\n");
        else std::fprintf(stderr,"nab: failed to run diff: %s\n",std::strerror(error));
        _exit(error==ENOENT?127:126);
    }
    int status=0;
    while(waitpid(child,&status,0)<0){
        if(errno==EINTR)continue;
        throw std::runtime_error("failed waiting for diff: "+std::string(std::strerror(errno)));
    }
    if(WIFEXITED(status))return WEXITSTATUS(status);
    if(WIFSIGNALED(status))return 128+WTERMSIG(status);
    return 1;
}
