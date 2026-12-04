#pragma once

#include <stdexcept>
#include <string>

namespace nab::cli {

inline std::string default_archive_path(const std::string &content_path){
    const auto slash=content_path.find_last_of('/');
    const size_t base=slash==std::string::npos?0:slash+1;
    if(base==content_path.size())throw std::runtime_error("content path must have a basename");
    return content_path.substr(0,base)+"."+content_path.substr(base)+".nab";
}

inline std::string current_path_from_archive(const std::string &archive_path){
    const auto slash=archive_path.find_last_of('/');
    size_t base=slash==std::string::npos?0:slash+1;
    const size_t length=archive_path.size()-base;
    if(length<4||archive_path.compare(archive_path.size()-4,4,".nab")!=0)
        throw std::runtime_error("archive name must end in .nab to locate the current file");
    const size_t end=archive_path.size()-4;
    const size_t directory_end=base;
    if(base<end&&archive_path[base]=='.')++base;
    if(base==end)throw std::runtime_error("cannot derive current file path from archive name");
    return archive_path.substr(0,directory_end)+archive_path.substr(base,end-base);
}

} // namespace nab::cli
