#include <filesystem>
#include <algorithm>
#include <fstream>
#include <stdexcept>
#include <iostream>
#include <string>
#include <system_error>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;

static bool same_device(const fs::path& a, const fs::path& b) {
    struct stat x{}, y{};
    if (::stat(a.c_str(), &x) != 0 || ::stat(b.c_str(), &y) != 0)
        throw std::runtime_error("cannot identify source/destination filesystem");
    return x.st_dev == y.st_dev;
}
static void copy_tree(const fs::path& src, const fs::path& dst, dev_t rootdev) {
    fs::create_directories(dst);
    for (const auto& e : fs::directory_iterator(src)) {
        const auto from=e.path(), to=dst/e.path().filename();
        struct stat st{};
        if (::lstat(from.c_str(), &st) != 0) throw std::runtime_error("lstat failed: "+from.string());
        if (st.st_dev != rootdev) continue; // Do not traverse proc/sys/dev/run or other mounted filesystems.
        if (S_ISLNK(st.st_mode)) {
            fs::copy_symlink(from,to);
        } else if (S_ISDIR(st.st_mode)) {
            copy_tree(from,to,rootdev);
            fs::permissions(to,fs::status(from).permissions(),fs::perm_options::replace);
        } else if (S_ISREG(st.st_mode)) {
            fs::copy_file(from,to,fs::copy_options::none);
            fs::permissions(to,fs::status(from).permissions(),fs::perm_options::replace);
        } else {
            throw std::runtime_error("unsupported special file in tRE tree: "+from.string());
        }
    }
}
static bool equal_file(const fs::path& a,const fs::path& b) {
    if (fs::file_size(a)!=fs::file_size(b)) return false;
    std::ifstream x(a,std::ios::binary), y(b,std::ios::binary);
    char xb[65536],yb[65536];
    while(x && y) {
        x.read(xb,sizeof xb); y.read(yb,sizeof yb);
        auto nx=x.gcount(), ny=y.gcount();
        if(nx!=ny || !std::equal(xb,xb+nx,yb)) return false;
    }
    return x.eof() && y.eof();
}
static void verify_tree(const fs::path& src,const fs::path& dst,dev_t rootdev) {
    for(const auto& e:fs::directory_iterator(src)) {
        const auto a=e.path(), b=dst/e.path().filename();
        struct stat st{}; if(::lstat(a.c_str(),&st)!=0) throw std::runtime_error("verify lstat failed");
        if(st.st_dev!=rootdev) continue;
        if(S_ISLNK(st.st_mode)) {
            if(!fs::is_symlink(b) || fs::read_symlink(a)!=fs::read_symlink(b))
                throw std::runtime_error("symlink verification failed: "+a.string());
        } else if(S_ISDIR(st.st_mode)) {
            if(!fs::is_directory(b)) throw std::runtime_error("directory missing: "+b.string());
            verify_tree(a,b,rootdev);
        } else if(S_ISREG(st.st_mode)) {
            if(!fs::is_regular_file(b)||!equal_file(a,b))
                throw std::runtime_error("file verification failed: "+a.string());
        }
    }
}
int main(int argc,char**argv) {
    if(argc==2 && std::string(argv[1])=="--help") {
        std::cout<<"Usage: techbrute-ptemp-copy --source-root PATH --destination PATH\n"
                 <<"Copies the complete tRE filesystem tree, excluding other mounted filesystems, then verifies it.\n"
                 <<"Refuses same-filesystem destinations. It does not switch roots or transfer live processes.\n";
        return 0;
    }
    if(argc!=5 || std::string(argv[1])!="--source-root" || std::string(argv[3])!="--destination") {
        std::cerr<<"usage: techbrute-ptemp-copy --source-root PATH --destination PATH\n"; return 2;
    }
    try {
        const fs::path src=fs::canonical(argv[2]);
        const fs::path dst=fs::absolute(argv[4]).lexically_normal();
        if(!fs::is_directory(src)) throw std::runtime_error("source root is not a directory");
        if(dst==src || dst.string().compare(0,src.string().size(),src.string())==0)
            throw std::runtime_error("destination must not be inside the source tree");
        fs::create_directories(dst);
        if(!fs::is_empty(dst)) throw std::runtime_error("destination must be empty");
        if(same_device(src,dst))
            throw std::runtime_error("refusing same-filesystem /ptemp: sanitize-safe region is not independently proven");
        struct stat st{}; if(::stat(src.c_str(),&st)!=0) throw std::runtime_error("cannot stat source");
        std::cout<<"PTEMP_COPY state= COPYING source="<<src<<" destination="<<dst<<"\n";
        copy_tree(src,dst,st.st_dev);
        verify_tree(src,dst,st.st_dev);
        std::cout<<"PTEMP_COPY state= VERIFIED scope= COMPLETE_TRE_FILESYSTEM_TREE\n";
        std::cout<<"PTEMP_COPY handoff= NOT_PERFORMED requires recovery-initramfs supervisor\n";
        return 0;
    } catch(const std::exception&e) {
        std::cerr<<"PTEMP_COPY state= FAILED cause="<<e.what()<<"\n"; return 1;
    }
}
