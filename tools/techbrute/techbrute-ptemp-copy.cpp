#include <algorithm>
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;

static std::set<std::string> physical_disks(dev_t filesystem_device) {
    const std::string node="/dev/block/"+std::to_string(major(filesystem_device))+":"+
                           std::to_string(minor(filesystem_device));
    int pipefd[2];
    if(::pipe(pipefd)!=0) throw std::runtime_error("cannot create lsblk pipe");
    const pid_t child=::fork();
    if(child<0) { ::close(pipefd[0]); ::close(pipefd[1]); throw std::runtime_error("cannot fork lsblk"); }
    if(child==0) {
        ::dup2(pipefd[1],STDOUT_FILENO);
        ::close(pipefd[0]); ::close(pipefd[1]);
        ::execlp("lsblk","lsblk","--inverse","--noheadings","--raw","--output","TYPE,MAJ:MIN",node.c_str(),static_cast<char*>(nullptr));
        _exit(127);
    }
    ::close(pipefd[1]);
    std::string output;
    char buffer[1024];
    ssize_t n;
    while((n=::read(pipefd[0],buffer,sizeof buffer))>0) output.append(buffer,static_cast<std::size_t>(n));
    ::close(pipefd[0]);
    int status=0;
    while(::waitpid(child,&status,0)<0) { if(errno!=EINTR) throw std::runtime_error("waitpid failed for lsblk"); }
    if(!WIFEXITED(status)||WEXITSTATUS(status)!=0)
        throw std::runtime_error("cannot resolve filesystem to physical block devices; refusing copy");
    std::set<std::string> disks;
    std::istringstream lines(output);
    std::string type, id;
    while(lines>>type>>id) if(type=="disk") disks.insert(id);
    if(disks.empty())
        throw std::runtime_error("no physical disk ancestry found for filesystem; refusing copy");
    return disks;
}
static bool same_physical_device(const fs::path& a,const fs::path& b) {
    struct stat x{},y{};
    if(::stat(a.c_str(),&x)!=0||::stat(b.c_str(),&y)!=0)
        throw std::runtime_error("cannot identify source/destination filesystem");
    const auto source=physical_disks(x.st_dev);
    const auto destination=physical_disks(y.st_dev);
    for(const auto& disk:source) if(destination.count(disk))
        return true;
    return false;
}
static bool path_inside(const fs::path& child,const fs::path& parent) {
    auto c=child.begin(),p=parent.begin();
    for(;p!=parent.end();++p,++c) if(c==child.end()||*c!=*p) return false;
    return true;
}
static void copy_tree(const fs::path& src,const fs::path& dst,dev_t rootdev) {
    fs::create_directories(dst);
    for(const auto& e:fs::directory_iterator(src)) {
        const auto from=e.path(),to=dst/e.path().filename();
        struct stat st{};
        if(::lstat(from.c_str(),&st)!=0) throw std::runtime_error("lstat failed: "+from.string());
        if(st.st_dev!=rootdev) continue;
        if(S_ISLNK(st.st_mode)) {
            fs::copy_symlink(from,to);
        } else if(S_ISDIR(st.st_mode)) {
            copy_tree(from,to,rootdev);
            fs::permissions(to,fs::status(from).permissions(),fs::perm_options::replace);
        } else if(S_ISREG(st.st_mode)) {
            fs::copy_file(from,to,fs::copy_options::none);
            fs::permissions(to,fs::status(from).permissions(),fs::perm_options::replace);
        } else {
            throw std::runtime_error("unsupported special file in tRE tree: "+from.string());
        }
    }
}
static bool equal_file(const fs::path& a,const fs::path& b) {
    if(fs::file_size(a)!=fs::file_size(b)) return false;
    std::ifstream x(a,std::ios::binary),y(b,std::ios::binary);
    if(!x||!y) throw std::runtime_error("cannot open file for verification: "+a.string());
    char xb[65536],yb[65536];
    for(;;) {
        x.read(xb,sizeof xb); y.read(yb,sizeof yb);
        const auto nx=x.gcount(),ny=y.gcount();
        if(nx!=ny||!std::equal(xb,xb+nx,yb)) return false;
        if(x.eof()&&y.eof()) return true;
        if(!x||!y) return false;
    }
}
static void verify_tree(const fs::path& src,const fs::path& dst,dev_t rootdev) {
    for(const auto& e:fs::directory_iterator(src)) {
        const auto a=e.path(),b=dst/e.path().filename();
        struct stat st{};
        if(::lstat(a.c_str(),&st)!=0) throw std::runtime_error("verify lstat failed: "+a.string());
        if(st.st_dev!=rootdev) continue;
        if(S_ISLNK(st.st_mode)) {
            if(!fs::is_symlink(b)||fs::read_symlink(a)!=fs::read_symlink(b))
                throw std::runtime_error("symlink verification failed: "+a.string());
        } else if(S_ISDIR(st.st_mode)) {
            if(!fs::is_directory(b)) throw std::runtime_error("directory missing: "+b.string());
            verify_tree(a,b,rootdev);
        } else if(S_ISREG(st.st_mode)) {
            if(!fs::is_regular_file(b)||!equal_file(a,b))
                throw std::runtime_error("file verification failed: "+a.string());
        } else {
            throw std::runtime_error("unsupported special file encountered during verification: "+a.string());
        }
    }
}
int main(int argc,char**argv) {
    if(argc==2&&std::string(argv[1])=="--help") {
        std::cout<<"Usage: techbrute-ptemp-copy --source-root PATH --destination PATH\n"
                 <<"Copies and verifies a filesystem tree without crossing mount boundaries.\n"
                 <<"Requires source and destination to resolve to disjoint physical disks.\n"
                 <<"Does not create a bootable recovery root or transfer running processes.\n";
        return 0;
    }
    if(argc!=5||std::string(argv[1])!="--source-root"||std::string(argv[3])!="--destination") {
        std::cerr<<"usage: techbrute-ptemp-copy --source-root PATH --destination PATH\n"; return 2;
    }
    try {
        const fs::path src=fs::canonical(argv[2]);
        const fs::path requested=fs::absolute(argv[4]).lexically_normal();
        if(!fs::is_directory(src)) throw std::runtime_error("source root is not a directory");
        if(requested==src||path_inside(requested,src))
            throw std::runtime_error("destination must not be the source directory or inside its tree");

        // Resolve an existing ancestor first. Never create even the destination
        // directory on the source disk before the physical-device guard passes.
        fs::path ancestor=requested;
        while(!fs::exists(ancestor)) {
            const fs::path parent=ancestor.parent_path();
            if(parent.empty()||parent==ancestor)
                throw std::runtime_error("cannot resolve an existing destination parent");
            ancestor=parent;
        }
        const fs::path canonicalAncestor=fs::canonical(ancestor);
        if(path_inside(canonicalAncestor,src))
            throw std::runtime_error("destination parent resolves inside the source tree");
        if(same_physical_device(src,canonicalAncestor))
            throw std::runtime_error("refusing same-physical-device destination; sanitize-safe range is not proven");

        fs::create_directories(requested);
        const fs::path dst=fs::canonical(requested);
        if(dst==src||path_inside(dst,src))
            throw std::runtime_error("resolved destination must not be inside the source tree");
        if(!fs::is_empty(dst)) throw std::runtime_error("destination must be empty");
        // Recheck after creation to narrow mount/topology-change races.
        if(same_physical_device(src,dst))
            throw std::runtime_error("destination physical-device ancestry changed or overlaps source; refusing copy");
        struct stat st{};
        if(::stat(src.c_str(),&st)!=0) throw std::runtime_error("cannot stat source");
        std::cout<<"PTEMP_COPY state= COPYING source="<<src<<" destination="<<dst<<"\n";
        copy_tree(src,dst,st.st_dev);
        verify_tree(src,dst,st.st_dev);
        std::cout<<"PTEMP_COPY state= VERIFIED scope= FILESYSTEM_TREE_ONLY\n";
        std::cout<<"PTEMP_COPY handoff= NOT_PERFORMED requires independently bootable recovery supervisor\n";
        return 0;
    } catch(const std::exception&e) {
        std::cerr<<"PTEMP_COPY state= FAILED cause="<<e.what()<<"\n"; return 1;
    }
}
