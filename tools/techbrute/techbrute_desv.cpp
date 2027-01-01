// techDESV: Device Emergency Space Verification, embedded in techBrute.
// Read-only partition-map assessment. It never writes to the inspected device.
#include "techbrute_desv.h"

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <map>
#include <stdexcept>
#include <string>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;

namespace {
struct Row {
    std::string name, path, type, parent, start, size, logical, majmin;
};
std::map<std::string,std::string> pairs(const std::string& line) {
    std::map<std::string,std::string> out;
    std::size_t i=0;
    while(i<line.size()) {
        while(i<line.size() && line[i]==' ') ++i;
        const auto eq=line.find('=',i);
        if(eq==std::string::npos) break;
        const auto key=line.substr(i,eq-i); i=eq+1;
        std::string value;
        if(i<line.size() && line[i]=='"') {
            ++i;
            while(i<line.size()) {
                if(line[i]=='\\' && i+1<line.size()) { value+=line[i+1]; i+=2; }
                else if(line[i]=='"') { ++i; break; }
                else value+=line[i++];
            }
        } else {
            const auto end=line.find(' ',i);
            value=line.substr(i,end==std::string::npos?std::string::npos:end-i);
            i=end==std::string::npos?line.size():end;
        }
        out[key]=value;
    }
    return out;
}
std::vector<Row> inventory() {
    int pipefd[2];
    if(pipe(pipefd)!=0) throw std::runtime_error("cannot create lsblk pipe");
    const pid_t pid=fork();
    if(pid<0) { close(pipefd[0]); close(pipefd[1]); throw std::runtime_error("cannot start lsblk"); }
    if(pid==0) {
        dup2(pipefd[1],STDOUT_FILENO);
        close(pipefd[0]); close(pipefd[1]);
        execlp("lsblk","lsblk","-b","-P","-o","NAME,PATH,TYPE,PKNAME,START,SIZE,LOG-SEC,MAJ:MIN",static_cast<char*>(nullptr));
        _exit(127);
    }
    close(pipefd[1]);
    FILE* stream=fdopen(pipefd[0],"r");
    if(!stream) { close(pipefd[0]); int ignored=0; waitpid(pid,&ignored,0); throw std::runtime_error("cannot read lsblk output"); }
    std::vector<Row> rows;
    char* line=nullptr; size_t cap=0; ssize_t n;
    while((n=getline(&line,&cap,stream))!=-1) {
        auto p=pairs(std::string(line,static_cast<std::size_t>(n)));
        rows.push_back({p["NAME"],p["PATH"],p["TYPE"],p["PKNAME"],p["START"],p["SIZE"],p["LOG-SEC"],p["MAJ:MIN"]});
    }
    free(line); fclose(stream);
    int status=0;
    while(waitpid(pid,&status,0)<0 && errno==EINTR) {}
    if(!WIFEXITED(status) || WEXITSTATUS(status)!=0)
        throw std::runtime_error("lsblk failed; install util-linux");
    return rows;
}
unsigned long long number(const std::string& s,const char* field) {
    if(s.empty()) throw std::runtime_error(std::string("lsblk omitted ")+field);
    std::size_t used=0;
    const auto n=std::stoull(s,&used);
    if(used!=s.size()) throw std::runtime_error(std::string("invalid lsblk ")+field);
    return n;
}
struct Range { unsigned long long first, end; }; // half-open, in 512-byte sectors
}

int techbrute_desv_assess(int argc,char** argv) {
    try {
        std::string disk, treRoot;
        unsigned long long required=0;
        bool haveRequired=false;
        for(int i=2;i<argc;i++) {
            const std::string arg=argv[i];
            if(arg=="--help" || arg=="-h") {
                std::cout<<"techBrute desv-assess --disk /dev/nvme0n1 (--required-bytes N | --tre-root PATH)\n"
                         <<"Read-only assessment of unallocated partition-map ranges. No disk writes are performed.\n";
                return 0;
            }
            if((arg=="--disk" || arg=="--required-bytes" || arg=="--tre-root") && i+1<argc) {
                const std::string value=argv[++i];
                if(arg=="--disk") disk=value;
                else if(arg=="--tre-root") treRoot=value;
                else { required=number(value,"--required-bytes"); haveRequired=true; }
            } else throw std::runtime_error("unknown or incomplete option: "+arg);
        }
        if(disk.empty()) throw std::runtime_error("missing --disk");
        if(haveRequired==!treRoot.empty()) throw std::runtime_error("provide exactly one of --required-bytes or --tre-root");
        if(!treRoot.empty()) {
            struct statvfs st{};
            if(statvfs(treRoot.c_str(),&st)!=0) throw std::runtime_error("cannot read tRE filesystem capacity");
            const auto blocks=static_cast<unsigned long long>(st.f_blocks);
            const auto unit=static_cast<unsigned long long>(st.f_frsize);
            if(unit && blocks>std::numeric_limits<unsigned long long>::max()/unit)
                throw std::runtime_error("tRE filesystem capacity overflow");
            const auto treBytes=blocks*unit;
            constexpr unsigned long long mib=1024ULL*1024ULL, granularity=16ULL*mib;
            const auto reserve=std::max(64ULL*mib,treBytes/20ULL);
            if(treBytes>std::numeric_limits<unsigned long long>::max()-reserve-granularity)
                throw std::runtime_error("tRE target capacity overflow");
            required=((treBytes+reserve+granularity-1)/granularity)*granularity;
        }
        auto rows=inventory();
        const Row* target=nullptr;
        for(const auto& row:rows) {
            if(row.type=="disk" && (row.path==disk || row.name==fs::path(disk).filename().string())) {
                target=&row; break;
            }
        }
        if(!target) throw std::runtime_error("target is not a whole disk in lsblk inventory: "+disk);
        const auto diskBytes=number(target->size,"disk SIZE");
        const auto logical=target->logical.empty()?512ULL:number(target->logical,"LOG-SEC");
        if(logical==0 || logical%512ULL!=0) throw std::runtime_error("unsupported logical sector size");
        // lsblk START/SIZE values use 512-byte sectors. Avoid overflow-prone
        // addition-based ceiling division at the UINT64_MAX boundary.
        const auto totalSectors=diskBytes/512ULL+(diskBytes%512ULL!=0ULL);
        const auto logicalSectors=logical/512ULL;
        if(diskBytes%logical!=0ULL)
            throw std::runtime_error("disk size is not aligned to its logical sector size");
        std::vector<Range> used;
        for(const auto& row:rows) {
            if(row.type!="part" || row.parent!=target->name) continue;
            const auto first=number(row.start,"partition START");
            const auto bytes=number(row.size,"partition SIZE");
            const auto count=bytes/512ULL+(bytes%512ULL!=0ULL);
            if(first>totalSectors || count>totalSectors-first)
                throw std::runtime_error("partition extends beyond disk bounds; refusing assessment");
            if(first%logicalSectors!=0ULL || count%logicalSectors!=0ULL)
                throw std::runtime_error("partition extent is not aligned to the device logical sector size; refusing assessment");
            used.push_back({first,first+count});
        }
        std::sort(used.begin(),used.end(),[](const Range& a,const Range& b){return a.first<b.first;});
        std::vector<Range> gaps;
        unsigned long long cursor=0;
        for(const auto& range:used) {
            if(range.first<cursor) throw std::runtime_error("overlapping partition extents; refusing assessment");
            if(range.first>cursor) gaps.push_back({cursor,range.first});
            cursor=range.end;
        }
        if(cursor<totalSectors) gaps.push_back({cursor,totalSectors});
        const auto requiredSectors=required/512ULL+(required%512ULL!=0ULL);
        std::cout<<"techDESV DEVICE EMERGENCY SPACE ASSESSMENT\n"
                 <<"disk="<<target->path<<"\ndisk_bytes="<<diskBytes<<"\nlogical_sector_bytes="<<logical
                 <<"\nrequired_bytes="<<required<<"\n";
        unsigned long long largest=0;
        int index=0, fitting=0;
        for(const auto& gap:gaps) {
            const auto sectors=gap.end-gap.first;
            if(sectors>std::numeric_limits<unsigned long long>::max()/512ULL)
                throw std::runtime_error("unallocated range capacity overflows byte representation");
            const auto bytes=sectors*512ULL;
            if(gap.first%logicalSectors!=0ULL || gap.end%logicalSectors!=0ULL)
                throw std::runtime_error("unallocated range is not aligned to the device logical sector size; refusing assessment");
            largest=std::max(largest,bytes);
            const int rangeIndex=index++;
            std::cout<<"range_"<<rangeIndex<<"_start_lba_512="<<gap.first
                     <<"\nrange_"<<rangeIndex<<"_end_lba_512_exclusive="<<gap.end
                     <<"\nrange_"<<rangeIndex<<"_capacity_bytes="<<bytes
                     <<"\nrange_"<<rangeIndex<<"_space_class=UNALLOCATED_PARTITION_MAP_SPACE\n";
            if(sectors>=requiredSectors) ++fitting;
        }
        std::cout<<"unallocated_range_count="<<gaps.size()<<"\nlargest_unallocated_range_bytes="<<largest
                 <<"\ncapacity_fit="<<(fitting>0?"YES":"NO")
                 <<"\nsanitize_completion_state=UNVERIFIED_BY_PARTITION_MAP"
                 <<"\nwrite_authorized=NO\n";
        if(fitting==0) {
            std::cout<<"result=PTEMP_CAPACITY_INSUFFICIENT\n";
            return 2;
        }
        std::cout<<"result=UNALLOCATED_RANGE_FOUND_BUT_SANITIZE_SAFETY_UNVERIFIED\n";
        return 3;
    } catch(const std::exception& e) {
        std::cerr<<"techDESV: "<<e.what()<<"\n";
        return 2;
    }
}

int techbrute_desv_auto_assess(const std::string& disk, const std::string& treRoot) {
    std::cout << "\n[AUTOMATIC EMERGENCY] techDESV activated: techBrute is running from the system drive being sanitized.\n";
    if (treRoot.empty() || !fs::is_directory(treRoot)) {
        std::cerr << "techDESV: INTERNAL tRE MOUNT NOT FOUND at " << (treRoot.empty() ? "(not configured)" : treRoot)
                  << ". /ptemp capacity cannot be assessed; no disk writes will be attempted.\n";
        return 2;
    }
    std::string a0="techBrute", a1="desv-assess", a2="--disk", a3=disk, a4="--tre-root", a5=treRoot;
    char* args[]={a0.data(),a1.data(),a2.data(),a3.data(),a4.data(),a5.data(),nullptr};
    const int rc=techbrute_desv_assess(6,args);
    std::cout << "techDESV automatic assessment exit_code=" << rc << " (read-only; no write authorization).\n";
    return rc;
}
