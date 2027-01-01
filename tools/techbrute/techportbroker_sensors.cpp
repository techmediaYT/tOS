#include "techportbroker_sensors.h"
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <sys/stat.h>

namespace fs = std::filesystem;
namespace techport {
namespace {
std::string trim(std::string value) {
    const auto first=value.find_first_not_of(" \t\r\n");
    if(first==std::string::npos) return {};
    const auto last=value.find_last_not_of(" \t\r\n");
    return value.substr(first,last-first+1);
}
bool read_number(const std::string& path,const std::string& sysfs_root,
                 long long& value,std::string& error) {
    std::error_code ec;
    const fs::path root=fs::canonical(sysfs_root,ec);
    if(ec){error="sysfs root is unavailable";return false;}
    const fs::path canonical=fs::canonical(path,ec);
    if(ec){error="configured sensor path is unavailable";return false;}
    const std::string prefix=root.string()+"/";
    if(canonical.string().rfind(prefix,0)!=0 || !fs::is_regular_file(canonical)) {
        error="configured sensor path is not a regular file beneath sysfs";
        return false;
    }
    std::ifstream in(canonical);
    if(!(in>>value)){error="configured sensor value is unreadable or non-numeric";return false;}
    std::string extra;
    if(in>>extra){error="configured sensor value contains trailing data";return false;}
    if(value<0){error="configured sensor value is negative";return false;}
    return true;
}
}
bool independent_sensors_safe(const std::string& config_path,
                              const std::string& port,
                              bool allow_unpowered,
                              const std::string& sysfs_root,
                              std::string& error) {
    struct stat st{};
    if(lstat(config_path.c_str(),&st)!=0 || !S_ISREG(st.st_mode) || S_ISLNK(st.st_mode) ||
       st.st_uid!=0 || (st.st_mode & 0022)!=0) {
        error="root-owned, non-writable sensor configuration is unavailable";
        return false;
    }
    std::ifstream in(config_path);
    if(!in){error="cannot read independent sensor configuration";return false;}
    const std::string wanted="[port "+port+"]";
    bool selected=false;
    std::map<std::string,std::string> values;
    std::string line;
    while(std::getline(in,line)) {
        line=trim(line);
        if(line.empty()||line[0]=='#'||line[0]==';') continue;
        if(line.front()=='['&&line.back()==']') { selected=(line==wanted); continue; }
        if(!selected) continue;
        const auto equals=line.find('=');
        if(equals==std::string::npos) continue;
        values[trim(line.substr(0,equals))]=trim(line.substr(equals+1));
    }
    auto get=[&](const char* key)->std::string {
        auto it=values.find(key); return it==values.end()?std::string{}:it->second;
    };
    auto number=[&](const char* key,long long& out)->bool {
        const std::string v=get(key);
        if(v.empty()) return false;
        try { size_t used=0; out=std::stoll(v,&used); return used==v.size() && out>=0; }
        catch(...) { return false; }
    };
    std::string ovp=get("outgoing_voltage_mv"), ocp=get("outgoing_current_ma");
    std::string ivp=get("incoming_voltage_mv"), icp=get("incoming_current_ma");
    std::string shortp=get("short_circuit_status");
    long long minov=0,maxov=0,maxoc=0,miniv=0,maxiv=0,maxic=0;
    if(!selected || ovp.empty() || ocp.empty() || ivp.empty() || icp.empty() ||
       !number("min_outgoing_voltage_mv",minov) || !number("max_outgoing_voltage_mv",maxov) ||
       !number("max_outgoing_current_ma",maxoc) || !number("min_incoming_voltage_mv",miniv) ||
       !number("max_incoming_voltage_mv",maxiv) || !number("max_incoming_current_ma",maxic) ||
       minov<=0 || miniv<=0 || maxov<minov || maxiv<miniv || maxoc<=0 || maxic<=0) {
        error="complete, calibrated per-port sensor configuration is missing or invalid";
        return false;
    }
    long long ov=0,oc=0,iv=0,ic=0;
    if(!read_number(ovp,sysfs_root,ov,error) || !read_number(ocp,sysfs_root,oc,error) ||
       !read_number(ivp,sysfs_root,iv,error) || !read_number(icp,sysfs_root,ic,error)) return false;
    if((!allow_unpowered && ov<minov) || ov>maxov || oc>maxoc ||
       iv<miniv || iv>maxiv || ic>maxic) {
        error="independent per-port voltage/current readings are outside configured safety limits";
        return false;
    }
    if(!shortp.empty()) {
        long long asserted=0;
        if(!read_number(shortp,sysfs_root,asserted,error)) return false;
        if(asserted!=0){error="hardware short-circuit flag is asserted";return false;}
    }
    return true;
}
}
