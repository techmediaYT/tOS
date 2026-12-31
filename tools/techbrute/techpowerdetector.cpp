// techPowerDetector: fail-closed USB electrical telemetry bridge for techBrute.
// Reads only explicitly configured Linux sysfs sensor attributes. It never writes
// to sysfs, resets ports, or pretends that absent sensors are valid measurements.
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <csignal>
#include <ctime>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <regex>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
static volatile std::sig_atomic_t running = 1;
static constexpr const char* kSocket = "/run/techbrute/techpowerdetector.sock";

struct PortConfig {
    std::string port, outMvPath, outMaPath, inMvPath, inMaPath, shortCircuitPath;
    double minOutMv=0, maxOutMv=0, maxOutMa=0, minInMv=0, maxInMv=0, maxInMa=0;
};
struct Sample { double outMv=0, outMa=0, inMv=0, inMa=0; };
static void stop_signal(int) { running=0; }
static std::string trim(std::string s) {
    const auto a=s.find_first_not_of(" \t\r\n");
    if(a==std::string::npos) return {};
    return s.substr(a,s.find_last_not_of(" \t\r\n")-a+1);
}
static bool number(const std::string& value,double& out) {
    try { size_t used=0; out=std::stod(value,&used); return used==value.size() && std::isfinite(out); }
    catch(...) { return false; }
}
static bool safe_port(const std::string& p) { return std::regex_match(p,std::regex("[0-9]+-[0-9]+(\\.[0-9]+)*")); }
static bool safe_sysfs_path(const std::string& input,std::string& resolved) {
    if(input.empty()) return false;
    std::error_code ec; auto p=fs::canonical(input,ec);
    #ifdef TECHPOWERDETECTOR_TESTING
    if(ec || !fs::is_regular_file(p,ec) || ec) return false;
#else
    if(ec || p.string().rfind("/sys/",0)!=0 || !fs::is_regular_file(p,ec) || ec) return false;
#endif
    resolved=p.string(); return true;
}
static bool read_sensor(const std::string& path,double& value) {
    std::ifstream in(path); std::string raw;
    return in && std::getline(in,raw) && number(trim(raw),value);
}
static bool load_config(const std::string& path,std::vector<PortConfig>& ports,std::string& error) {
    std::ifstream in(path);
    if(!in) { error="cannot open config: "+path; return false; }
    std::map<std::string,std::string> values; std::string section,line;
    auto finish=[&]() -> bool {
        if(section.empty()) return true;
        if(section.rfind("port ",0)!=0) { error="invalid section ["+section+"]"; return false; }
        PortConfig c; c.port=section.substr(5);
        if(!safe_port(c.port)) { error="invalid Linux USB port identifier: "+c.port; return false; }
        auto get=[&](const char* key)->std::string { auto it=values.find(key); return it==values.end()?std::string{}:it->second; };
        if(!safe_sysfs_path(get("outgoing_voltage_mv"),c.outMvPath) ||
           !safe_sysfs_path(get("outgoing_current_ma"),c.outMaPath) ||
           !safe_sysfs_path(get("incoming_voltage_mv"),c.inMvPath) ||
           !safe_sysfs_path(get("incoming_current_ma"),c.inMaPath)) {
            error="port "+c.port+": all four sensor paths must resolve to readable files under /sys"; return false;
        }
        const char* keys[]={"min_outgoing_voltage_mv","max_outgoing_voltage_mv","max_outgoing_current_ma",
                            "min_incoming_voltage_mv","max_incoming_voltage_mv","max_incoming_current_ma"};
        double* dest[]={&c.minOutMv,&c.maxOutMv,&c.maxOutMa,&c.minInMv,&c.maxInMv,&c.maxInMa};
        for(size_t i=0;i<6;++i) if(!number(get(keys[i]),*dest[i])) {
            error="port "+c.port+": missing or invalid numeric threshold "+keys[i]; return false;
        }
        if(c.minOutMv<=0 || c.maxOutMv<=c.minOutMv || c.maxOutMa<=0 ||
           c.minInMv<=0 || c.maxInMv<=c.minInMv || c.maxInMa<=0) {
            error="port "+c.port+": voltage ranges must be positive and ordered; current limits must be positive"; return false;
        }
        if(std::any_of(ports.begin(),ports.end(),[&](const PortConfig& x){return x.port==c.port;})) {
            error="duplicate port section: "+c.port; return false;
        }
        ports.push_back(c); values.clear(); return true;
    };
    while(std::getline(in,line)) {
        line=trim(line);
        if(line.empty() || line[0]=='#' || line[0]==';') continue;
        if(line.front()=='[' && line.back()==']') { if(!finish()) return false; section=trim(line.substr(1,line.size()-2)); continue; }
        const auto eq=line.find('=');
        if(eq==std::string::npos || section.empty()) { error="invalid config line: "+line; return false; }
        values[trim(line.substr(0,eq))]=trim(line.substr(eq+1));
    }
    if(!finish()) return false;
    if(ports.empty()) { error="no [port X-Y] sensor sections configured"; return false; }
    return true;
}
static bool sample(const PortConfig& c,Sample& s,std::string& fault) {
    if(!read_sensor(c.outMvPath,s.outMv) || !read_sensor(c.outMaPath,s.outMa) ||
       !read_sensor(c.inMvPath,s.inMv) || !read_sensor(c.inMaPath,s.inMa)) { fault="SENSOR_FAULT"; return false; }
    if(!c.shortCircuitPath.empty()) {
        double asserted=0;
        if(!read_sensor(c.shortCircuitPath,asserted) || (asserted!=0 && asserted!=1)) { fault="SENSOR_FAULT"; return false; }
        if(asserted==1) { fault="POWER_SHORT_CIRCUIT"; return false; }
    }
    if(s.outMv<c.minOutMv) fault="POWER_UNDERVOLTAGE";
    else if(s.outMv>c.maxOutMv) fault="POWER_SURGE";
    else if(s.outMa>c.maxOutMa) fault="POWER_OVERCURRENT";
    else if(s.inMv<c.minInMv) fault="POWER_BROWNOUT";
    else if(s.inMv>c.maxInMv) fault="POWER_SURGE";
    else if(s.inMa>c.maxInMa) fault="POWER_LIMIT_EXCEEDED";
    else fault.clear();
    return fault.empty();
}
static std::string timestamp() {
    const std::time_t t=std::time(nullptr); std::tm tm{}; gmtime_r(&t,&tm);
    char b[32]{}; std::strftime(b,sizeof(b),"%Y-%m-%dT%H:%M:%SZ",&tm); return b;
}
static std::string json_escape(const std::string& s) {
    std::string out; for(char c:s) { if(c=='"' || c=='\\') out.push_back('\\'); if(c=='\n' || c=='\r') continue; out.push_back(c); } return out;
}
static void publish_to_port_broker(const std::string& port,const std::string& event) {
    int control=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);
    if(control<0) return;
    sockaddr_un broker{}; broker.sun_family=AF_UNIX;
    const char* path="/run/techbrute/techportbroker.sock";
    std::strncpy(broker.sun_path,path,sizeof(broker.sun_path)-1);
    if(connect(control,reinterpret_cast<sockaddr*>(&broker),sizeof(broker))==0) {
        const std::string message="EVENT "+port+" "+event;
        (void)send(control,message.data(),message.size(),MSG_NOSIGNAL);
    }
    close(control);
}
static bool send_event(int fd,const std::string& port,const std::string& event,const Sample* s,const std::string& message={}) {
    sockaddr_un addr{}; addr.sun_family=AF_UNIX; std::strncpy(addr.sun_path,kSocket,sizeof(addr.sun_path)-1);
    std::ostringstream j; j<<"{\"event\":\""<<event<<"\",\"port\":\""<<json_escape(port)<<"\",\"timestamp\":\""<<timestamp()<<"\"";
    if(!message.empty()) j<<",\"message\":\""<<json_escape(message)<<"\"";
    if(s) j<<",\"outgoing_mv\":"<<s->outMv<<",\"outgoing_ma\":"<<s->outMa<<",\"incoming_mv\":"<<s->inMv<<",\"incoming_ma\":"<<s->inMa;
    j<<"}"; const auto payload=j.str();
    publish_to_port_broker(port,event);
    return sendto(fd,payload.data(),payload.size(),MSG_NOSIGNAL,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))==static_cast<ssize_t>(payload.size());
}
int main(int argc,char** argv) {
    std::string config="/etc/techpowerdetector.conf";
    for(int i=1;i<argc;++i) {
        const std::string arg=argv[i];
        if(arg=="--config" && i+1<argc) config=argv[++i];
        else if(arg=="--help" || arg=="-h") { std::cout<<"techPowerDetector --config /etc/techpowerdetector.conf [--validate-config]\n"; return 0; }
        else if(arg=="--validate-config") {
            std::vector<PortConfig> check; std::string why;
            if(!load_config(config,check,why)) { std::cerr<<"techPowerDetector: "<<why<<"\n"; return 2; }
            std::cout<<"Valid configuration for "<<check.size()<<" USB port(s).\n";
            return 0;
        }
        else { std::cerr<<"unknown argument: "<<arg<<"\n"; return 2; }
    }
    std::vector<PortConfig> ports; std::string error;
    if(!load_config(config,ports,error)) { std::cerr<<"techPowerDetector: "<<error<<"\n"; return 2; }
    int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0);
    if(fd<0) { std::cerr<<"techPowerDetector: socket: "<<strerror(errno)<<"\n"; return 1; }
    std::signal(SIGINT,stop_signal); std::signal(SIGTERM,stop_signal);
    std::cerr<<"techPowerDetector: monitoring "<<ports.size()<<" configured USB port(s); port reset/power-cycle is disabled.\n";
    std::map<std::string,std::string> latched;
    while(running) {
        for(const auto& p:ports) {
            Sample s{}; std::string fault;
            if(!sample(p,s,fault)) {
                if(latched[p.port]!=fault) {
                    std::cerr<<"techPowerDetector: "<<p.port<<" "<<fault<<"\n";
                    latched[p.port]=fault;
                }
                // Repeat a latched fault: it may have occurred before techBrute
                // created its temporary receiving socket.
                send_event(fd,p.port,fault,nullptr,"Configured sensor read failed or measured value exceeded its configured safety envelope");
                continue;
            }
            if(!latched[p.port].empty()) continue; // latched until operator inspection/restart
            send_event(fd,p.port,"MONITOR_READY",&s);
            send_event(fd,p.port,"TELEMETRY_OK",&s);
        }
        for(int i=0;i<10 && running;++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    close(fd); return 0;
}
