// techPortBroker: root-owned policy and USB hub hardware-control boundary.
// tPD supplies telemetry only. The broker independently reads configured
// sensors and uses standard USB hub class requests when individual switching
// is positively advertised by the hub descriptor.
#include "techportbroker_hardware.h"
#include "techportbroker_sensors.h"
#include <cerrno>
#include <csignal>
#include <cstring>
#include <iostream>
#include <map>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <pwd.h>
#include <grp.h>
#include <fcntl.h>
#include <thread>
#include <chrono>
#include <cstdlib>\n#include <cstdlib>

namespace fs = std::filesystem;
static constexpr const char* kSocket="/run/techbrute/techportbroker.sock";
static constexpr const char* kConfig="/etc/techpowerdetector.conf";
static volatile sig_atomic_t running=1;
static void stop_signal(int){running=0;}

static bool valid_port(const std::string& p){
    if(p.empty()||p.size()>32) return false;
    bool digit=false;
    for(char c:p){ if(c>='0'&&c<='9') digit=true; else if(c!='-'&&c!='.') return false; }
    return digit && p.front()>='0'&&p.front()<='9'&&p.back()>='0'&&p.back()<='9';
}
static uid_t detector_uid(){
    passwd* p=getpwnam("techpowerdetector");
    return p?p->pw_uid:static_cast<uid_t>(-1);
}
static bool save_faults(const std::map<std::string,std::string>& faults) {
    const char* path="/var/lib/techportbroker/faults.db";
    int fd=open(path,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC|O_NOFOLLOW,0600);
    if(fd<0) return false;
    (void)fchmod(fd,0600);
    bool ok=true;
    for(const auto& item:faults) {
        const std::string line=item.first+" "+item.second+"\n";
        size_t off=0;
        while(off<line.size()) { ssize_t n=write(fd,line.data()+off,line.size()-off); if(n<0&&errno==EINTR)continue; if(n<=0){ok=false;break;} off+=static_cast<size_t>(n); }
        if(!ok) break;
    }
    if(fsync(fd)!=0) ok=false;
    close(fd); return ok;
}
static void load_faults(std::map<std::string,std::string>& faults) {
    std::ifstream in("/var/lib/techportbroker/faults.db");
    std::string port,event;
    while(in>>port>>event) if(valid_port(port)) faults[port]=event;
}
static bool sensors_safe(const std::string& port,bool allow_unpowered,std::string& error) {
    return techport::independent_sensors_safe(kConfig,port,allow_unpowered,"/sys",error);
}
static bool resolve_backend(const std::string& port,techport::UsbPortInfo& info,std::string& error) {
    const char* test_mode=std::getenv("TECHPORTBROKER_TEST_MODE");
    if(test_mode && std::string(test_mode)=="1") {
        error="hardware operations disabled by explicit CI test mode";
        return false;
    }
    if(!techport::resolve_usb_port(port,info,error)) return false;
    techport::HubPortState state{};
    if(!techport::inspect_usb_port(info,state,error)) return false;
    if(state.overcurrent) error="hub reports overcurrent on this downstream port";
    return true;
}
static std::string unavailable(const std::string& detail) {
    return "DENIED no validated hardware-control backend: "+detail;
}
static std::string process_request(const std::string& msg,uid_t uid,
                                   std::map<std::string,std::string>& faults){
    if(msg.size()>1024) return "ERROR message too large";
    const auto a=msg.find(' '), b=a==std::string::npos?a:msg.find(' ',a+1);
    if(a==std::string::npos||b==std::string::npos) return "ERROR malformed request";
    const std::string verb=msg.substr(0,a), port=msg.substr(a+1,b-a-1), value=msg.substr(b+1);
    if(!valid_port(port)) return "ERROR invalid USB port identifier";
    if(verb=="EVENT"){
        if(uid!=detector_uid()) return "DENIED telemetry sender is not techPowerDetector";
        static const char* allowed[]={"MONITOR_READY","TELEMETRY_OK","POWER_OVERCURRENT","POWER_SHORT_CIRCUIT","POWER_UNDERVOLTAGE","POWER_BROWNOUT","POWER_SURGE","POWER_LIMIT_EXCEEDED","SENSOR_FAULT","TELEMETRY_LOST"};
        bool known=false; for(const char* x:allowed) if(value==x) known=true;
        if(!known) return "DENIED unknown telemetry event";
        if(value=="POWER_OVERCURRENT"||value=="POWER_SHORT_CIRCUIT"||value=="POWER_UNDERVOLTAGE"||
           value=="POWER_BROWNOUT"||value=="POWER_SURGE"||value=="POWER_LIMIT_EXCEEDED"||
           value=="SENSOR_FAULT"||value=="TELEMETRY_LOST") {
            faults[port]=value;
            if(!save_faults(faults)) return "ERROR could not persist safety fault; control remains denied";
        }
        return faults.count(port)?"ACK FAULT_LATCHED "+faults[port]:"ACK TELEMETRY_RECORDED";
    }
    if(verb!="REQUEST") return "ERROR unknown request type";
    if(uid!=0) return "DENIED only privileged techBrute may request port operations";
    if(value=="STATUS") {
        auto it=faults.find(port);
        if(it!=faults.end()) return "STATUS FAULT_LATCHED "+it->second;
        techport::UsbPortInfo info;
        std::string error;
        if(!resolve_backend(port,info,error)) return "STATUS CONTROL_BACKEND_UNAVAILABLE "+error;
        techport::HubPortState state{};
        if(!techport::inspect_usb_port(info,state,error)) return "STATUS CONTROL_BACKEND_UNAVAILABLE "+error;
        if(state.overcurrent) {
            faults[port]="POWER_OVERCURRENT";
            if(!save_faults(faults)) return "STATUS FAULT_LATCHED POWER_OVERCURRENT (persistence error)";
            return "STATUS FAULT_LATCHED POWER_OVERCURRENT";
        }
        if(!state.powered || !state.connected) return "STATUS PORT_NOT_READY";
        if(!sensors_safe(port,false,error)) return "STATUS UNSAFE "+error;
        return "STATUS SAFE USB_HUB_PORT_POWERED AND INDEPENDENT_SENSORS_VALID";
    }
    static const char* operations[]={"DISABLE_PORT","ENABLE_PORT","RESET_PORT","REENUMERATE"};
    bool known=false; for(const char* x:operations) if(value==x) known=true;
    if(!known) return "DENIED operation not allowlisted";
    auto fault=faults.find(port);
    if(fault!=faults.end() && value!="DISABLE_PORT")
        return "DENIED safety fault latched: "+fault->second;

    techport::UsbPortInfo info;
    std::string error;
    if(!resolve_backend(port,info,error)) return unavailable(error);
    techport::HubPortState state{};
    if(!techport::inspect_usb_port(info,state,error)) return unavailable(error);
    if(state.overcurrent) {
        faults[port]="POWER_OVERCURRENT";
        if(!save_faults(faults)) return "DENIED overcurrent detected; fault persistence failed";
        // Power-off is the containment action and remains allowed even while
        // the fault is latched. All energizing/reset operations stay denied.
        if(value!="DISABLE_PORT") return "DENIED safety fault latched: POWER_OVERCURRENT";
    }

    if(value=="DISABLE_PORT") {
        if(!state.powered) return "ACK PORT_ALREADY_DISABLED";
        if(!techport::set_usb_port_power(info,false,error)) return "ERROR port disable could not be verified: "+error;
        return "ACK PORT_POWER_DISABLED_AND_VERIFIED";
    }
    const bool allow_unpowered=(value=="ENABLE_PORT" && !state.powered);
    if(!sensors_safe(port,allow_unpowered,error)) return "DENIED independent safety validation failed: "+error;
    if(value=="ENABLE_PORT") {
        if(!state.powered && !techport::set_usb_port_power(info,true,error))
            return "ERROR port enable failed: "+error;
        if(!sensors_safe(port,false,error)) {
            std::string containment;
            techport::set_usb_port_power(info,false,containment);
            return "DENIED post-enable safety validation failed; port disable requested: "+error;
        }
        return "ACK PORT_POWER_ENABLED_AND_SENSORS_VERIFIED";
    }
    if(value=="RESET_PORT") {
        if(!techport::reset_usb_port(info,error)) return "ERROR port reset failed: "+error;
        if(!sensors_safe(port,false,error)) return "DENIED post-reset safety validation failed: "+error;
        return "ACK PORT_RESET_AND_SENSORS_VERIFIED";
    }
    // REENUMERATE is implemented as a verified per-port power cycle. It is
    // never attempted on hubs that do not advertise individual switching.
    if(!state.powered) return "DENIED cannot re-enumerate an already unpowered port";
    if(!techport::set_usb_port_power(info,false,error)) return "ERROR re-enumeration power-off failed: "+error;
    std::this_thread::sleep_for(std::chrono::milliseconds(600));
    if(!techport::set_usb_port_power(info,true,error)) return "ERROR re-enumeration power-on failed; port may remain disabled: "+error;
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    if(!sensors_safe(port,false,error)) {
        std::string containment;
        techport::set_usb_port_power(info,false,containment);
        return "DENIED post-re-enumeration safety validation failed; port disable requested: "+error;
    }
    return "ACK PORT_POWER_CYCLED_AND_SENSORS_VERIFIED";
}
int main(int argc,char** argv){
    if(argc==2&&std::string(argv[1])=="--help"){
        std::cout<<"techportbroker --serve\nSocket: "<<kSocket<<"\n"; return 0;
    }
    if(argc!=2||std::string(argv[1])!="--serve"){
        std::cerr<<"usage: techportbroker --serve\n"; return 2;
    }
    if(geteuid()!=0){std::cerr<<"techportbroker must run as root\n";return 1;}
    if(mkdir("/run/techbrute",0755)!=0&&errno!=EEXIST){perror("mkdir");return 1;}
    if(mkdir("/var/lib/techportbroker",0700)!=0&&errno!=EEXIST){perror("state mkdir");return 1;}
    struct stat state{}; if(lstat("/var/lib/techportbroker",&state)!=0||!S_ISDIR(state.st_mode)||S_ISLNK(state.st_mode)||state.st_uid!=0){
        std::cerr<<"unsafe broker state directory\n";return 1;
    }
    struct stat ds{}; if(lstat("/run/techbrute",&ds)!=0||!S_ISDIR(ds.st_mode)||S_ISLNK(ds.st_mode)){
        std::cerr<<"unsafe /run/techbrute runtime directory\n";return 1;
    }
    group* port_group=getgrnam("techport");
    if(!port_group){std::cerr<<"required techport group is missing\n";return 1;}
    unlink(kSocket);
    int server=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);
    if(server<0){perror("socket");return 1;}
    sockaddr_un addr{};addr.sun_family=AF_UNIX;std::strncpy(addr.sun_path,kSocket,sizeof(addr.sun_path)-1);
    if(bind(server,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))!=0){perror("bind");close(server);return 1;}
    if(chown(kSocket,0,port_group->gr_gid)!=0 || chmod(kSocket,0660)!=0) {
        perror("secure broker socket permissions"); unlink(kSocket); close(server); return 1;
    }
    if(listen(server,8)!=0){perror("listen");unlink(kSocket);close(server);return 1;}
    std::signal(SIGINT,stop_signal);std::signal(SIGTERM,stop_signal);
    std::map<std::string,std::string> faults; load_faults(faults);
    std::cerr<<"techPortBroker: listening; USB hub backend requires individually switched hubs and independent per-port sensor configuration\n";
    while(running){
        int client=accept4(server,nullptr,nullptr,SOCK_CLOEXEC);
        if(client<0){if(errno==EINTR)continue;break;}
        ucred cred{};socklen_t n=sizeof(cred);
        char buf[1025]{};ssize_t got=recv(client,buf,1024,0);
        std::string response="ERROR peer credentials unavailable";
        if(getsockopt(client,SOL_SOCKET,SO_PEERCRED,&cred,&n)==0&&got>0)
            response=process_request(std::string(buf,static_cast<size_t>(got)),cred.uid,faults);
        send(client,response.data(),response.size(),MSG_NOSIGNAL);
        close(client);
    }
    close(server);unlink(kSocket);return 0;
}
