// techPortBroker: independent authorization boundary for USB port control.
// No hardware backend is enabled in this build. All physical port operations
// fail closed until a board-specific, independently validated backend exists.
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
#include <fstream>

static constexpr const char* kSocket="/run/techbrute/techportbroker.sock";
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
        // A healthy event never clears a latched fault. Physical inspection and
        // an explicit broker-admin reset are future, separately authenticated work.
        return faults.count(port)?"ACK FAULT_LATCHED "+faults[port]:"ACK TELEMETRY_RECORDED";
    }
    if(verb!="REQUEST") return "ERROR unknown request type";
    if(uid!=0) return "DENIED only privileged techBrute may request port operations";
    if(value=="STATUS"){
        auto it=faults.find(port);
        return it==faults.end()?"STATUS CONTROL_BACKEND_UNAVAILABLE":"STATUS FAULT_LATCHED "+it->second;
    }
    static const char* operations[]={"DISABLE_PORT","ENABLE_PORT","RESET_PORT","REENUMERATE"};
    bool known=false; for(const char* x:operations) if(value==x) known=true;
    if(!known) return "DENIED operation not allowlisted";
    auto it=faults.find(port);
    if((value=="ENABLE_PORT"||value=="RESET_PORT"||value=="REENUMERATE")&&it!=faults.end())
        return "DENIED safety fault latched: "+it->second;
    // Crucial boundary: the broker owns the privileged path, but this build
    // deliberately ships no board-specific power-switch backend. Never pretend.
    return "DENIED no validated hardware-control backend is installed";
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
    unlink(kSocket);
    int server=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);
    if(server<0){perror("socket");return 1;}
    sockaddr_un addr{};addr.sun_family=AF_UNIX;std::strncpy(addr.sun_path,kSocket,sizeof(addr.sun_path)-1);
    if(bind(server,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))!=0){perror("bind");close(server);return 1;}
    group* portGroup=getgrnam("techport");
    if(!portGroup || chown(kSocket,0,portGroup->gr_gid)!=0 || chmod(kSocket,0660)!=0) {
        std::cerr<<"cannot secure broker socket for the techport group\\n";
        unlink(kSocket); close(server); return 1;
    }
    if(listen(server,8)!=0){perror("listen");unlink(kSocket);close(server);return 1;}
    std::signal(SIGINT,stop_signal);std::signal(SIGTERM,stop_signal);
    std::map<std::string,std::string> faults; load_faults(faults);
    std::cerr<<"techPortBroker: listening; physical port control remains disabled without a validated backend\n";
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
