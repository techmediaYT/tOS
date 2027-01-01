// techBrute: native storage diagnostics and resumable recovery imaging.
// No Python runtime is required. Destructive operations are deliberately absent.
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cctype>
#include <ctime>
#include <csignal>
#include <chrono>
#include <cmath>
#include <iomanip>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <grp.h>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <unistd.h>
#include <linux/fs.h>
#include <vector>
#include "assume_risk_auth.h"
#include "techbrute_sanitize.h"
#include "techbrute_desv.h"

namespace fs = std::filesystem;

struct Device {
    std::string name, path, type, pkname, model, vendor, serial, wwn;
    std::string tran, fstype, uuid, mounts, size, ro, rm, majmin;
};

// Forward declarations for diagnostics used by the recovery and monitoring paths.
static bool exists_cmd(const char* name);
static std::optional<bool> smart_health(const std::string& dev);

static std::string trim(std::string s) {
    auto a=s.find_first_not_of(" \t\r\n");
    if(a==std::string::npos) return {};
    auto b=s.find_last_not_of(" \t\r\n");
    return s.substr(a,b-a+1);
}
struct UsbHardwareIdentity {
    std::string vendor_id;
    std::string product_id;
    std::string value() const {
        if(vendor_id.empty() || product_id.empty()) return {};
        return vendor_id + ":" + product_id;
    }
};
static std::string read_sysfs_value(const fs::path& path) {
    std::ifstream in(path);
    std::string value;
    if(in && std::getline(in,value)) return trim(value);
    return {};
}
static UsbHardwareIdentity usb_hardware_identity(const Device& device, bool testVirtualSource=false) {
    if(testVirtualSource) {
        const char* injected=std::getenv("TECHBRUTE_TEST_USB_HARDWARE_ID");
        if(injected) {
            std::string id=injected;
            auto colon=id.find(':');
            if(colon!=std::string::npos)
                return {id.substr(0,colon),id.substr(colon+1)};
        }
        return {};
    }
    std::error_code ec;
    fs::path node=fs::canonical(fs::path("/sys/class/block")/device.name/"device",ec);
    if(ec) return {};
    // USB storage commonly exposes idVendor/idProduct on the parent USB
    // device, one or two levels above the SCSI/interface node.
    for(fs::path current=node; !current.empty() && current!=current.root_path(); current=current.parent_path()) {
        auto vid=read_sysfs_value(current/"idVendor");
        auto pid=read_sysfs_value(current/"idProduct");
        if(!vid.empty() && !pid.empty()) return {vid,pid};
    }
    return {};
}

static std::map<std::string,std::string> parse_pairs(const std::string& line) {
    std::map<std::string,std::string> out;
    size_t i=0;
    while(i<line.size()) {
        while(i<line.size() && line[i]==' ') ++i;
        size_t eq=line.find('=',i); if(eq==std::string::npos) break;
        std::string key=line.substr(i,eq-i); i=eq+1;
        std::string val;
        if(i<line.size() && line[i]=='"') {
            ++i;
            while(i<line.size()) {
                if(line[i]=='\\' && i+1<line.size()) { val+=line[i+1]; i+=2; }
                else if(line[i]=='"') { ++i; break; }
                else val+=line[i++];
            }
        } else {
            size_t end=line.find(' ',i); if(end==std::string::npos) end=line.size();
            val=line.substr(i,end-i); i=end;
        }
        out[key]=val;
    }
    return out;
}
static std::vector<std::string> run_capture(const std::vector<std::string>& args, int& status) {
    int pipefd[2]; if(pipe(pipefd)!=0) throw std::runtime_error("pipe failed");
    pid_t pid=fork(); if(pid<0) throw std::runtime_error("fork failed");
    if(pid==0) {
        dup2(pipefd[1],STDOUT_FILENO); close(pipefd[0]); close(pipefd[1]);
        std::vector<char*> av; for(const auto& a:args) av.push_back(const_cast<char*>(a.c_str()));
        av.push_back(nullptr); execvp(av[0],av.data()); _exit(127);
    }
    close(pipefd[1]); FILE* f=fdopen(pipefd[0],"r");
    std::vector<std::string> lines; char* buf=nullptr; size_t cap=0; ssize_t n;
    while((n=getline(&buf,&cap,f))!=-1) lines.emplace_back(buf,(size_t)n);
    free(buf); fclose(f); int st=0; waitpid(pid,&st,0);
    status=WIFEXITED(st)?WEXITSTATUS(st):128; return lines;
}
static std::vector<Device> devices() {
    int st=0;
    auto lines=run_capture({"lsblk","-P","-b","-o","NAME,PATH,TYPE,PKNAME,MODEL,VENDOR,SERIAL,WWN,TRAN,FSTYPE,UUID,MOUNTPOINTS,SIZE,RO,RM,MAJ:MIN"},st);
    if(st!=0) throw std::runtime_error("lsblk failed; install util-linux");
    std::vector<Device> out;
    for(auto& line:lines) {
        auto p=parse_pairs(line); Device d;
        d.name=p["NAME"]; d.path=p["PATH"]; d.type=p["TYPE"]; d.pkname=p["PKNAME"];
        d.model=p["MODEL"]; d.vendor=p["VENDOR"]; d.serial=p["SERIAL"]; d.wwn=p["WWN"];
        d.tran=p["TRAN"]; d.fstype=p["FSTYPE"]; d.uuid=p["UUID"]; d.mounts=p["MOUNTPOINTS"];
        d.size=p["SIZE"]; d.ro=p["RO"]; d.rm=p["RM"]; d.majmin=p["MAJ:MIN"];
        out.push_back(d);
    }
    return out;
}
static std::string human_size(const std::string& s) {
    try { double n=std::stod(s); const char* u[]={"B","KiB","MiB","GiB","TiB"}; int i=0;
        while(n>=1024 && i<4){n/=1024;++i;} std::ostringstream o; o.precision(3); o<<std::fixed<<n<<" "<<u[i]; return o.str();
    } catch(...) { return s; }
}
static const Device& find_device(const std::vector<Device>& ds,const std::string& p) {
    fs::path requested(p); std::error_code ec; auto canonical=fs::canonical(requested,ec).string();
    for(const auto& d:ds) if(d.path==p || (!ec && d.path==canonical) || d.name==requested.filename().string()) return d;
    throw std::runtime_error("device not found in lsblk inventory: "+p);
}
static const Device& physical_device(const Device& d,const std::vector<Device>& ds) {
    const Device* cur=&d; int hops=0;
    while(!cur->pkname.empty() && hops++<16) {
        auto it=std::find_if(ds.begin(),ds.end(),[&](const Device& x){return x.name==cur->pkname;});
        if(it==ds.end()) throw std::runtime_error("cannot prove physical parent of "+d.path);
        cur=&*it;
    }
    if(hops>=16 || (cur->type!="disk" && cur->type!="mpath"))
        throw std::runtime_error("cannot safely resolve a physical disk for "+d.path);
    return *cur;
}
static std::string root_disk(const Device& d,const std::vector<Device>& ds) {
    return physical_device(d,ds).majmin;
}
static int command_to_file(const std::vector<std::string>& args,const fs::path& logPath) {
    pid_t pid=fork(); if(pid<0) return 127;
    if(pid==0) {
        int fd=open(logPath.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
        if(fd<0) _exit(126);
        dup2(fd,STDOUT_FILENO); dup2(fd,STDERR_FILENO); close(fd);
        std::vector<char*> av; for(const auto& a:args) av.push_back(const_cast<char*>(a.c_str()));
        av.push_back(nullptr); execvp(av[0],av.data()); _exit(127);
    }
    int st=0; while(waitpid(pid,&st,0)<0 && errno==EINTR) {}
    return WIFEXITED(st)?WEXITSTATUS(st):128;
}
static int command(const std::vector<std::string>& args) {
    pid_t pid=fork(); if(pid<0) return 127;
    if(pid==0) { std::vector<char*> av; for(const auto& a:args) av.push_back(const_cast<char*>(a.c_str())); av.push_back(nullptr); execvp(av[0],av.data()); _exit(127); }
    int st=0; waitpid(pid,&st,0); return WIFEXITED(st)?WEXITSTATUS(st):128;
}
static std::string classify_kernel_failure(std::string message) {
    std::transform(message.begin(),message.end(),message.begin(),[](unsigned char c){return (char)std::tolower(c);});
    if(message.find("xhci")!=std::string::npos && (message.find("died")!=std::string::npos || message.find("halt")!=std::string::npos || message.find("controller")!=std::string::npos))
        return "USB CONTROLLER/TRANSPORT FAILURE — kernel reports a controller fault; electrical diagnosis is delegated to techPowerDetector.";
    if(message.find("unable to enumerate")!=std::string::npos || message.find("device descriptor")!=std::string::npos || (message.find("reset")!=std::string::npos && message.find("failed")!=std::string::npos))
        return "USB ENUMERATION/RESET FAILURE — electrical diagnosis is delegated to techPowerDetector.";
    if((message.find("usb")!=std::string::npos || message.find("uas")!=std::string::npos || message.find("usb-storage")!=std::string::npos) &&
       (message.find("i/o error")!=std::string::npos || message.find("timed out")!=std::string::npos || message.find("timeout")!=std::string::npos || message.find("error -")!=std::string::npos || message.find("abort")!=std::string::npos))
        return "USB TRANSPORT/COMMUNICATION FAILURE — kernel reports USB/UAS errors or timeouts. I/O stopped; preserve the mapfile and avoid repeated retries.";
    return {};
}
static fs::path usb_sysfs_device_path(const Device& device) {
    std::error_code ec;
    fs::path node=fs::canonical(fs::path("/sys/class/block")/device.name/"device",ec);
    if(ec) return {};
    for(fs::path current=node; !current.empty() && current!=current.root_path(); current=current.parent_path())
        if(!read_sysfs_value(current/"idVendor").empty() && !read_sysfs_value(current/"idProduct").empty()) return current;
    return {};
}
static std::string json_string_field(const std::string& json,const std::string& key) {
    const std::regex field("\""+key+"\"\\s*:\\s*\"([^\"]*)\"");
    std::smatch match;
    return std::regex_search(json,match,field) ? match[1].str() : std::string{};
}
static void append_monitor_event(const std::string& imagePath,const std::string& message) {
    if(imagePath.empty()) return;
    const std::string path=imagePath+".events.log";
    int fd=open(path.c_str(),O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC|O_NOFOLLOW,0600);
    if(fd<0) return;
    struct stat st{};
    if(fstat(fd,&st)!=0 || !S_ISREG(st.st_mode)) { close(fd); return; }
    (void)fchmod(fd,0600);
    const std::time_t now=std::time(nullptr);
    std::tm utc{};
    char stamp[32]{};
    if(gmtime_r(&now,&utc)) std::strftime(stamp,sizeof(stamp),"%Y-%m-%dT%H:%M:%SZ",&utc);
    const std::string line=std::string(stamp)+" "+message+"\n";
    std::size_t written=0;
    while(written<line.size()) {
        const ssize_t count=write(fd,line.data()+written,line.size()-written);
        if(count>0) written+=static_cast<std::size_t>(count);
        else if(count<0&&errno==EINTR) continue;
        else break;
    }
    if(written==line.size()) (void)fsync(fd);
    close(fd);
}
static std::string power_event_failure(const std::string& json,const std::string& expectedPort) {
    const auto event=json_string_field(json,"event");
    const auto port=json_string_field(json,"port");
    const auto device=json_string_field(json,"device");
    if(event.empty() || (port.empty() && device.empty())) return {};
    if(event!="TPD_TERMINATED" && !expectedPort.empty() && port!=expectedPort && device!=expectedPort) return {};
    const auto target=port.empty()?device:port;
    if(event=="TPD_TERMINATED") {
        const auto result=json_string_field(json,"service_result");
        const auto code=json_string_field(json,"exit_code");
        const auto status=json_string_field(json,"exit_status");
        return "TECHPOWERDETECTOR TERMINATED — systemd service_result="+(result.empty()?"unknown":result)+
            ", exit_code="+(code.empty()?"unknown":code)+", exit_status="+(status.empty()?"unknown":status)+
            ". Recovery stopped because power safety monitoring is unavailable.";
    }
    if(event=="POWER_OVERCURRENT" || event=="POWER_SHORT_CIRCUIT")
        return "ELECTRICAL FAULT — techPowerDetector reported "+event+" on "+target+". Recovery stopped; keep the port disabled until techPowerDetector confirms a safe state.";
    if(event=="POWER_UNDERVOLTAGE" || event=="POWER_BROWNOUT" || event=="POWER_SURGE" || event=="POWER_LIMIT_EXCEEDED")
        return "USB POWER INTEGRITY FAULT — techPowerDetector reported "+event+" on "+target+". Recovery stopped and the session was preserved.";
    if(event=="SENSOR_FAULT" || event=="TELEMETRY_LOST")
        return "POWER TELEMETRY UNAVAILABLE — techPowerDetector reported "+event+". Recovery stopped because electrical safety cannot be verified.";
    return {};
}
static int open_power_event_socket() {
    const std::string path="/run/techbrute/techpowerdetector.sock";
    int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if(fd<0) return -1;
    sockaddr_un address{}; address.sun_family=AF_UNIX;
    if(path.size()>=sizeof(address.sun_path)) { close(fd); errno=ENAMETOOLONG; return -1; }
    std::error_code ec;
    fs::create_directories("/run/techbrute",ec);
    if(ec) { close(fd); return -1; }
    std::strncpy(address.sun_path,path.c_str(),sizeof(address.sun_path)-1);
    struct stat existing{};
    if(lstat(path.c_str(),&existing)==0) {
        if(!S_ISSOCK(existing.st_mode)) { close(fd); errno=EEXIST; return -1; }
        int probe=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0);
        if(probe<0) { close(fd); return -1; }
        const int connected=connect(probe,reinterpret_cast<sockaddr*>(&address),sizeof(address));
        const int probeError=errno;
        close(probe);
        if(connected==0) { close(fd); errno=EADDRINUSE; return -1; }
        if(probeError!=ECONNREFUSED && probeError!=ENOENT) { close(fd); errno=probeError; return -1; }
        unlink(path.c_str());
    }
    if(bind(fd,reinterpret_cast<sockaddr*>(&address),sizeof(address))!=0) { close(fd); return -1; }
    struct group* portGroup=getgrnam("techport");
    if(!portGroup || chown(path.c_str(),0,portGroup->gr_gid)!=0 || chmod(path.c_str(),0660)!=0) {
        const int saved=errno; close(fd); unlink(path.c_str()); errno=saved; return -1;
    }
    return fd;
}
static std::string broker_request_response(const std::string& port,const std::string& operation) {
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);
    if(fd<0) return {};
    sockaddr_un addr{};addr.sun_family=AF_UNIX;
    const char* path="/run/techbrute/techportbroker.sock";
    std::strncpy(addr.sun_path,path,sizeof(addr.sun_path)-1);
    if(connect(fd,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))!=0) { close(fd); return {}; }
    const std::string request="REQUEST "+port+" "+operation;
    if(send(fd,request.data(),request.size(),MSG_NOSIGNAL)!=static_cast<ssize_t>(request.size())) { close(fd); return {}; }
    char response[1024]{};const ssize_t n=recv(fd,response,sizeof(response)-1,0);close(fd);
    return n>0?std::string(response,static_cast<size_t>(n)):std::string{};
}
static int command_monitored(const std::vector<std::string>& args,const std::string& sourcePath,const std::string& expectedUsbId,const std::string& usbPortPath,bool testVirtualSource,bool assumeRisk=false) {
    const std::string usbPortToken=fs::path(usbPortPath).filename().string();
    const std::string imagePath=args.size()>=5 ? args[4] : std::string{};
    auto logMonitorEvent=[&](const std::string& message) { append_monitor_event(imagePath,message); };
    const int powerFd=assumeRisk ? -1 : open_power_event_socket();
    if(powerFd<0 && !testVirtualSource && !assumeRisk) {
        std::cerr<<"CRITICAL: techPowerDetector is unavailable or its event socket is already owned. Electrical safety telemetry is required before imaging.\n";
        return 125;
    }
    auto lastPowerHeartbeat=std::chrono::steady_clock::now();
    if(!testVirtualSource && !assumeRisk) {
        if(usbPortToken.empty()) { close(powerFd); unlink("/run/techbrute/techpowerdetector.sock"); std::cerr<<"CRITICAL: USB port identity is unavailable; techPowerDetector cannot be correlated to this source.\n"; return 125; }
        bool ready=false;
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(3);
        while(std::chrono::steady_clock::now()<deadline && !ready) {
            pollfd pfd{powerFd,POLLIN,0};
            if(poll(&pfd,1,100)>0 && (pfd.revents&POLLIN)) {
                char payload[4096]; const ssize_t count=recv(powerFd,payload,sizeof(payload)-1,0);
                if(count>0) {
                    payload[count]='\0';
                    if(json_string_field(payload,"port")=="*" && json_string_field(payload,"event")=="TPD_TERMINATED") {
                        const auto failure=power_event_failure(payload,usbPortToken);
                        logMonitorEvent("STARTUP_ABORT "+failure);
                        close(powerFd); unlink("/run/techbrute/techpowerdetector.sock");
                        std::cerr<<"CRITICAL: "<<failure<<" Imaging was not started.\n";
                        return 125;
                    }
                    if(json_string_field(payload,"port")==usbPortToken) {
                        const auto startupFailure=power_event_failure(payload,usbPortToken);
                        if(!startupFailure.empty()) {
                            logMonitorEvent("STARTUP_FAULT "+startupFailure);
                            close(powerFd);
                            unlink("/run/techbrute/techpowerdetector.sock");
                            std::cerr<<"CRITICAL: "<<startupFailure<<" Imaging was not started.\n";
                            return 125;
                        }
                        if(json_string_field(payload,"event")=="MONITOR_READY") {
                            ready=true;
                            logMonitorEvent("MONITOR_READY port="+usbPortToken+" usb_id="+expectedUsbId);
                        }
                    }
                }
            }
        }
        if(!ready) { logMonitorEvent("STARTUP_ABORT techPowerDetector MONITOR_READY timeout port="+usbPortToken); close(powerFd); unlink("/run/techbrute/techpowerdetector.sock"); std::cerr<<"CRITICAL: techPowerDetector did not report MONITOR_READY for USB port "<<usbPortToken<<". Imaging was not started.\n"; return 125; }
        const std::string brokerStatus=broker_request_response(usbPortToken,"STATUS");
        if(brokerStatus.rfind("STATUS SAFE",0)!=0) {
            logMonitorEvent("STARTUP_ABORT techPortBroker did not independently authorize safe port state: "+(brokerStatus.empty()?std::string("unavailable"):brokerStatus));
            close(powerFd); unlink("/run/techbrute/techpowerdetector.sock");
            std::cerr<<"CRITICAL: techPortBroker did not independently verify a safe hardware state ("<<(brokerStatus.empty()?"broker unavailable":brokerStatus)<<"). Physical imaging is blocked.\n";
            return 125;
        }
        lastPowerHeartbeat=std::chrono::steady_clock::now();
    }
    if(!testVirtualSource && assumeRisk) {
        const std::string brokerStatus=broker_request_response(usbPortToken,"STATUS");
        if(brokerStatus.rfind("STATUS SAFE",0)!=0) {
            std::cerr<<"CRITICAL: techPortBroker independently refused unsafe/unverified port state. The override cannot bypass broker hardware interlocks.\n";
            return 125;
        }
        std::cerr<<"EXTREME RISK OVERRIDE: techBrute telemetry, heartbeat, kernel-fault, disconnect, and identity stops are disabled; broker hardware interlocks remain active.\n";
    }
    pid_t pid=fork();
    if(pid<0) { if(powerFd>=0) { close(powerFd); unlink("/run/techbrute/techpowerdetector.sock"); } return 127; }
    if(pid==0) {
        setpgid(0,0);
        std::vector<char*> av;
        for(const auto& a:args) av.push_back(const_cast<char*>(a.c_str()));
        av.push_back(nullptr);
        execvp(av[0],av.data());
        _exit(127);
    }
    setpgid(pid,pid);
    int status=0;
    const int kmsgFd=open("/dev/kmsg",O_RDONLY|O_NONBLOCK|O_CLOEXEC);
    if(kmsgFd>=0) (void)lseek(kmsgFd,0,SEEK_END);
    auto stopForDeviceFailure=[&](const std::string& reason) {
        logMonitorEvent("STOP "+reason);
        const std::string containment=broker_request_response(usbPortToken,"DISABLE_PORT");
        logMonitorEvent("PORT_CONTAINMENT_REQUEST "+(containment.empty()?std::string("BROKER_UNAVAILABLE"):containment));
        std::cerr<<"CRITICAL: "<<reason<<" Stopping ddrescue and preserving the image, mapfile and identity record.\n";
        std::cerr<<"Port containment request: "<<(containment.empty()?"techPortBroker unavailable":containment)<<"\n";
        if(kmsgFd>=0) close(kmsgFd);
        if(powerFd>=0) { close(powerFd); unlink("/run/techbrute/techpowerdetector.sock"); }
        kill(-pid,SIGTERM);
        for(int i=0;i<20;++i) {
            if(waitpid(pid,&status,WNOHANG)==pid) return 125;
            usleep(50000);
        }
        kill(-pid,SIGKILL);
        while(waitpid(pid,&status,0)<0 && errno==EINTR) {}
        return 125;
    };
    const bool canProbe=exists_cmd("timeout") && exists_cmd("blockdev");
    if(!canProbe) std::cerr<<"WARNING: timeout/coreutils or blockdev/util-linux is missing; active imaging can detect block-node disappearance but cannot perform bounded communication probes.\n";
    auto nextBlockProbe=std::chrono::steady_clock::now();
    auto nextIdentityProbe=nextBlockProbe;
    for(;;) {
        pid_t done=waitpid(pid,&status,WNOHANG);
        if(done==pid) {
            const int childStatus=WIFEXITED(status)?WEXITSTATUS(status):128;
            logMonitorEvent("ddrescue exited status="+std::to_string(childStatus));
            if(kmsgFd>=0) close(kmsgFd);
            if(powerFd>=0) { close(powerFd); unlink("/run/techbrute/techpowerdetector.sock"); }
            return childStatus;
        }
        if(done<0 && errno!=EINTR) { if(kmsgFd>=0) close(kmsgFd); if(powerFd>=0) { close(powerFd); unlink("/run/techbrute/techpowerdetector.sock"); } return 128; }
        if(!assumeRisk) {
        if(powerFd>=0) {
            pollfd pfd{powerFd,POLLIN,0};
            if(poll(&pfd,1,0)>0 && (pfd.revents&POLLIN)) {
                char payload[4096];
                const ssize_t count=recv(powerFd,payload,sizeof(payload)-1,0);
                if(count>0) {
                    payload[count]='\0';
                    const auto event=json_string_field(payload,"event");
                    const auto eventPort=json_string_field(payload,"port");
                    if(event=="TPD_TERMINATED" && eventPort=="*")
                        return stopForDeviceFailure(power_event_failure(payload,usbPortToken));
                    if(eventPort==usbPortToken && event=="TELEMETRY_OK") lastPowerHeartbeat=std::chrono::steady_clock::now();
                    const auto failure=power_event_failure(payload,usbPortToken);
                    if(!failure.empty()) return stopForDeviceFailure(failure);
                }
            }
        }
        if(kmsgFd>=0) {
            pollfd pfd{kmsgFd,POLLIN,0};
            if(poll(&pfd,1,0)>0 && (pfd.revents&POLLIN)) {
                char buffer[8192];
                for(;;) {
                    const ssize_t count=read(kmsgFd,buffer,sizeof(buffer)-1);
                    if(count<=0) break;
                    buffer[count]='\0';
                    std::string event(buffer);
                    const bool controllerWide=event.find("xhci")!=std::string::npos;
                    const bool sourceRelated=(!usbPortToken.empty() && event.find(usbPortToken)!=std::string::npos);
                    if(controllerWide || sourceRelated) {
                        const auto failure=classify_kernel_failure(event);
                        if(!failure.empty()) return stopForDeviceFailure(failure);
                    }
                }
            }
        }
        const auto now=std::chrono::steady_clock::now();
        if(!testVirtualSource && now-lastPowerHeartbeat>std::chrono::seconds(5)) return stopForDeviceFailure("POWER TELEMETRY LOST — techPowerDetector heartbeat expired; electrical safety cannot be verified.");
        if(!expectedUsbId.empty() && now>=nextIdentityProbe) {
            std::string currentId;
            if(testVirtualSource) {
                const char* injected=getenv("TECHBRUTE_TEST_USB_HARDWARE_ID");
                if(injected) currentId=injected;
            } else if(!usbPortPath.empty()) {
                const auto vid=read_sysfs_value(fs::path(usbPortPath)/"idVendor");
                const auto pid=read_sysfs_value(fs::path(usbPortPath)/"idProduct");
                if(!vid.empty() && !pid.empty()) currentId=vid+":"+pid;
            }
            if(currentId.empty())
                return stopForDeviceFailure("DEVICE MAY HAVE FAILED / IDENTITY UNVERIFIED — the original USB device disappeared from its recorded sysfs path. This is not proof of electrical damage.");
            if(currentId!=expectedUsbId)
                return stopForDeviceFailure("DEVICE IDENTITY CHANGED — expected USB Hardware ID "+expectedUsbId+", detected "+currentId+".");
            nextIdentityProbe=now+std::chrono::seconds(5);
        }
        struct stat sourceStat{};
        if(stat(sourcePath.c_str(),&sourceStat)!=0 || !S_ISBLK(sourceStat.st_mode)) {
            if(!usbPortPath.empty() && fs::exists(usbPortPath)) {
                const auto vid=read_sysfs_value(fs::path(usbPortPath)/"idVendor");
                const auto pid=read_sysfs_value(fs::path(usbPortPath)/"idProduct");
                if(!vid.empty() && !pid.empty() && vid+":"+pid==expectedUsbId)
                    return stopForDeviceFailure("DEVICE DETECTED — STORAGE UNAVAILABLE. The original USB device remains enumerated, but its block node disappeared.");
            }
            return stopForDeviceFailure("DEVICE MAY HAVE FAILED — DEVICE DISCONNECTED. The USB/storage block node disappeared during imaging; this is not proof of permanent hardware failure.");
        }
        if(canProbe && now>=nextBlockProbe) {
            // Bounded read-only capacity ioctl: no extra media-sector reads.
            int probeStatus=command({"timeout","3s","blockdev","--getsize64",sourcePath});
            if(probeStatus!=0)
                return stopForDeviceFailure("DEVICE MAY HAVE FAILED — DEVICE NOT RESPONDING. The block node exists, but a bounded storage-control request failed or timed out; permanent failure is not yet confirmed.");
            nextBlockProbe=now+std::chrono::seconds(5);
        }
        }
        usleep(100000);
    }
}
static bool usb_hardware_id_present(const std::string& id) {
    auto colon=id.find(':');
    if(colon==std::string::npos) return false;
    std::string wanted=id;
    std::transform(wanted.begin(),wanted.end(),wanted.begin(),[](unsigned char x){return (char)std::tolower(x);});
    std::error_code ec;
    for(const auto& entry:fs::directory_iterator("/sys/bus/usb/devices",ec)) {
        auto vid=read_sysfs_value(entry.path()/"idVendor");
        auto pid=read_sysfs_value(entry.path()/"idProduct");
        if(vid.empty() || pid.empty()) continue;
        std::string found=vid+":"+pid;
        std::transform(found.begin(),found.end(),found.begin(),[](unsigned char x){return (char)std::tolower(x);});
        if(found==wanted) return true;
    }
    return false;
}
static int device_state(const std::string& blockPath,const std::optional<std::string>& expectedUsbId) {
    struct stat st{};
    if(stat(blockPath.c_str(),&st)!=0 || !S_ISBLK(st.st_mode)) {
        if(expectedUsbId && usb_hardware_id_present(*expectedUsbId)) {
            std::cerr<<"CRITICAL: DEVICE DETECTED — STORAGE UNAVAILABLE. USB Hardware ID "<<*expectedUsbId
                     <<" is still enumerated, but "<<blockPath<<" is absent. Do not retry I/O; preserve the recovery session.\n";
            return 3;
        }
        std::cerr<<"CRITICAL: DEVICE MAY HAVE FAILED — DEVICE DISCONNECTED. No storage block node is available at "<<blockPath<<". Preserve the recovery session.\n";
        return 3;
    }
    if(!exists_cmd("timeout") || !exists_cmd("blockdev")) {
        std::cerr<<"DEVICE DETECTED — communication health cannot be tested (timeout and blockdev are required).\n";
        return 2;
    }
    int status=0;
    auto result=run_capture({"timeout","3s","blockdev","--getsize64",blockPath},status);
    if(status!=0 || result.empty()) {
        std::cerr<<"CRITICAL: DEVICE MAY HAVE FAILED — DEVICE NOT RESPONDING. The block node exists, but a bounded storage-capacity request failed or timed out. Stop recovery I/O and preserve the session.\n";
        return 4;
    }
    std::cout<<"DEVICE DETECTED — STORAGE RESPONDING. Capacity: "<<trim(result.front())<<" bytes.\n";
    if(expectedUsbId) {
        const auto ds=devices();
        const auto& d=find_device(ds,blockPath);
        const auto actual=usb_hardware_identity(d).value();
        if(actual.empty()) {
            std::cerr<<"WARNING: USB Hardware ID could not be verified; do not treat this as proof of identity.\n";
            return 2;
        }
        if(actual!=*expectedUsbId) {
            std::cerr<<"CRITICAL: DEVICE IDENTITY CHANGED. Expected "<<*expectedUsbId<<", detected "<<actual
                     <<". The controller may have changed mode or the device may have suffered hardware failure. Recovery resume is unsafe.\n";
            return 5;
        }
        std::cout<<"USB Hardware ID verified: "<<actual<<"\n";
    }
    return 0;
}
static bool exists_cmd(const char* name) {
    const char* path=getenv("PATH");
    if(!path) return false;
    std::stringstream ss(path);
    std::string dir;
    while(std::getline(ss,dir,':')) if(access((dir+"/"+name).c_str(),X_OK)==0) return true;
    return false;
}
static std::optional<bool> smart_health(const std::string& dev) {
    if(!exists_cmd("smartctl")) return std::nullopt;
    int status=0;
    auto lines=run_capture({"smartctl","-j","-H",dev},status);
    std::string json;
    for(const auto& line:lines) json+=line;
    if(status & 0x08) return false;
    if(status & 0x07) return std::nullopt;
    std::smatch match;
    static const std::regex passed(R"("smart_status"\s*:\s*\{[^}]*"passed"\s*:\s*(true|false))");
    if(std::regex_search(json,match,passed)) return match[1].str()=="true";
    return std::nullopt;
}
static int inventory() {
    auto ds=devices();
    std::cout<<"NAME\tTYPE\tSIZE\tMODEL\tTRANSPORT\tRO\tRM\tFILESYSTEM\tMOUNTPOINTS\n";
    for(const auto& d:ds) std::cout<<d.path<<"\t"<<d.type<<"\t"<<human_size(d.size)<<"\t"<<d.vendor<<" "<<d.model<<"\t"<<d.tran<<"\t"<<d.ro<<"\t"<<d.rm<<"\t"<<d.fstype<<"\t"<<d.mounts<<"\n";
    return 0;
}
static int health(const std::string& dev) {
    if(!exists_cmd("smartctl")) { std::cerr<<"smartctl is not installed (smartmontools); health is unknown.\n"; return 2; }
    int st=0; auto lines=run_capture({"smartctl","-a",dev},st);
    for(auto& l:lines) std::cout<<l;
    if(st & 0x08) std::cerr<<"WARNING: SMART reports a failing health status.\n";
    else if(st==0) std::cout<<"SMART command completed; interpret device-specific attributes as well as overall status.\n";
    else std::cerr<<"SMART returned status "<<st<<"; health may be unavailable or contain warnings.\n";
    return st?2:0;
}
static std::string findmnt_source(const fs::path& path) {
    int st=0; auto lines=run_capture({"findmnt","-n","-o","SOURCE","--target",path.string()},st);
    if(st || lines.empty()) throw std::runtime_error("cannot identify destination filesystem with findmnt");
    return trim(lines.front());
}
static void verify_destination_not_original_source(const std::string& image,const fs::path& destination,
                                                 const std::vector<Device>& inventory,bool assumeRisk=false) {
    fs::path identity=image;
    identity += ".techbrute-source";
    if(!fs::is_regular_file(identity))
        throw std::runtime_error("REFUSED: image has no techBrute source-identity record; cannot prove the recovery destination is separate from the original source disk");
    std::map<std::string,std::string> saved;
    std::ifstream meta(identity);
    std::string line;
    while(std::getline(meta,line)) {
        const auto pos=line.find('=');
        if(pos!=std::string::npos) saved[line.substr(0,pos)]=line.substr(pos+1);
    }
    if(saved.count("test_mode") && saved["test_mode"]=="1" &&
       std::getenv("TECHBRUTE_TEST_MODE") && std::string(std::getenv("TECHBRUTE_TEST_MODE"))=="1") {
        int fsStatus=0;
        auto fsType=run_capture({"findmnt","-n","-o","FSTYPE","--target",destination.string()},fsStatus);
        if(fsStatus!=0 || fsType.empty() || trim(fsType.front())!="tmpfs")
            throw std::runtime_error("TEST MODE REFUSED: virtual-source recovery output must be on tmpfs");
        return;
    }
    const auto destinationPath=findmnt_source(destination);
    const auto& destinationDevice=find_device(inventory,destinationPath);
    const auto& physical=physical_device(destinationDevice,inventory);
    bool same=false;
    if(saved.count("serial") && !saved["serial"].empty())
        same=physical.serial==saved["serial"];
    else if(saved.count("wwn") && !saved["wwn"].empty())
        same=physical.wwn==saved["wwn"];
    else if(saved.count("model") && saved.count("vendor") && saved.count("size"))
        same=physical.model==saved["model"] && physical.vendor==saved["vendor"] && physical.size==saved["size"];
    else
        throw std::runtime_error("REFUSED: source identity record lacks a stable device identity; destination safety cannot be established");
    if(same)
        throw std::runtime_error("REFUSED: recovery destination resolves to the original source device");
    auto health=smart_health(physical.path);
    if(health && !*health && !assumeRisk)
        throw std::runtime_error("destination SMART health check failed; recovery refused");
    if(health && !*health && assumeRisk)
        std::cerr<<"EXTREME RISK OVERRIDE: extraction destination SMART health is failing.\n";
    if(!health)
        std::cerr<<"WARNING: destination SMART health is unknown.\n";
}

static int rescue(const std::string& sourcePath,const std::string& imagePath,bool resumeExisting=false,bool assumeRisk=false) {
    if(geteuid()!=0) throw std::runtime_error("imaging requires root; run from trusted tOS Live/tOSERK");
    if(!exists_cmd("ddrescue")) throw std::runtime_error("GNU ddrescue is required (package: gddrescue)");
    auto ds=devices(); const auto& src=find_device(ds,sourcePath);
    const char* testModeEnv=std::getenv("TECHBRUTE_TEST_MODE");
    const bool testVirtualSource=testModeEnv && std::string(testModeEnv)=="1" &&
        (src.type=="dm" || src.type=="loop");
    if(src.type!="disk" && src.type!="part" && !testVirtualSource)
        throw std::runtime_error("source must be a whole disk or partition (loop/dm sources are allowed only in explicit CI test mode)");
    if(src.ro=="1") std::cout<<"Source is already marked read-only.\n";
    fs::path out=imagePath;
    if(out.empty() || out.filename().empty()) throw std::runtime_error("image output must be a file path");
    fs::path parent=out.parent_path(); if(parent.empty()) parent=".";
    if(!fs::exists(parent) || !fs::is_directory(parent)) throw std::runtime_error("destination directory does not exist");
    fs::path map=out; map += ".map";
    fs::path identity=out; identity += ".techbrute-source";
    if(resumeExisting) {
        if(!fs::is_regular_file(out) || !fs::is_regular_file(map) || !fs::is_regular_file(identity))
            throw std::runtime_error("resume requires the existing image, ddrescue mapfile, and .techbrute-source identity record");
        if(!assumeRisk) {
        std::map<std::string,std::string> saved;
        std::ifstream meta(identity); std::string line;
        while(std::getline(meta,line)) { auto pos=line.find('='); if(pos!=std::string::npos) saved[line.substr(0,pos)]=line.substr(pos+1); }
        const Device& physical=testVirtualSource ? src : physical_device(src,ds);
        auto same=[&](const std::string& key,const std::string& now){return saved.count(key) && saved[key]==now;};
        const auto currentUsbId=usb_hardware_identity(physical,testVirtualSource).value();
        if(saved.count("usb_hardware_id") && !saved["usb_hardware_id"].empty()) {
            if(currentUsbId.empty())
                throw std::runtime_error("DEVICE IDENTITY UNVERIFIED: the original USB Hardware ID (VID:PID) was recorded, but the reconnected device does not expose a verifiable USB Hardware ID. Recovery remains suspended.");
            if(currentUsbId!=saved["usb_hardware_id"])
                throw std::runtime_error("DEVICE IDENTITY CHANGED: expected USB Hardware ID "+saved["usb_hardware_id"]+", detected "+currentUsbId+". The device may have entered controller recovery/bootloader mode or suffered hardware failure. Recovery remains suspended; do not resume against this device.");
        }
        bool stableIdentityMatches=false;
        if(testVirtualSource && saved.count("test_mode") && saved["test_mode"]=="1")
            stableIdentityMatches=same("majmin",src.majmin) && same("path",src.path);
        else if(saved.count("serial") && !saved["serial"].empty())
            stableIdentityMatches=same("serial",physical.serial);
        else if(saved.count("wwn") && !saved["wwn"].empty())
            stableIdentityMatches=same("wwn",physical.wwn);
        else
            stableIdentityMatches=same("model",physical.model) && same("vendor",physical.vendor);
        if(!same("size",physical.size) || !stableIdentityMatches)
            throw std::runtime_error("REFUSED: source identity does not match the device recorded when this image was created");
        std::cout<<"Verified source identity against saved image metadata. Resuming existing ddrescue map.\n";
        } else {
            std::cerr<<"EXTREME RISK OVERRIDE: USB and stable source-identity comparisons are disabled for this resume.\n";
        }
    } else {
        if(fs::exists(out) || fs::exists(map) || fs::exists(identity)) {
            if(!assumeRisk) throw std::runtime_error("refusing to overwrite an existing image, mapfile, or source identity record");
            std::cerr<<"EXTREME RISK OVERRIDE: deleting existing image, mapfile, and source identity before starting a new acquisition.\n";
            std::error_code removeError;
            for(const auto& existing:{out,map,identity}) {
                removeError.clear();
                if(fs::exists(existing) && !fs::remove(existing,removeError))
                    throw std::runtime_error("cannot replace existing output: "+existing.string());
                if(removeError) throw std::runtime_error("cannot replace existing output: "+removeError.message());
            }
        }
    }
    struct stat ss{}, ps{};
    if(stat(src.path.c_str(),&ss)!=0 || stat(parent.c_str(),&ps)!=0) throw std::runtime_error("cannot stat source or destination");
    if(!S_ISBLK(ss.st_mode)) throw std::runtime_error("source is not a block device");
    if(major(ss.st_rdev)==major(ps.st_dev) && minor(ss.st_rdev)==minor(ps.st_dev))
        throw std::runtime_error("REFUSED: destination is on the scanned source device");
    std::string destSource=findmnt_source(parent);
    const Device* destDev=nullptr;
    if(testVirtualSource) {
        int fsStatus=0;
        auto fsType=run_capture({"findmnt","-n","-o","FSTYPE","--target",parent.string()},fsStatus);
        if(fsStatus!=0 || fsType.empty() || trim(fsType.front())!="tmpfs")
            throw std::runtime_error("TEST MODE REFUSED: virtual-source images must be written to a tmpfs destination");
    } else {
        destDev=&find_device(ds,destSource);
        std::string srcRoot=root_disk(src,ds), dstRoot=root_disk(*destDev,ds);
        if(srcRoot==dstRoot) throw std::runtime_error("REFUSED: source and destination resolve to the same physical disk");
        for(const auto& d:ds) {
            if(d.type!="disk" && d.type!="part") continue;
            if(root_disk(d,ds)==srcRoot && !d.mounts.empty()) {
                if(!assumeRisk) throw std::runtime_error("REFUSED: source disk or one of its partitions is mounted/in use ("+d.path+"). Boot tOS Live/tOSERK and retry with the source unmounted.");
                std::cerr<<"EXTREME RISK OVERRIDE: source partition is mounted/in use: "<<d.path<<"\n";
            }
        }
    }
    auto dh=testVirtualSource ? std::optional<bool>{} : smart_health(physical_device(*destDev,ds).path);
    if(dh && !*dh) {
        std::cerr<<"CRITICAL WARNING: destination SMART health reports failure.\n";
        if(!assumeRisk) throw std::runtime_error("destination SMART health check failed; recovery refused (use --assume-risk to override)");
        std::cerr<<"EXTREME RISK OVERRIDE: continuing on failing destination storage.\n";
    }
    if(!dh) std::cerr<<"WARNING: destination SMART health is unknown. Install smartmontools and assess the drive before recovery.\n";
    std::error_code ec; auto space=fs::space(parent,ec);
    if(ec) throw std::runtime_error("cannot determine destination free space");
    unsigned long long required=0; try { required=std::stoull(src.size); } catch(...) { throw std::runtime_error("cannot determine source capacity"); }
    std::cout<<"Destination available: "<<human_size(std::to_string(space.available))<<".\n";
    if(!resumeExisting && space.available<required) {
        if(!assumeRisk) throw std::runtime_error("destination does not have enough free space for a full raw image (use --assume-risk to override)");
        std::cerr<<"EXTREME RISK OVERRIDE: insufficient destination capacity; imaging may fail or fill the filesystem.\n";
    }
    if(resumeExisting && space.available==0 && !assumeRisk) throw std::runtime_error("destination has no free space to continue imaging (use --assume-risk to override)");
    auto sh=testVirtualSource ? std::optional<bool>{} : smart_health(physical_device(src,ds).path);
    if(sh && !*sh) {
        std::cerr<<"WARNING: source SMART health reports failure. Minimize power cycles.\n";
        if(assumeRisk) std::cerr<<"EXTREME RISK OVERRIDE: proceeding despite source SMART failure.\n";
    }
    else if(!sh) std::cerr<<"Source SMART health is unknown or unsupported.\n";
    std::cout<<"Source: "<<src.path<<" ("<<human_size(src.size)<<")\nImage: "<<out<<"\nMap: "<<map<<"\n";
    std::cout<<"This creates a disk image on a separate filesystem. It does not repair or modify the source.\n";
    std::cout<<"Type RECOVER to start the first, low-stress pass: "; std::string answer; std::cin>>answer;
    if(answer!="RECOVER") { std::cout<<"Cancelled.\n"; return 1; }
    // Persist source identity before imaging so interrupted acquisitions can
    // be resumed only against the same physical device. O_EXCL prevents
    // replacing an existing identity record.
    if(!resumeExisting) {
        const Device& sourcePhysical=testVirtualSource ? src : physical_device(src,ds);
        int identityFd=open(identity.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
        if(identityFd<0) throw std::runtime_error("cannot create source identity record without overwriting: "+identity.string());
        std::ostringstream identityText;
        identityText<<"path="<<src.path<<"\n"
                    <<"serial="<<sourcePhysical.serial<<"\n"
                    <<"wwn="<<sourcePhysical.wwn<<"\n"
                    <<"model="<<sourcePhysical.model<<"\n"
                    <<"vendor="<<sourcePhysical.vendor<<"\n"
                    <<"size="<<sourcePhysical.size<<"\n"
                    <<"majmin="<<sourcePhysical.majmin<<"\n"
                    <<"test_mode="<<(testVirtualSource?"1":"0")<<"\n";
        const auto usbId=usb_hardware_identity(sourcePhysical,testVirtualSource).value();
        identityText<<"usb_hardware_id="<<usbId<<"\n";
        const std::string identityData=identityText.str();
        ssize_t written=write(identityFd,identityData.data(),identityData.size());
        bool identityOk=written==static_cast<ssize_t>(identityData.size()) && fsync(identityFd)==0;
        int closeStatus=close(identityFd);
        if(!identityOk || closeStatus!=0) throw std::runtime_error("failed to persist source identity record; do not start imaging");
        }
    const Device& monitoredPhysical=testVirtualSource ? src : physical_device(src,ds);
    const std::string monitoredUsbId=usb_hardware_identity(monitoredPhysical,testVirtualSource).value();
    const std::string usbPortPath=usb_sysfs_device_path(monitoredPhysical).string();
    int rc=command_monitored({"ddrescue","--force","--no-scrape",src.path,out.string(),map.string()},src.path,monitoredUsbId,usbPortPath,testVirtualSource,assumeRisk);
    if(rc!=0) { std::cerr<<"Initial pass stopped with status "<<rc<<". Re-run the same command to resume from the mapfile.\n"; return rc; }
    std::cout<<"Initial pass complete. The mapfile is retained for resumable follow-up.\n";
    auto after=testVirtualSource ? std::optional<bool>{} : smart_health(physical_device(src,ds).path);
    if(after && !*after) std::cerr<<"WARNING: source health is failing after the first pass. Consider stopping rather than retrying.\n";
    std::cout<<"Run the retry phase now? It can stress failing media. Type RETRY to run three ddrescue retry passes: "; answer.clear(); std::cin>>answer;
    if(answer=="RETRY") {
        auto beforeRetry=testVirtualSource ? std::optional<bool>{} : smart_health(physical_device(src,ds).path);
        if(beforeRetry && !*beforeRetry && !assumeRisk) { std::cerr<<"Retry cancelled: source SMART health is failing. Preserve the current image and mapfile. Use --assume-risk to override.\n"; return 3; }
        if(beforeRetry && !*beforeRetry && assumeRisk) std::cerr<<"EXTREME RISK OVERRIDE: retrying despite failing source SMART health.\n";
        int rr=command_monitored({"ddrescue","-d","--force","--retry-passes=3",src.path,out.string(),map.string()},src.path,monitoredUsbId,usbPortPath,testVirtualSource,assumeRisk);
        if(rr!=0) { std::cerr<<"Retry phase stopped with status "<<rr<<"; rerun to resume.\n"; return rr; }
    } else std::cout<<"Retry phase skipped. You can resume later with the same source, image, and mapfile.\n";
    return 0;
}

static int discover_image_partitions(const std::string& imagePath,const std::optional<std::string>& reportPath) {
    struct stat st{};
    if(stat(imagePath.c_str(),&st)!=0 || !S_ISREG(st.st_mode))
        throw std::runtime_error("partition discovery requires an existing regular disk image");
    if(!exists_cmd("mmls")) throw std::runtime_error("The Sleuth Kit mmls utility is required");
    int status=0;
    auto lines=run_capture({"mmls",imagePath},status);
    if(status!=0) throw std::runtime_error("mmls could not read the image partition table");
    static const std::regex row(R"(^\s*\d{3}:\s+\d{3}:\d{3}\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+?)\s*$)");
    struct Part { unsigned long long start,end,length; std::string description; };
    std::vector<Part> parts;
    for(const auto& line:lines) {
        std::smatch m;
        if(!std::regex_match(line,m,row)) continue;
        try {
            Part p{std::stoull(m[1].str()),std::stoull(m[2].str()),std::stoull(m[3].str()),m[4].str()};
            if(p.length && p.end>=p.start) parts.push_back(std::move(p));
        } catch(...) { continue; }
    }
    std::ostringstream output;
    output<<"techBrute image partition discovery\nImage: "<<imagePath
          <<"\nImage bytes: "<<static_cast<unsigned long long>(st.st_size)
          <<"\n\nPartition\tStart sector\tEnd sector\tLength\tDescription\n";
    for(size_t i=0;i<parts.size();++i)
        output<<"par"<<(i+1)<<"\t"<<parts[i].start<<"\t"<<parts[i].end
              <<"\t"<<parts[i].length<<"\t"<<parts[i].description<<"\n";
    if(parts.empty()) output<<"No partition rows were recognized. Inspect raw mmls output below.\n";
    output<<"\nRaw mmls output:\n";
    for(const auto& line:lines) output<<line<<"\n";
    std::cout<<output.str();
    if(reportPath) {
        fs::path report=*reportPath;
        if(fs::exists(report)) throw std::runtime_error("refusing to overwrite existing partition discovery report");
        std::ofstream out(report);
        if(!out) throw std::runtime_error("cannot create partition discovery report");
        out<<output.str();
    }
    return parts.empty()?3:0;
}
static int session_status(const std::string& imagePath) {
    fs::path image=imagePath, map=image; map += ".map";
    fs::path identity=image; identity += ".techbrute-source";
    if(!fs::is_regular_file(image) || !fs::is_regular_file(map) || !fs::is_regular_file(identity))
        throw std::runtime_error("session status requires image, .map, and .techbrute-source files");
    std::cout<<"techBrute session status\nImage: "<<image<<"\nMap: "<<map<<"\n";
    std::ifstream meta(identity); std::string line;
    while(std::getline(meta,line)) std::cout<<"Source identity: "<<line<<"\n";
    struct stat st{}; if(stat(image.c_str(),&st)==0)
        std::cout<<"Image size: "<<human_size(std::to_string((unsigned long long)st.st_size))<<"\n";
    if(!exists_cmd("ddrescuelog"))
        throw std::runtime_error("ddrescuelog is required to summarize the persistent mapfile (GNU ddrescue)");
    std::cout<<"\nMapfile progress summary:\n";
    return command({"ddrescuelog","--show-status",map.string()});
}
static int inspect_image(const std::string& image) {
    struct stat st{};
    if(stat(image.c_str(),&st)!=0 || !S_ISREG(st.st_mode))
        throw std::runtime_error("inspect-image requires an existing regular image file");
    std::cout<<"Image: "<<image<<" ("<<human_size(std::to_string((unsigned long long)st.st_size))<<")\n";
    std::cout<<"Partition table / layout (read-only):\n";
    if(exists_cmd("fdisk")) {
        int rc=command({"fdisk","-l",image});
        if(rc!=0) std::cerr<<"fdisk could not fully interpret the image.\n";
    } else std::cerr<<"fdisk not installed; install util-linux for partition inspection.\n";
    if(exists_cmd("blkid")) {
        std::cout<<"Recognized signatures: ";
        int rc=command({"blkid","-p",image});
        if(rc!=0) std::cout<<"none detected or image contains a partition table requiring loop/offset inspection.\n";
    }
    std::cout<<"This command did not modify the image.\n";
    return 0;
}
static int deep_rescue(const std::string& image,const std::string& destination,bool confirmed=false,const std::optional<std::string>& logPath=std::nullopt,bool assumeRisk=false) {
    if(geteuid()!=0) throw std::runtime_error("deep-rescue requires root for device and mount verification");
    if(!exists_cmd("photorec")) throw std::runtime_error("PhotoRec is required (package: testdisk)");
    struct stat is{}, ds{};
    if(stat(image.c_str(),&is)!=0 || !S_ISREG(is.st_mode))
        throw std::runtime_error("deep-rescue input must be an existing regular disk image");
    fs::path dest=destination;
    if(!fs::exists(dest) || !fs::is_directory(dest))
        throw std::runtime_error("recovery destination must be an existing directory");
    if(stat(dest.c_str(),&ds)!=0) throw std::runtime_error("cannot inspect recovery destination");
    if(fs::directory_iterator(dest)!=fs::directory_iterator() && !assumeRisk)
        throw std::runtime_error("REFUSED: recovery destination must be empty; existing files will not be overwritten (use --assume-risk to override)");
    auto inventory=devices();
    verify_destination_not_original_source(image,dest,inventory,assumeRisk);
    std::cout<<"PhotoRec will scan the image read-only and write carved files into: "<<dest<<"\n";
    std::cout<<"Carved files may have generic names and may lack original paths or metadata.\n";
    if(!confirmed) {
        std::cout<<"Type CARVE to start: "; std::string answer; std::cin>>answer;
        if(answer!="CARVE") { std::cout<<"Cancelled.\n"; return 1; }
    }
    const auto log=logPath ? *logPath : (dest/"PhotoRec.log").string();
    return command_to_file({"photorec","/logname",log,"/d",dest.string(),"/cmd",image,"partition_none,options,fileopt,everything,enable,search"},
                           logPath ? fs::path(log+".stdout") : dest/"PhotoRec.stdout.log");
}


static int filesystem_info(const std::string& image,const std::optional<std::string>& offset) {
    struct stat st{};
    if(stat(image.c_str(),&st)!=0 || !S_ISREG(st.st_mode))
        throw std::runtime_error("filesystem-info requires an existing regular image file");
    if(!exists_cmd("mmls") || !exists_cmd("fsstat"))
        throw std::runtime_error("The Sleuth Kit is required (package: sleuthkit)");
    std::cout<<"Partition map (sector offsets are relative to the image):\n";
    int rc=command({"mmls",image});
    if(rc!=0) return rc;
    if(offset) {
        if(offset->empty() || !std::all_of(offset->begin(),offset->end(),[](unsigned char x){return std::isdigit(x);}))
            throw std::runtime_error("partition offset must be a non-negative sector number");
        std::cout<<"Filesystem details at sector offset "<<*offset<<":\n";
        return command({"fsstat","-o",*offset,image});
    }
    std::cout<<"Supply a partition start sector to inspect its filesystem, for example:\n"
             <<"  techbrute filesystem-info "<<image<<" <start-sector>\n";
    return 0;
}
static int structure_rescue(const std::string& image,const std::string& destination,
                            const std::string& mode,const std::optional<std::string>& offset,
                            bool confirmed=false,const std::optional<std::string>& logPath=std::nullopt,bool assumeRisk=false) {
    if(geteuid()!=0) throw std::runtime_error("structure-rescue requires root for device and mount verification");
    if(!exists_cmd("tsk_recover")) throw std::runtime_error("The Sleuth Kit is required (package: sleuthkit)");
    struct stat is{}, ds{};
    if(stat(image.c_str(),&is)!=0 || !S_ISREG(is.st_mode))
        throw std::runtime_error("structure-rescue input must be an existing regular disk image");
    fs::path dest=destination;
    if(!fs::exists(dest) || !fs::is_directory(dest))
        throw std::runtime_error("recovery destination must be an existing directory");
    if(stat(dest.c_str(),&ds)!=0) throw std::runtime_error("cannot inspect recovery destination");
    if(fs::directory_iterator(dest)!=fs::directory_iterator() && !assumeRisk)
        throw std::runtime_error("REFUSED: recovery destination must be empty; existing files will not be overwritten (use --assume-risk to override)");
    if(mode!="deleted" && mode!="allocated" && mode!="all")
        throw std::runtime_error("mode must be deleted, allocated, or all");
    if(offset && (offset->empty() || !std::all_of(offset->begin(),offset->end(),[](unsigned char x){return std::isdigit(x); })))
        throw std::runtime_error("partition offset must be a non-negative sector number");
    auto inventory=devices();
    verify_destination_not_original_source(image,dest,inventory,assumeRisk);
    std::vector<std::string> args={"tsk_recover"};
    if(mode=="allocated") args.push_back("-a");
    else if(mode=="all") args.push_back("-e");
    if(offset) { args.push_back("-o"); args.push_back(*offset); }
    args.push_back(image); args.push_back(dest.string());
    std::cout<<"Structure-aware recovery using The Sleuth Kit.\n"
             <<"Mode: "<<mode<<"\nDestination: "<<dest<<"\n"
             <<"The image is read-only; recovered directory paths and names are preserved when filesystem metadata permits.\n";
    if(!confirmed) {
        std::cout<<"Type STRUCTURE to begin: ";
        std::string answer; std::cin>>answer;
        if(answer!="STRUCTURE") { std::cout<<"Cancelled.\n"; return 1; }
    }
    return logPath ? command_to_file(args,*logPath) : command(args);
}



struct RecoveryMapSummary { unsigned long long rescued=0,bad=0,nonTrimmed=0,nonScraped=0,nonTried=0; };
static RecoveryMapSummary summarize_mapfile(const fs::path& map) {
    RecoveryMapSummary result; std::ifstream in(map); std::string line;
    while(std::getline(in,line)) {
        if(line.empty() || line[0]==35) continue;
        std::istringstream row(line); std::string pos,size,state;
        if(!(row>>pos>>size>>state) || pos.rfind("0x",0)!=0 || size.rfind("0x",0)!=0 || state.size()!=1) continue;
        unsigned long long bytes=0;
        try { bytes=std::stoull(size,nullptr,16); } catch(...) { continue; }
        if(state=="+") result.rescued+=bytes;
        else if(state=="-") result.bad+=bytes;
        else if(state=="*") result.nonTrimmed+=bytes;
        else if(state=="/") result.nonScraped+=bytes;
        else if(state=="?") result.nonTried+=bytes;
    }
    return result;
}
static int run_full_recovery_methods(const std::string& image,const fs::path& session,bool assumeRisk=false) {
    struct Part { unsigned long long start=0,length=0; std::string description; };
    std::vector<Part> parts;
    if(exists_cmd("mmls")) {
        int status=0; const auto lines=run_capture({"mmls",image},status);
        static const std::regex row(R"(^\s*\d{3}:\s+\d{3}:\d{3}\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+?)\s*$)");
        if(status==0) for(const auto& line:lines) {
            std::smatch m; if(!std::regex_match(line,m,row)) continue;
            try { Part p{std::stoull(m[1].str()),std::stoull(m[3].str()),m[4].str()}; if(p.length) parts.push_back(p); } catch(...) {}
        }
    }
    const fs::path logs=session/"Logs"; const fs::path reports=session/"Reports";
    std::ofstream summary(reports/"RecoverySummary.txt",std::ios::app);
    if(!summary) throw std::runtime_error("cannot create RecoverySummary.txt");
    summary<<"\nRecovery methods started: "<<std::time(nullptr)<<" (Unix time)\nImage: "<<image<<"\n";
    bool methodFailure=false;
    auto runStructure=[&](const std::string& label,const fs::path& dest,const std::string& mode,const std::optional<std::string>& offset) {
        std::error_code ec; fs::create_directories(dest,ec);
        if(ec) { methodFailure=true; summary<<label<<": FAILED to create destination: "<<ec.message()<<"\n"; return; }
        const fs::path log=logs/(label+".log");
        int rc=2;
        try { rc=structure_rescue(image,dest.string(),mode,offset,true,log.string(),assumeRisk); }
        catch(const std::exception& e) { summary<<label<<": FAILED: "<<e.what()<<"\n"; methodFailure=true; return; }
        summary<<label<<": "<<(rc==0?"COMPLETED":"FAILED")<<" (exit "<<rc<<"), log="<<log<<"\n";
        if(rc!=0) methodFailure=true;
    };
    if(parts.empty()) {
        const fs::path root=session/"WholeImageStructure";
        runStructure("whole-image-deleted",root/"Deleted","deleted",std::nullopt);
        runStructure("whole-image-allocated",root/"Allocated","allocated",std::nullopt);
        runStructure("whole-image-all",root/"All","all",std::nullopt);
    } else {
        for(size_t i=0;i<parts.size();++i) {
            const std::string label="par"+std::to_string(i+1);
            const fs::path root=session/label/"Structure";
            const auto offset=std::optional<std::string>(std::to_string(parts[i].start));
            summary<<label<<" partition start="<<parts[i].start<<" length="<<parts[i].length<<" description="<<parts[i].description<<"\n";
            runStructure(label+"-deleted",root/"Deleted","deleted",offset);
            runStructure(label+"-allocated",root/"Allocated","allocated",offset);
            runStructure(label+"-all",root/"All","all",offset);
        }
    }
    const fs::path deep=session/"Deep"; std::error_code ec; fs::create_directories(deep,ec);
    if(ec) { methodFailure=true; summary<<"PhotoRec: FAILED to create destination: "<<ec.message()<<"\n"; }
    else {
        const fs::path log=logs/"PhotoRec.log"; int rc=2;
        try { rc=deep_rescue(image,deep.string(),true,log.string(),assumeRisk); }
        catch(const std::exception& e) { summary<<"PhotoRec: FAILED: "<<e.what()<<"\n"; methodFailure=true; rc=2; }
        if(rc==0) summary<<"PhotoRec: COMPLETED, log="<<log<<"\n";
        else { summary<<"PhotoRec: FAILED (exit "<<rc<<"), log="<<log<<"\n"; methodFailure=true; }
    }
    fs::path map=image; map += ".map";
    const auto m=summarize_mapfile(map);
    summary<<"\nMapfile accounting (bytes): rescued="<<m.rescued<<" bad="<<m.bad
           <<" non_trimmed="<<m.nonTrimmed<<" non_scraped="<<m.nonScraped<<" non_tried="<<m.nonTried<<"\n";
    std::string finalStatus;
    if(m.bad>0) finalStatus="CRITICAL — unrecovered source sectors remain; preserve image and mapfile";
    else if(m.nonTrimmed+m.nonScraped+m.nonTried>0) finalStatus="INCOMPLETE — mapfile still contains areas not fully recovered";
    else if(methodFailure) finalStatus="PARTIAL — imaging map has no known bad sectors, but one or more file-recovery methods failed";
    else finalStatus="RECOVERY METHODS COMPLETED — no known unreadable sectors; this is not proof every file is intact";
    summary<<"Final status: "<<finalStatus<<"\nCompleted: "<<std::time(nullptr)<<" (Unix time)\n";
    summary.close();
    std::cout<<"\ntechBrute final recovery status: "<<finalStatus<<"\nRecovery summary: "<<(reports/"RecoverySummary.txt")<<"\n";
    return (m.bad>0 || m.nonTrimmed+m.nonScraped+m.nonTried>0 || methodFailure)?3:0;
}
static void print_device_diagnostics(std::ostream& out,const Device& source,const std::vector<Device>& ds) {
    const Device* physicalPtr=nullptr;
    bool resolvedPhysical=true;
    try {
        physicalPtr=&physical_device(source,ds);
    } catch(const std::runtime_error&) {
        // Virtual block layers (loop and device-mapper) are useful diagnostic
        // targets in tests and stacked-storage setups, but are not physical disks.
        if(source.type!="loop" && source.type!="dm") throw;
        physicalPtr=&source;
        resolvedPhysical=false;
    }
    const auto& physical=*physicalPtr;
    out<<"techBrute advanced device detection\n";
    out<<"Captured: "<<std::time(nullptr)<<" (Unix time)\n";
    out<<"Requested device: "<<source.path<<"\n";
    if(resolvedPhysical) out<<"Physical device: "<<physical.path<<"\n";
    else out<<"Backing device: unresolved virtual block layer ("<<source.type<<"); physical-device SMART data is not applicable\n";
    const auto usbId=usb_hardware_identity(physical).value();
    out<<"Device type: "<<source.type<<"\nModel: "<<physical.model<<"\nVendor: "<<physical.vendor
       <<"\nSerial: "<<physical.serial<<"\nWWN: "<<physical.wwn<<"\nTransport: "<<physical.tran
       <<"\nUSB Hardware ID (VID:PID): "<<(usbId.empty()?"UNAVAILABLE / NOT USB":usbId)
       <<"\nCapacity bytes: "<<physical.size<<"\nCapacity human: "<<human_size(physical.size)
       <<"\nMajor:Minor: "<<physical.majmin<<"\nRemovable: "<<physical.rm
       <<"\nRead-only: "<<physical.ro<<"\n";
    out<<"Identity assessment: ";
    auto generic=[](std::string v) {
        std::transform(v.begin(),v.end(),v.begin(),[](unsigned char c){return (char)std::toupper(c);});
        return v.empty() || v=="UNKNOWN" || v=="USB DEVICE" || v=="DEFAULT STRING" ||
               v.rfind("DISK ",0)==0 || v=="TO BE FILLED BY O.E.M.";
    };
    if(generic(physical.model) || generic(physical.vendor) || generic(physical.serial))
        out<<"INCOMPLETE / GENERIC IDENTIFIERS — obtain the exact make/model/serial from the manufacturer if available.\n";
    else out<<"manufacturer/model/serial fields are populated; verify against the physical label.\n";
    auto health=(resolvedPhysical && (physical.type=="disk" || physical.type=="mpath"))
        ? smart_health(physical.path) : std::optional<bool>{};
    out<<"SMART overall health: ";
    if(!health) out<<"UNKNOWN or not applicable to virtual block layer\n";
    else out<<(*health?"PASSED":"FAILING")<<"\n";
    out<<"\n--- udev properties (best effort) ---\n";
    if(exists_cmd("udevadm")) {
        int st=0; auto lines=run_capture({"udevadm","info","--query=all","--name",physical.path},st);
        for(const auto& line:lines) out<<line;
        if(st!=0) out<<"udevadm query unavailable (status "<<st<<")\n";
    } else out<<"udevadm unavailable\n";
    out<<"\n--- USB topology / negotiated speed (best effort) ---\n";
    if(exists_cmd("lsusb")) {
        int st=0; auto lines=run_capture({"lsusb","-t"},st);
        for(const auto& line:lines) out<<line;
        if(st!=0) out<<"lsusb topology unavailable\n";
    } else out<<"lsusb unavailable\n";
    out<<"\n--- sysfs device attributes ---\n";
    fs::path sys=fs::path("/sys/class/block")/physical.name/"device";
    std::error_code ec;
    fs::path resolved=fs::canonical(sys,ec);
    if(!ec) {
        out<<"sysfs device path: "<<resolved<<"\n";
        for(const char* attr:{"vendor","model","rev","serial","state","speed"}) {
            std::ifstream in(resolved/attr);
            std::string value;
            if(in && std::getline(in,value)) out<<attr<<": "<<trim(value)<<"\n";
        }
    } else out<<"sysfs device metadata unavailable\n";
    out<<"\n--- SMART extended report (best effort) ---\n";
    if(exists_cmd("smartctl")) {
        int st=0; auto lines=run_capture({"smartctl","-x",physical.path},st);
        for(const auto& line:lines) out<<line;
        if(st!=0) out<<"smartctl -x returned status "<<st<<" (some bits may indicate warnings).\n";
    } else out<<"smartmontools not installed\n";
    out<<"\n--- related kernel messages (best effort) ---\n";
    if(exists_cmd("journalctl")) {
        int st=0; auto lines=run_capture({"journalctl","-k","-b","--no-pager","-o","short-iso"},st);
        size_t matched=0;
        for(const auto& line:lines) {
            if(line.find(physical.name)!=std::string::npos ||
               (!physical.serial.empty() && line.find(physical.serial)!=std::string::npos) ||
               line.find("usb")!=std::string::npos || line.find("uas")!=std::string::npos) {
                out<<line; if(++matched>=500) break;
            }
        }
        if(!matched) out<<"No matching current-boot kernel messages found (or access unavailable).\n";
    } else out<<"journalctl unavailable\n";
    out<<"\n--- partition inventory and storage layers ---\n";
    bool hasLuks=false, hasLvm=false;
    for(const auto& d:ds) if(d.type=="part" && root_disk(d,ds)==physical.majmin) {
        out<<d.path<<" size="<<human_size(d.size)<<" fstype="<<d.fstype
           <<" uuid="<<d.uuid<<" maj:min="<<d.majmin<<" mounts="<<d.mounts<<"\n";
        std::string fsType=d.fstype;
        std::transform(fsType.begin(),fsType.end(),fsType.begin(),[](unsigned char ch){return (char)std::tolower(ch);});
        if(fsType=="crypto_luks") { hasLuks=true; out<<"  DETECTED: LUKS encrypted container; do not run filesystem recovery on this layer.\n"; }
        if(fsType=="lvm2_member") { hasLvm=true; out<<"  DETECTED: LVM physical volume; inspect volume-group/logical-volume metadata before filesystem recovery.\n"; }
        if(fsType.empty() && exists_cmd("blkid")) {
            int probeStatus=0;
            auto probe=run_capture({"blkid","-p","-o","value","-s","TYPE",d.path},probeStatus);
            if(probeStatus==0 && !probe.empty()) {
                auto detected=trim(probe.front());
                if(detected=="crypto_LUKS") { hasLuks=true; out<<"  DETECTED by read-only blkid probe: LUKS encrypted container.\n"; }
                if(detected=="LVM2_member") { hasLvm=true; out<<"  DETECTED by read-only blkid probe: LVM physical volume.\n"; }
            }
        }
    }
    out<<"Storage-layer summary: LUKS="<<(hasLuks?"present":"not detected")
       <<", LVM="<<(hasLvm?"present":"not detected")
       <<". Absence of a signature is not proof that no such layer exists.\n";
    out<<"\nSafety note: identity/capacity metadata is diagnostic, not proof of genuine capacity. "
          "No destructive capacity test is run against the source device.\n";
}
static int report_device(const std::string& sourcePath,const std::optional<std::string>& outputPath) {
    auto ds=devices();
    const auto& source=find_device(ds,sourcePath);
    if(source.type!="disk" && source.type!="part" && source.type!="dm" && source.type!="loop")
        throw std::runtime_error("report requires a disk, partition, or supported virtual block device");
    if(outputPath) {
        fs::path p=*outputPath;
        if(p.empty() || p.filename().empty()) throw std::runtime_error("report output must be a file path");
        if(fs::exists(p)) throw std::runtime_error("refusing to overwrite an existing report");
        fs::path parent=p.parent_path(); if(parent.empty()) parent=".";
        if(!fs::exists(parent) || !fs::is_directory(parent)) throw std::runtime_error("report parent directory does not exist");
        std::ofstream out(p);
        if(!out) throw std::runtime_error("cannot create report file");
        print_device_diagnostics(out,source,ds);
        if(!out.good()) throw std::runtime_error("failed while writing report");
        std::cout<<"Report written: "<<p<<"\n";
    } else print_device_diagnostics(std::cout,source,ds);
    return 0;
}

static int prepare_session(const std::string& sourcePath,const std::string& recoveryRoot,bool assumeRisk=false) {
    if(geteuid()!=0) throw std::runtime_error("session preparation requires root so device identities and destination health can be verified");
    auto ds=devices();
    const auto& source=find_device(ds,sourcePath);
    if(source.type!="disk") throw std::runtime_error("session source must be a whole physical disk such as /dev/sdX");
    const auto& physical=physical_device(source,ds);
    fs::path root=recoveryRoot;
    if(!fs::exists(root) || !fs::is_directory(root))
        throw std::runtime_error("recovery root must already exist and be mounted (for example /recovery)");
    auto rootSource=findmnt_source(root);
    const auto& destination=find_device(ds,rootSource);
    if(root_disk(destination,ds)==physical.majmin)
        throw std::runtime_error("REFUSED: /recovery is on the source physical disk");
    auto health=smart_health(physical_device(destination,ds).path);
    if(health && !*health) {
        if(!assumeRisk) throw std::runtime_error("recovery destination SMART health failed; do not save recovered data there (use --assume-risk to override)");
        std::cerr<<"EXTREME RISK OVERRIDE: recovery destination SMART health is failing.\n";
    }
    if(!health) std::cerr<<"WARNING: recovery destination SMART health is unknown.\n";
    for(const auto& d:ds) {
        if((d.type=="disk" || d.type=="part") && root_disk(d,ds)==physical.majmin && !d.mounts.empty()) {
            if(!assumeRisk) throw std::runtime_error("REFUSED: source disk or a partition is mounted/in use ("+d.path+"). Boot tOS Live/tOSERK and retry (or use --assume-risk).");
            std::cerr<<"EXTREME RISK OVERRIDE: source partition is mounted/in use: "<<d.path<<"\n";
        }
    }
    std::time_t now=std::time(nullptr); std::tm local{};
    if(!localtime_r(&now,&local)) throw std::runtime_error("cannot determine local date");
    char date[16]{}; if(std::strftime(date,sizeof(date),"%Y-%m-%d",&local)==0)
        throw std::runtime_error("cannot format recovery date");
    fs::path session=root/"techBrute"/date/"dev"/source.name;
    std::error_code ec;
    fs::create_directories(session/"Images",ec); if(ec) throw std::runtime_error("cannot create Images directory: "+ec.message());
    fs::create_directories(session/"Logs",ec); if(ec) throw std::runtime_error("cannot create Logs directory: "+ec.message());
    fs::create_directories(session/"Reports",ec); if(ec) throw std::runtime_error("cannot create Reports directory: "+ec.message());
    std::cout<<"Recovery session prepared: "<<session<<"\n";
    for(const auto& reportPath:{session/"Reports"/"DeviceReport.txt",session/"Reports"/"PartitionMap.txt",session/"Logs"/"Detection.txt"}) {
        if(fs::exists(reportPath)) {
            if(!assumeRisk) throw std::runtime_error("refusing to overwrite existing session report: "+reportPath.string()+"; choose a fresh dated session root or archive the previous session");
            std::error_code removeError;
            if(!fs::remove(reportPath,removeError) || removeError) throw std::runtime_error("cannot replace existing session report: "+reportPath.string());
            std::cerr<<"EXTREME RISK OVERRIDE: replaced existing session report "<<reportPath<<"\n";
        }
    }
    std::ofstream deviceReport(session/"Reports"/"DeviceReport.txt");
    if(!deviceReport) throw std::runtime_error("cannot create DeviceReport.txt");
    print_device_diagnostics(deviceReport,source,ds);
    deviceReport.close();
    std::ofstream detection(session/"Logs"/"Detection.txt");
    if(!detection) throw std::runtime_error("cannot create Detection.txt");
    print_device_diagnostics(detection,source,ds);
    detection.close();
    size_t partitionIndex=0;
    std::ofstream mapping(session/"Reports"/"PartitionMap.txt");
    if(!mapping) throw std::runtime_error("cannot create PartitionMap.txt");
    mapping<<"techBrute partition mapping for "<<source.path<<"\n";
    for(const auto& partition:ds) {
        if(partition.type=="part" && root_disk(partition,ds)==physical.majmin) {
            ++partitionIndex;
            std::ostringstream label; label<<"par"<<partitionIndex;
            fs::path partDir=session/label.str();
            fs::create_directories(partDir/"Structure",ec);
            if(ec) throw std::runtime_error("cannot create "+partDir.string()+": "+ec.message());
            fs::create_directories(partDir/"Deep",ec);
            if(ec) throw std::runtime_error("cannot create "+partDir.string()+": "+ec.message());
            mapping<<label.str()<<" = "<<partition.path<<" | size="<<partition.size
                   <<" | fstype="<<partition.fstype<<" | uuid="<<partition.uuid
                   <<" | maj:min="<<partition.majmin<<"\n";
            std::ofstream partReport(partDir/"Detection.txt");
            if(!partReport) throw std::runtime_error("cannot create partition Detection.txt");
            partReport<<"Partition: "<<partition.path<<"\nSession directory: "<<partDir<<"\n"
                      <<"Parent physical disk: "<<physical.path<<"\n"
                      <<"Model: "<<physical.model<<"\nVendor: "<<physical.vendor
                      <<"\nSerial: "<<physical.serial<<"\nWWN: "<<physical.wwn
                      <<"\nTransport: "<<physical.tran<<"\nSize: "<<human_size(partition.size)
                      <<"\nFilesystem: "<<partition.fstype<<"\nUUID: "<<partition.uuid
                      <<"\nMountpoints: "<<partition.mounts<<"\nMajor:Minor: "<<partition.majmin<<"\n";
            std::cout<<"  "<<partDir<<" ("<<partition.path<<")\n";
        }
    }
    mapping.close();
    std::cout<<"Images: "<<(session/"Images")<<"\nLogs: "<<(session/"Logs")
             <<"\nReports: "<<(session/"Reports")<<"\n";
    std::cout<<"Advanced detection saved to Reports/DeviceReport.txt and Logs/Detection.txt.\n";
    std::cout<<"No source data was changed. Existing session files were not overwritten.\n";
    return 0;
}


static std::vector<Device> physical_disks() {
    auto ds=devices();
    std::vector<Device> out;
    for(const auto& d:ds) if(d.type=="disk") out.push_back(d);
    return out;
}
static const Device& choose_source(const std::vector<Device>& ds) {
    std::vector<const Device*> choices;
    for(const auto& d:ds) if(d.type=="disk") choices.push_back(&d);
    if(choices.empty()) throw std::runtime_error("no physical disks detected");
    std::cout<<"\nDetected storage devices:\n";
    for(size_t i=0;i<choices.size();++i) {
        const auto& d=*choices[i];
        std::cout<<"  "<<(i+1)<<") "<<d.path<<"  "<<human_size(d.size)
                 <<"  "<<d.vendor<<" "<<d.model<<"  "<<d.tran
                 <<(d.rm=="1"?" [removable]":"")<<"\n";
    }
    std::cout<<"Select a source device number (0 to cancel): ";
    size_t n=0; if(!(std::cin>>n) || n==0 || n>choices.size())
        throw std::runtime_error("device selection cancelled or invalid");
    return *choices[n-1];
}
static int recover_automatic(const std::string& sourcePath,const std::string& root,bool assumeRisk=false);

static int interactive() {
    auto ds=devices();
    const auto& src=choose_source(ds);
    std::cout<<"\nSelected "<<src.path<<" ("<<human_size(src.size)<<")\n"
             <<"  1) Scan and generate diagnostics\n"
             <<"  2) Recover (create/resume a disk image)\n"
             <<"  0) Cancel\nChoice: ";
    int choice=0; if(!(std::cin>>choice) || choice==0) return 1;
    if(choice==1) return report_device(src.path,std::nullopt);
    if(choice!=2) throw std::runtime_error("invalid workflow selection");
    std::string root;
    std::cout<<"Recovery destination root [ /recovery ]: ";
    std::getline(std::cin>>std::ws,root);
    if(root.empty()) root="/recovery";
    return recover_automatic(src.path,root);
}
static int recover_automatic(const std::string& sourcePath,const std::string& root,bool assumeRisk) {
    auto ds=devices();
    const auto& src=find_device(ds,sourcePath);
    if(src.type!="disk") throw std::runtime_error("recover currently expects a whole physical disk; use scan for partition-level diagnostics");
    int prep=prepare_session(src.path,root,assumeRisk);
    if(prep!=0) return prep;
    std::time_t now=std::time(nullptr); std::tm local{};
    if(!localtime_r(&now,&local)) throw std::runtime_error("cannot determine local date");
    char date[16]{}; std::strftime(date,sizeof(date),"%Y-%m-%d",&local);
    fs::path image=fs::path(root)/"techBrute"/date/"dev"/src.name/"Images"/(src.name+".img");
    int imageStatus=rescue(src.path,image.string(),false,assumeRisk);
    if(imageStatus!=0) return imageStatus;
    fs::path session=image.parent_path().parent_path();
    fs::path partitionReport=session/"Reports"/"ImagePartitionMap.txt";
    std::cout<<"Imaging completed. Discovering partition offsets from the image...\n";
    int mapStatus=discover_image_partitions(image.string(),partitionReport.string());
    if(mapStatus!=0) std::cerr<<"Partition discovery did not identify a supported partition table; attempting whole-image recovery methods.\n";
    const int recoveryStatus=run_full_recovery_methods(image.string(),session,assumeRisk);
    return recoveryStatus!=0 ? recoveryStatus : mapStatus;
}
static int launch_gui() {
    if(!exists_cmd("techbrute-gui"))
        throw std::runtime_error("the full graphical frontend is not built/installed yet; -g is reserved for the shared-engine GUI and will not silently fall back to a different interface");
    return command({"techbrute-gui"});
}

static int port_request(const std::string& port,const std::string& operation) {
    if(!std::regex_match(port,std::regex("[0-9]+-[0-9]+(\\.[0-9]+)*")))
        throw std::runtime_error("invalid Linux USB port identifier");
    static const std::vector<std::string> allowed={"STATUS","DISABLE_PORT","ENABLE_PORT","RESET_PORT","REENUMERATE"};
    if(std::find(allowed.begin(),allowed.end(),operation)==allowed.end())
        throw std::runtime_error("unsupported port operation");
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);
    if(fd<0) throw std::runtime_error("cannot create port broker socket");
    sockaddr_un addr{};addr.sun_family=AF_UNIX;
    const char* path="/run/techbrute/techportbroker.sock";
    std::strncpy(addr.sun_path,path,sizeof(addr.sun_path)-1);
    if(connect(fd,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))!=0) {
        const std::string why=strerror(errno);close(fd);
        throw std::runtime_error("cannot connect to techPortBroker: "+why);
    }
    const std::string request="REQUEST "+port+" "+operation;
    if(send(fd,request.data(),request.size(),MSG_NOSIGNAL)!=static_cast<ssize_t>(request.size())) {
        close(fd);throw std::runtime_error("failed to send request to techPortBroker");
    }
    char response[1024]{};const ssize_t n=recv(fd,response,sizeof(response)-1,0);close(fd);
    if(n<=0) throw std::runtime_error("techPortBroker returned no response");
    std::string result(response,static_cast<size_t>(n));std::cout<<result<<"\n";
    return result.rfind("DENIED",0)==0||result.rfind("ERROR",0)==0?3:0;
}
static void usage() {
    std::cout<<"techBrute — automatic storage detection and data recovery\n\n"
      <<"Usage:\n  sudo techBrute                 (auto-detect and interactive workflow)\n  sudo techBrute recover [/dev/sdX] [recovery-root] [--assume-risk]\n  sudo techBrute sanitize /dev/sdX|/dev/sdX1 [--method auto|crypto|block|secure-discard] [--dry-run|--execute] [--safe-mode]\n  sudo techBrute scan [/dev/sdX]\n  sudo techBrute resume /dev/sdX /path/disk.img\n  techbrute status /path/disk.img\n  sudo techBrute ptemp-plan [timing options] (internal planner)\n  sudo techBrute desv-assess --disk /dev/nvme0n1 (--required-bytes N | --tre-root PATH)\n  techbrute partition-map /path/disk.img [report.txt]\n  sudo techBrute -g              (full graphical interface)\n  techbrute inventory\n  techbrute device-state /dev/sdX [expected-VID:PID]\n  sudo techbrute port-request 1-2 STATUS|DISABLE_PORT|ENABLE_PORT|RESET_PORT|REENUMERATE\n  techbrute health /dev/sdX\n  techbrute report /dev/sdX [report.txt]\n  sudo techbrute prepare-session /dev/sdX /recovery\n"
      <<"  techbrute rescue-image /dev/sdX /path/on/other-drive/disk.img\n"
      <<"  techbrute filesystem-info /path/disk.img [partition-start-sector]\n"
      <<"  sudo techbrute structure-rescue /path/disk.img /mnt/healthy/recovered [deleted|allocated|all] [partition-start-sector]\n"
      <<"  sudo techbrute deep-rescue /path/disk.img /mnt/healthy/empty-carve-dir\n\n"
      <<"filesystem-info and structure-rescue use The Sleuth Kit for partition and filesystem metadata.\n"
      <<"deep-rescue uses PhotoRec signature carving when filesystem metadata is damaged.\n"
      <<"rescue-image uses GNU ddrescue with a persistent .map file. It refuses\n"
      <<"same-physical-disk destinations and existing output files. No filesystem\n"
      <<"repair, formatting, or source writes are performed.\n";
}

static int ptemp_plan(int argc,char** argv) {
    try {
        std::map<std::string,std::string> a;
        for(int i=2;i<argc;i++) {
            std::string k=argv[i];
            if(k=="--help"||k=="-h") {
                std::cout<<"techBrute ptemp-plan --tre-root /path/to/tRE --erase-at-percent P --seconds-per-percent S --setup-seconds N --copy-seconds N --verify-seconds N --attempt-seconds N --handoff-seconds N\n";
                return 0;
            }
            if(k.rfind("--",0)!=0||i+1>=argc) throw std::runtime_error("expected --option value");
            if(!a.emplace(k,argv[++i]).second) throw std::runtime_error("duplicate option "+k);
        }
        auto val=[&](const std::string& k) {
            auto i=a.find(k); if(i==a.end()) throw std::runtime_error("missing "+k);
            std::size_t n=0; double v=std::stod(i->second,&n);
            if(n!=i->second.size()||!std::isfinite(v)||v<0) throw std::runtime_error("invalid "+k);
            return v;
        };
        const double erase=val("--erase-at-percent"), rate=val("--seconds-per-percent");
        const double setup=val("--setup-seconds"), copy=val("--copy-seconds");
        const double verify=val("--verify-seconds"), attempt=val("--attempt-seconds");
        const double handoff=val("--handoff-seconds");
        auto rootIt=a.find("--tre-root");
        if(rootIt==a.end()) throw std::runtime_error("missing --tre-root (mountpoint of the internal tRE filesystem)");
        struct statvfs treFs{};
        if(::statvfs(rootIt->second.c_str(),&treFs)!=0)
            throw std::runtime_error("cannot determine tRE filesystem capacity");
        const unsigned long long treBytes=static_cast<unsigned long long>(treFs.f_blocks)*treFs.f_frsize;
        constexpr unsigned long long mib=1024ULL*1024ULL, granularity=16ULL*mib;
        const unsigned long long reserve=std::max(64ULL*mib,treBytes/20ULL);
        const unsigned long long rawTarget=treBytes+reserve;
        const unsigned long long targetBytes=((rawTarget+granularity-1)/granularity)*granularity;
        if(erase>100||rate<=0) throw std::runtime_error("erase percentage must be <=100 and seconds-per-percent must be >0");
        constexpr double tries=15, margin=30, lead=15;
        const double retry=tries*attempt, total=setup+copy+verify+retry+handoff+margin+lead;
        const double trigger=erase-total/rate;
        std::cout<<std::fixed<<std::setprecision(2)
                 <<"PTEMP PLAN (INTERNAL tRE COPY)\nsource=internal_tRE\ndestination=/ptemp\nerk_copy=NOT_REQUIRED_EXTERNAL\nmigration_scope=COMPLETE_tRE_FILESYSTEM_TREE_ONLY\n"
                 <<"tre_filesystem_capacity_bytes="<<treBytes<<"\nptemp_target_capacity_bytes="<<targetBytes<<"\nptemp_capacity_overhead_bytes="<<(targetBytes-treBytes)<<"\n"
                 <<"sizing_rule=TRE_CAPACITY_PLUS_MAX_5_PERCENT_OR_64_MIB_ROUNDED_UP_TO_16_MIB\n"
                 <<"attempts=15\nattempt_budget_seconds="<<retry<<"\n"
                 <<"setup_seconds="<<setup<<"\ncopy_seconds="<<copy<<"\n"
                 <<"verification_seconds="<<verify<<"\nhandoff_seconds="<<handoff<<"\n"
                 <<"handoff_lead_seconds=15.00\npreparation_margin_seconds=30.00\n"
                 <<"total_required_seconds="<<total<<"\nsanitize_rate_seconds_per_percent="<<rate
                 <<"\nestimated_trigger_percent="<<trigger<<"\n";
        if(trigger<0) { std::cout<<"result=INSUFFICIENT_ESTIMATED_WINDOW\naction=DO_NOT_ATTEMPT\n"; return 2; }
        std::cout<<"result=TIMING_WINDOW_CALCULATED_NOT_VERIFIED\naction=NO_COPY_OR_HANDOFF_PERFORMED_BY_PLANNER\n";
        return 0;
    } catch(const std::exception& e) { std::cerr<<"techBrute ptemp-plan: "<<e.what()<<"\n"; return 2; }
}

int main(int argc,char** argv) {
    try {
        if(argc<2) return interactive();
        std::string cmd=argv[1];
        if(cmd=="--help" || cmd=="-h" || cmd=="help") { usage(); return 0; }
        if(cmd=="-g" || cmd=="--gui") return launch_gui();
        if(cmd=="sanitize") return techbrute::sanitize(argc,argv);
        if(cmd=="ptemp-plan") return ptemp_plan(argc,argv);
        if(cmd=="desv-assess") return techbrute_desv_assess(argc,argv);
        if(cmd=="inventory") return inventory();
        if(cmd=="port-request" && argc==4) return port_request(argv[2],argv[3]);
        if(cmd=="port-request") throw std::runtime_error("usage: sudo techbrute port-request 1-2 STATUS|DISABLE_PORT|ENABLE_PORT|RESET_PORT|REENUMERATE");
        if(cmd=="device-state" && (argc==3 || argc==4)) return device_state(argv[2],argc==4?std::optional<std::string>(argv[3]):std::nullopt);
        if(cmd=="device-state") throw std::runtime_error("usage: techbrute device-state /dev/sdX [expected-VID:PID]");
        if(cmd=="scan" && argc==2) { auto ds=devices(); const auto& src=choose_source(ds); return report_device(src.path,std::nullopt); }
        if(cmd=="scan" && argc==3) return report_device(argv[2],std::nullopt);
        if(cmd=="recover") {
            bool assumeRisk=false; std::vector<std::string> positional;
            for(int i=2;i<argc;++i) { if(std::string(argv[i])=="--assume-risk") assumeRisk=true; else positional.emplace_back(argv[i]); }
            if(positional.size()>2) throw std::runtime_error("usage: sudo techBrute recover [/dev/sdX] [recovery-root] [--assume-risk]");
            if(assumeRisk && !techbrute::authorize_assume_risk()) return 77;
            if(positional.empty()) { auto ds=devices(); const auto& src=choose_source(ds); return recover_automatic(src.path,"/recovery",assumeRisk); }
            return recover_automatic(positional[0],positional.size()==2?positional[1]:"/recovery",assumeRisk);
        }
        if(cmd=="resume" && argc==4) return rescue(argv[2],argv[3],true);
        if(cmd=="resume") throw std::runtime_error("usage: sudo techbrute resume /dev/sdX /recovery/path/disk.img (requires the matching .map and .techbrute-source files)");
        if(cmd=="partition-map" && (argc==3 || argc==4)) return discover_image_partitions(argv[2],argc==4?std::optional<std::string>(argv[3]):std::nullopt);
        if(cmd=="status" && argc==3) return session_status(argv[2]);
        if(cmd=="status") throw std::runtime_error("usage: techbrute status /recovery/path/disk.img");
        if(cmd=="prepare-session" && argc==4) return prepare_session(argv[2],argv[3]);
        if(cmd=="health" && argc==3) return health(argv[2]);
        if(cmd=="report" && (argc==3 || argc==4)) return report_device(argv[2],argc==4?std::optional<std::string>(argv[3]):std::nullopt);
        if(cmd=="rescue-image" && argc==4) return rescue(argv[2],argv[3]);
        if(cmd=="inspect-image" && argc==3) return inspect_image(argv[2]);
        if(cmd=="filesystem-info" && (argc==3 || argc==4)) return filesystem_info(argv[2],argc==4?std::optional<std::string>(argv[3]):std::nullopt);
        if(cmd=="structure-rescue" && argc>=4 && argc<=6) return structure_rescue(argv[2],argv[3],argc>=5?argv[4]:"deleted",argc==6?std::optional<std::string>(argv[5]):std::nullopt);
        if(cmd=="deep-rescue" && argc==4) return deep_rescue(argv[2],argv[3]);
        usage(); return 2;
    } catch(const std::exception& e) { std::cerr<<"techBrute: "<<e.what()<<"\n"; return 2; }
}
