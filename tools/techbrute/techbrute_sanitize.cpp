#include <algorithm>
#include <cerrno>
#include <cstring>
#include <cstdio>
#include <chrono>
#include <cctype>
#include <filesystem>
#include <iostream>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <poll.h>
#include <signal.h>
#include <vector>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include "techbrute_partition_sanitize.h"
#include "techbrute_desv.h"
namespace fs=std::filesystem;
namespace {
struct R{int rc;std::string out;};
R run(std::vector<std::string> a,std::chrono::milliseconds timeout=std::chrono::seconds(60)){
 int p[2];if(pipe(p))throw std::runtime_error("pipe failed");pid_t c=fork();if(c<0){close(p[0]);close(p[1]);throw std::runtime_error("fork failed");}
 if(!c){setpgid(0,0);dup2(p[1],1);dup2(p[1],2);close(p[0]);close(p[1]);std::vector<char*>v;for(auto&s:a)v.push_back(s.data());v.push_back(nullptr);execvp(v[0],v.data());int e=errno;dprintf(2,"%s: %s\n",a[0].c_str(),strerror(e));_exit(127);}
 setpgid(c,c);close(p[1]);std::string o;char b[4096];bool eof=false,timedOut=false;auto deadline=std::chrono::steady_clock::now()+timeout;
 while(!eof){
  pollfd fd{p[0],POLLIN|POLLHUP,0};int ready=poll(&fd,1,250);
  if(ready<0&&errno==EINTR)continue;
  if(ready<0){kill(-c,SIGKILL);timedOut=true;break;}
  if(ready>0&&(fd.revents&(POLLIN|POLLHUP|POLLERR))){
   ssize_t n=read(p[0],b,sizeof b);
   if(n>0){if(o.size()<1024*1024)o.append(b,std::min<std::size_t>((std::size_t)n,1024*1024-o.size()));}
   else if(n==0)eof=true;
   else if(errno!=EINTR){kill(-c,SIGKILL);timedOut=true;break;}
  }
  if(std::chrono::steady_clock::now()>deadline){kill(-c,SIGKILL);timedOut=true;break;}
 }
 if(timedOut){while(read(p[0],b,sizeof b)>0){}}
 close(p[0]);int st=0;while(waitpid(c,&st,0)<0&&errno==EINTR){}
 if(timedOut)return{124,o+"\ncommand timed out; process group was terminated"};
 return{WIFEXITED(st)?WEXITSTATUS(st):128,o};
}
std::string failure_detail(const R& r,const std::string& tool){
 std::string detail=r.out;
 while(!detail.empty()&&(detail.back()=='\n'||detail.back()=='\r'))detail.pop_back();
 if(detail.empty())detail=tool+" exited with status "+std::to_string(r.rc)+" without diagnostic output";
 return detail;
}
std::runtime_error drive_lost(const std::string& cause){
 return std::runtime_error("DRIVE COMMUNICATION LOST\n\nCause: "+cause+
  "\n\nThe sanitize executor or drive communication path is unavailable.\n"
  "Drive status polling has stopped.\n"
  "The drive may still be sanitizing internally.\n"
  "Sanitize completion: UNKNOWN.\n"
  "No power-off, reset, re-enumeration, or sanitize retry will be attempted.\n"
  "Do not retry blindly.");
}
std::string fld(const std::string&s,const std::string&k){auto p=s.find(k+"=\"");if(p==s.npos)return{};p+=k.size()+2;auto e=s.find('"',p);return e==s.npos?"":s.substr(p,e-p);}
std::string low(std::string s){for(char&c:s)c=(char)std::tolower((unsigned char)c);return s;}
std::string nvme_ctrl(const std::string&s){std::smatch m;if(std::regex_match(s,m,std::regex(R"(^(/dev/nvme[0-9]+)n[0-9]+$)")))return m[1];return{};}
bool scsi_sanitize_supported(const std::string&d,int sa){
 auto r=run({"sg_opcodes","--opcode=0x48","--sa="+std::to_string(sa),d});
 return r.rc==0 && r.out.find("Command supported")!=std::string::npos;
}
void wait_nvme(const std::string&d,int pass){
 bool sawInProgress=false;
 auto end=std::chrono::steady_clock::now()+std::chrono::hours(24);
 for(;;){auto r=run({"nvme","sanitize-log","-H",d});std::smatch m;
  if(r.rc)throw drive_lost(failure_detail(r,"nvme"));
  if(!std::regex_search(r.out,m,std::regex(R"(Sanitize Status\s*\(SSTAT\)\s*:\s*0x([0-9a-fA-F]+))",std::regex::icase)))
   throw drive_lost("nvme sanitize-log returned no recognizable SSTAT field: "+failure_detail(r,"nvme"));
  int s=std::stoi(m[1],nullptr,16);int state=s&7;if(state==2)sawInProgress=true;if(state==1&&sawInProgress){std::cout<<"NVMe reports sanitize pass "<<pass<<" complete (SSTAT=0x"<<std::hex<<s<<std::dec<<").\n";return;}
  if(state==3)throw std::runtime_error("NVMe reports sanitize failure");
  if(std::chrono::steady_clock::now()>end)throw std::runtime_error("NVMe sanitize timed out; device may still be sanitizing");
  std::cout<<"NVMe sanitize pass "<<pass<<" in progress; checking again in 1 second.\n";std::this_thread::sleep_for(std::chrono::seconds(1));
 }
}
void wait_ata(const std::string&d,int pass){
 bool sawInProgress=false;
 auto end=std::chrono::steady_clock::now()+std::chrono::hours(24);
 for(;;){auto r=run({"hdparm","--sanitize-status",d});auto s=low(r.out);if(r.rc)throw drive_lost(failure_detail(r,"hdparm"));
  if(s.find("sanitize")!=s.npos&&(s.find("progress")!=s.npos||s.find("in process")!=s.npos))sawInProgress=true;
  if(s.find("last sanitize operation completed without error")!=s.npos&&sawInProgress){std::cout<<"ATA reports sanitize pass "<<pass<<" completed without error.\n";return;}
  if(s.find("sanitize operation failed")!=s.npos)throw std::runtime_error("ATA reports sanitize failure: "+r.out);
  if(std::chrono::steady_clock::now()>end)throw std::runtime_error("ATA sanitize timed out; device may still be sanitizing");
  std::cout<<"ATA sanitize pass "<<pass<<" in progress; checking again in 1 second.\n";std::this_thread::sleep_for(std::chrono::seconds(1));
 }
}
// Resolve the USB downstream port from sysfs. The broker revalidates topology,
// individual switching support and its independent sensor policy.
std::string usb_port_for(const fs::path& dev){
 std::error_code ec;
 fs::path p=fs::canonical(fs::path("/sys/class/block")/dev.filename()/"device",ec);
 if(ec)return{};
 for(;!p.empty()&&p!=p.root_path();p=p.parent_path()){
  if(fs::exists(p/"idVendor")&&fs::exists(p/"idProduct")){
   const std::string port=p.filename().string();
   if(std::regex_match(port,std::regex("[0-9]+-[0-9]+(\\.[0-9]+)*")))return port;
   return{};
  }
 }
 return{};
}
std::string broker_disable(const std::string& port){
 int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);
 if(fd<0)return std::string("cannot create broker socket: ")+strerror(errno);
 sockaddr_un addr{};addr.sun_family=AF_UNIX;
 const char* socket_path="/run/techbrute/techportbroker.sock";
 std::strncpy(addr.sun_path,socket_path,sizeof(addr.sun_path)-1);
 if(connect(fd,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))!=0){
  std::string why=strerror(errno);close(fd);return "cannot connect to techPortBroker: "+why;
 }
 const std::string request="REQUEST "+port+" DISABLE_PORT";
 if(send(fd,request.data(),request.size(),MSG_NOSIGNAL)!=static_cast<ssize_t>(request.size())){
  std::string why=strerror(errno);close(fd);return "cannot send DISABLE_PORT request: "+why;
 }
 char response[1024]{};ssize_t n=recv(fd,response,sizeof(response)-1,0);close(fd);
 if(n<=0)return "techPortBroker returned no response";
 return std::string(response,static_cast<size_t>(n));
}
void post_sanitize_disconnect(const fs::path& dev,const std::string& transport){
 if(transport=="usb"){
  const std::string port=usb_port_for(dev);
  if(port.empty()){
   std::cerr<<"POST-SANITIZE: USB port topology could not be verified. Use the operating system safe-removal procedure before unplugging.\n";
   return;
  }
  std::cout<<"Sanitize is verified complete. Requesting USB port power-off through techPortBroker (port "<<port<<")...\n";
  const std::string response=broker_disable(port);
  std::cout<<"techPortBroker: "<<response<<"\n";
  if(response.rfind("ACK PORT_POWER_DISABLED_AND_VERIFIED",0)!=0&&response.rfind("ACK PORT_ALREADY_DISABLED",0)!=0)
   std::cerr<<"WARNING: USB power-off was not verified. Do not unplug until the OS reports the drive safely removable.\n";
  return;
 }
 if(transport=="sata"||transport=="ata"||transport=="nvme"||transport=="sas"||transport=="scsi"){
  std::cerr<<"\nPHYSICAL DRIVE ACCESS REQUIRED\n"
           <<"Sanitization is verified complete, but this drive is connected internally via "<<transport<<".\n"
           <<"Shut the computer down completely before opening the computer/enclosure and disconnecting the drive.\n"
           <<"Do not disconnect internal power or data connections while the computer is running.\n";
 }
}
}
namespace techbrute {
int sanitize(int argc,char**argv){
 if(geteuid()!=0)throw std::runtime_error("sanitize requires root; run with sudo");
 if(argc<3)throw std::runtime_error("usage: sudo techBrute sanitize /dev/sdX [--method auto|crypto|block] [--dry-run|--execute] [--auto-disconnect] [--multi-pass (two passes)]");
 std::string path=argv[2],method="auto";bool execute=false,safeMode=false,autoDisconnect=false,multiPass=false;
 for(int i=3;i<argc;i++){std::string a=argv[i];if(a=="--execute")execute=true;else if(a=="--dry-run")execute=false;else if(a=="--safe-mode")safeMode=true;else if(a=="--auto-disconnect")autoDisconnect=true;else if(a=="--multi-pass")multiPass=true;else if(a=="--method"&&i+1<argc)method=argv[++i];else throw std::runtime_error("unknown sanitize option: "+a);}
 if(method!="auto"&&method!="crypto"&&method!="block"&&method!="secure-discard")throw std::runtime_error("--method must be auto, crypto, block, or secure-discard");
 std::error_code ec;auto dev=fs::canonical(path,ec);struct stat st{};if(ec||stat(dev.c_str(),&st)||!S_ISBLK(st.st_mode))throw std::runtime_error("target must be an existing whole block device");
 auto inv=run({"lsblk","-P","-b","-o","PATH,TYPE,MODEL,SERIAL,TRAN,RO,MAJ:MIN,SIZE",dev.string()});if(inv.rc)throw std::runtime_error("lsblk failed");
 std::istringstream rows(inv.out);std::string row,type,model,serial,tran,ro,mm,size;
 while(std::getline(rows,row))if(fld(row,"PATH")==dev.string()){type=fld(row,"TYPE");model=fld(row,"MODEL");serial=fld(row,"SERIAL");tran=low(fld(row,"TRAN"));ro=fld(row,"RO");mm=fld(row,"MAJ:MIN");size=fld(row,"SIZE");break;}
 if(type=="part") return sanitize_partition(dev.string(),argc,argv);
 if(type!="disk")throw std::runtime_error("target must be a whole disk or a directly addressable partition");
 if(method=="secure-discard")throw std::runtime_error("--method secure-discard is partition-only; whole drives use controller-native sanitize");
 if(ro!="0")throw std::runtime_error("target is read-only or its writable state cannot be verified");
 if(serial.empty())throw std::runtime_error("device serial unavailable; refusing destructive operation without stable identity");
 bool scsiTransport=(tran=="usb"||tran=="sas"||tran=="scsi");
 if(tran!="nvme"&&tran!="sata"&&tran!="ata"&&!scsiTransport)throw std::runtime_error("unsupported or unverified transport '"+tran+"'; no weaker erase fallback");
 auto root=run({"findmnt","-n","-o","SOURCE","/"});if(root.rc||root.out.empty())throw std::runtime_error("cannot identify running system device; refusing sanitize");
 auto rootdev=root.out.substr(0,root.out.find_first_of("\r\n"));
 auto ta=run({"lsblk","-s","-nrpo","MAJ:MIN",dev.string()});auto ra=run({"lsblk","-s","-nrpo","MAJ:MIN",rootdev});if(ta.rc||ra.rc)throw std::runtime_error("cannot resolve physical ancestry; refusing sanitize");
 std::istringstream ti(ta.out),ri(ra.out);std::vector<std::string> ids;std::string id;while(ti>>id)ids.push_back(id);bool systemTarget=false;while(ri>>id)if(std::find(ids.begin(),ids.end(),id)!=ids.end())systemTarget=true;
 if(systemTarget&&multiPass)throw std::runtime_error("OPERATION FORBIDDEN: --multi-pass is prohibited on the main/system drive. This restriction cannot be overridden.");
 if(systemTarget){
  auto exeSource=run({"findmnt","-n","-o","SOURCE","-T","/proc/self/exe"});
  bool bruteOnTarget=false;
  if(!exeSource.rc&&!exeSource.out.empty()){
   auto exePath=exeSource.out.substr(0,exeSource.out.find_first_of("\r\n"));
   auto exeAnc=run({"lsblk","-s","-nrpo","MAJ:MIN",exePath});
   if(!exeAnc.rc){std::istringstream ei(exeAnc.out);std::string e;while(ei>>e)if(std::find(ids.begin(),ids.end(),e)!=ids.end())bruteOnTarget=true;}
  }
  std::cerr<<"\n============================================================\n"
           <<"                 SYSTEM DRIVE DETECTED\n"
           <<"============================================================\n"
           <<"Target specifications:\n"
           <<"  Device:       "<<dev<<"\n"
           <<"  Model:        "<<(model.empty()?"Unknown":model)<<"\n"
           <<"  Serial:       "<<serial<<"\n"
           <<"  Transport:    "<<(tran.empty()?"Unknown":tran)<<"\n"
           <<"  Capacity:     "<<(size.empty()?"Unknown":size+" bytes")<<"\n"
           <<"  Root device:  YES\n"
           <<"  System disk:  YES\n"
           <<"  techBrute on target: "<<(bruteOnTarget?"YES":"NO / could not verify")<<"\n\n"
           <<"WARNING: SYSTEM DRIVE SANITIZATION\n"
           <<"This drive hosts the running operating system. Sanitizing it can permanently destroy the OS,\n"
           <<"immediately crash or freeze the system, destroy partitions and data, and make the system\n"
           <<"unbootable. This operation is irreversible.\n"
           <<"\nTHIS IS THE FOLLOWING CONSEQUENCE OF THIS OPERATION:\n"
           <<"  - The running operating system may crash or become unusable during sanitization.\n"
           <<"  - hdparm or nvme-cli and their supporting runtime files may become inaccessible.\n"
           <<"  - Drive communication and sanitize-status polling may be lost.\n"
           <<"  - The drive may continue its firmware operation, but completion may become UNKNOWN\n"
           <<"    until communication is restored and the device status is checked.\n"
           <<"  - The system may become unbootable and its data may be permanently destroyed.\n";
  if(bruteOnTarget) {
   // techDESV is automatic; never ask the user to launch a diagnostic command.
   // Its current assessment is deliberately read-only and cannot authorize
   // writes during controller-native sanitize. Until a device-specific,
   // documented safe-range contract and an independently bootable recovery
   // handoff exist, an actual system-drive sanitize must fail closed here.
   const int desvResult=techbrute_desv_auto_assess(dev.string(), "/techRecovery");
   if(execute) {
    throw std::runtime_error(
      "SYSTEM-DRIVE SANITIZE BLOCKED: automatic techDESV cannot yet prove a "
      "sanitize-safe destination or complete a verified tRE-to-/ptemp handoff "
      "(assessment exit "+std::to_string(desvResult)+"). No sanitize command was issued. "
      "Use an independent external recovery environment, or wait for supported "
      "device-level safe-range verification and recovery handoff implementation.");
   }
  }
  if(bruteOnTarget)std::cerr<<"CRITICAL: techBrute itself is running from this drive. Erasing it while the\n"
                              <<"program and its supporting files are in use may corrupt the whole disk,\n"
                              <<"not merely interrupt techBrute.\n";
  std::cerr<<"============================================================\n";
  if(execute&&!authorize_system_sanitize(safeMode))throw std::runtime_error("system drive authorization failed; sanitize cancelled");
 }
 auto mp=run({"lsblk","-nrpo","MOUNTPOINT",dev.string()});if(mp.rc)throw std::runtime_error("cannot verify mount state");std::istringstream mi(mp.out);std::string ml;while(std::getline(mi,ml))if(!ml.empty()&&!systemTarget)throw std::runtime_error("target or a child partition is mounted; unmount all partitions first");
 auto holders=fs::path("/sys/class/block")/dev.filename()/"holders";if(fs::exists(holders)&&fs::directory_iterator(holders)!=fs::directory_iterator()&&!systemTarget)throw std::runtime_error("target has active RAID/device-mapper holders");
 std::string controller=dev.string(),chosen,desc;
 if(tran=="nvme"){
  controller=nvme_ctrl(dev.string());if(controller.empty())throw std::runtime_error("cannot map NVMe namespace to controller");
  auto rootPaths=run({"lsblk","-s","-nrpo","PATH",rootdev});if(rootPaths.rc)throw std::runtime_error("cannot inspect running system's NVMe controller ancestry");
  std::istringstream roots(rootPaths.out);std::string rp;while(roots>>rp)if(nvme_ctrl(rp)==controller&&!systemTarget)throw std::runtime_error("REFUSED: target NVMe controller also hosts the running system/root namespace");
  auto all=run({"lsblk","-P","-o","PATH,TYPE,TRAN,MOUNTPOINTS"});if(all.rc)throw std::runtime_error("cannot enumerate all NVMe namespaces before sanitize");
  std::istringstream allRows(all.out);std::string ar;while(std::getline(allRows,ar)){auto p=fld(ar,"PATH");if(nvme_ctrl(p)==controller&&!fld(ar,"MOUNTPOINTS").empty()&&!systemTarget)throw std::runtime_error("REFUSED: another namespace on this NVMe controller is mounted ("+p+")");}
  auto c=run({"nvme","id-ctrl","-H",controller});std::smatch m;if(c.rc||!std::regex_search(c.out,m,std::regex(R"(sanicap\s*:\s*0x([0-9a-fA-F]+))")))throw std::runtime_error("NVMe SANICAP unavailable; install nvme-cli");
  unsigned cap=std::stoul(m[1],nullptr,16);bool cr=cap&1,bl=cap&2;if(method=="crypto"&&!cr)throw std::runtime_error("NVMe Crypto Erase unsupported");if(method=="block"&&!bl)throw std::runtime_error("NVMe Block Erase unsupported");
  chosen=(method=="crypto"||(method=="auto"&&cr))?"crypto":"block";if(chosen=="block"&&!bl)throw std::runtime_error("NVMe has no supported sanitize method");desc="NVMe Sanitize "+chosen;
 }else if(tran=="sata"||tran=="ata"){
  auto c=run({"hdparm","-I",dev.string()});auto x=low(c.out);if(c.rc||x.find("sanitize device feature set")==x.npos)throw std::runtime_error("ATA Sanitize Device feature set unavailable; install hdparm");
  bool cr=x.find("crypto scramble")!=x.npos||x.find("crypto_scramble")!=x.npos,bl=x.find("block erase")!=x.npos||x.find("block_erase")!=x.npos;if(method=="crypto"&&!cr)throw std::runtime_error("ATA Crypto Scramble unsupported");if(method=="block"&&!bl)throw std::runtime_error("ATA Block Erase unsupported");
  chosen=(method=="crypto"||(method=="auto"&&cr))?"crypto":"block";if(chosen=="block"&&!bl)throw std::runtime_error("ATA has no supported sanitize method");desc="ATA Sanitize "+chosen;
 }else{
  // SCSI SANITIZE is the only supported USB/SAS path. Never fall back to host writes.
  auto inq=run({"sg_inq",dev.string()});if(inq.rc)throw std::runtime_error("SCSI INQUIRY/pass-through unavailable; install sg3-utils or use a direct SCSI device");
  if(low(inq.out).find("peripheral device type: disk")==std::string::npos)throw std::runtime_error("SCSI target does not identify itself as a direct-access disk; refusing sanitize");
  bool cr=scsi_sanitize_supported(dev.string(),3),bl=scsi_sanitize_supported(dev.string(),2);
  if(method=="crypto"&&!cr)throw std::runtime_error("SCSI Crypto Erase SANITIZE service action is not advertised through this device/bridge");
  if(method=="block"&&!bl)throw std::runtime_error("SCSI Block Erase SANITIZE service action is not advertised through this device/bridge");
  chosen=(method=="crypto"||(method=="auto"&&cr))?"crypto":"block";
  if(chosen=="block"&&!bl)throw std::runtime_error("SCSI device does not advertise a supported SANITIZE erase action; USB flash drives commonly lack this capability");
  desc="SCSI SANITIZE "+chosen+(tran=="usb"?" (USB mass-storage pass-through)":"");
 }
 std::cout<<"Target: "<<dev<<" ("<<model<<")\nSerial: "<<serial<<"\nTransport: "<<tran<<"\nMethod: "<<desc<<"\nPasses: "<<(multiPass?2:1)<<"\nThis SANITIZE operation targets the entire device, including all partitions/namespaces.\n"<<"Automatic USB port power-off: "<<(autoDisconnect?"OPTED IN":"disabled (default)")<<"\n";
 if(!execute){std::cout<<"DRY RUN: no erase command sent. Add --execute and type SANITIZE "<<dev.string()<<" "<<serial<<" to proceed.\n";return 0;}
 std::cerr<<"First confirmation — type exactly SANITIZE "<<dev.string()<<" "<<serial<<":\n> "<<std::flush;std::string confirm;if(!std::getline(std::cin,confirm)||confirm!="SANITIZE "+dev.string()+" "+serial)throw std::runtime_error("device confirmation mismatch; cancelled");
 std::cerr<<"Final confirmation — type exactly: I understand this will permanently erase all data on this drive\n> "<<std::flush;std::string phraseConfirm;if(!std::getline(std::cin,phraseConfirm)||phraseConfirm!="I understand this will permanently erase all data on this drive")throw std::runtime_error("confirmation phrase mismatch; sanitize cancelled");
 const int passes=multiPass?2:1;
 for(int pass=1;pass<=passes;++pass){
  std::cout<<"Starting sanitize pass "<<pass<<" of "<<passes<<" using the same controller-native method.\n";
  R start;
  if(tran=="nvme"){start=run({"nvme","sanitize",controller,std::string("--sanact=")+(chosen=="crypto"?"4":"2")});if(start.rc)throw drive_lost("NVMe sanitize command returned status "+std::to_string(start.rc)+": "+failure_detail(start,"nvme"));std::cout<<start.out;wait_nvme(controller,pass);}
  else if(tran=="sata"||tran=="ata"){start=run({"hdparm","--yes-i-know-what-i-am-doing",chosen=="crypto"?"--sanitize-crypto-scramble":"--sanitize-block-erase",dev.string()});if(start.rc)throw drive_lost("ATA sanitize command returned status "+std::to_string(start.rc)+": "+failure_detail(start,"hdparm"));std::cout<<start.out;wait_ata(dev.string(),pass);}
  else{start=run({"sg_sanitize",chosen=="crypto"?"--crypto":"--block","--quick","--wait","--verbose",dev.string()},std::chrono::hours(24));if(start.rc)throw drive_lost("SCSI SANITIZE command returned status "+std::to_string(start.rc)+": "+failure_detail(start,"sg_sanitize"));std::cout<<start.out<<"SCSI SANITIZE pass "<<pass<<" reports completion.\n";}
 }
 std::cout<<"SANITIZE SUCCESS: all "<<passes<<" controller-reported pass(es) completed. Drive left unpartitioned/unformatted. This is not an independent forensic certification of every physical cell.\n";
 if(autoDisconnect) post_sanitize_disconnect(dev,tran);
 else std::cout<<"Automatic disconnection was not enabled; use the operating system safe-removal procedure when ready.\n";
 return 0;
}
}
