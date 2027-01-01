#include "techbrute_partition_sanitize.h"
#include "assume_risk_auth.h"
#include <filesystem>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <cstdint>
#include <cerrno>
#include <sys/stat.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
namespace fs=std::filesystem;
namespace {
struct Result { int rc; std::string out; };
Result command(const std::vector<std::string>& a) {
 int p[2]; if(pipe(p)) throw std::runtime_error("pipe failed");
 pid_t pid=fork(); if(pid<0) throw std::runtime_error("fork failed");
 if(pid==0){dup2(p[1],1);dup2(p[1],2);close(p[0]);close(p[1]);std::vector<char*> v;for(const auto& x:a)v.push_back(const_cast<char*>(x.c_str()));v.push_back(nullptr);execvp(v[0],v.data());_exit(127);}
 close(p[1]);std::string out;char b[2048];ssize_t n;while((n=read(p[0],b,sizeof b))>0)out.append(b,(size_t)n);close(p[0]);int st=0;waitpid(pid,&st,0);return{WIFEXITED(st)?WEXITSTATUS(st):128,out};
}
std::string field(const std::string& s,const std::string& key){auto p=s.find(key+"=\"");if(p==s.npos)return{};p+=key.size()+2;auto e=s.find('"',p);return e==s.npos?"":s.substr(p,e-p);}
}
namespace techbrute {
bool authorize_system_sanitize(bool safeMode){
 std::cerr<<"Are you CERTAIN you want to continue? [type YES to continue; anything else cancels]: "<<std::flush;
 std::string certainty;if(!std::getline(std::cin,certainty)||certainty!="YES"){std::cerr<<"Certainty confirmation declined; cancelled.\n";return false;}
 if(safeMode){std::cerr<<"--safe-mode: Are you CERTAIN you want to continue? [type YES again]: "<<std::flush;std::string second;if(!std::getline(std::cin,second)||second!="YES"){std::cerr<<"Second certainty confirmation declined; cancelled.\n";return false;}}
 constexpr const char* phrase="I understand this will permanently erase the system drive";
 std::cerr<<"SYSTEM STORAGE DESTRUCTION OVERRIDE. This may destroy the running OS and cause immediate data loss.\nType exactly: "<<phrase<<"\n> "<<std::flush;
 std::string typed;if(!std::getline(std::cin,typed)||typed!=phrase){std::cerr<<"Phrase mismatch; cancelled.\n";return false;}
 const uid_t caller=getuid();struct passwd* user=getpwuid(caller);
 if(!user||!user->pw_name){std::cerr<<"Cannot identify invoking account.\n";return false;}
 if(!authenticate_account(user->pw_name))return false;
 if(caller!=0){if(!root_password_is_usable()||!authenticate_account("root"))return false;}
 std::cerr<<"SYSTEM SANITIZE OVERRIDE AUTHORIZED.\n";return true;
}
int sanitize_partition(const std::string& path,int argc,char** argv){
 std::string method="secure-discard";bool execute=false,safeMode=false,multiPass=false;
 for(int i=3;i<argc;i++){std::string a=argv[i];if(a=="--execute")execute=true;else if(a=="--dry-run")execute=false;else if(a=="--safe-mode")safeMode=true;else if(a=="--multi-pass")multiPass=true;else if(a=="--method"&&i+1<argc)method=argv[++i];else throw std::runtime_error("unknown partition sanitize option: "+a);}
 if(method!="secure-discard")throw std::runtime_error("partition sanitize supports only --method secure-discard; controller sanitize commands erase the entire drive");
 struct stat st{};if(stat(path.c_str(),&st)||!S_ISBLK(st.st_mode))throw std::runtime_error("partition target is not a block device");
 auto info=command({"lsblk","-P","-b","-o","PATH,TYPE,PKNAME,RO,SIZE,MOUNTPOINTS",path});
 if(info.rc)throw std::runtime_error("cannot inspect partition identity");
 std::istringstream rows(info.out);std::string row;std::string type,parent,ro,size,mounts;
 while(std::getline(rows,row))if(field(row,"PATH")==path){type=field(row,"TYPE");parent=field(row,"PKNAME");ro=field(row,"RO");size=field(row,"SIZE");mounts=field(row,"MOUNTPOINTS");break;}
 if(type!="part"||parent.empty())throw std::runtime_error("target must be a directly addressable physical-disk partition");
 if(ro!="0")throw std::runtime_error("partition is read-only or writable state cannot be verified");
 auto disk=command({"lsblk","-P","-o","PATH,TYPE,SERIAL,MODEL,TRAN,RO,SIZE","/dev/"+parent});
 if(disk.rc||disk.out.empty())throw std::runtime_error("cannot verify parent disk identity");
 const auto diskSerial=field(disk.out,"SERIAL");const auto model=field(disk.out,"MODEL");
 if(diskSerial.empty())throw std::runtime_error("parent disk serial unavailable; refusing destructive operation");
 auto root=command({"findmnt","-n","-o","SOURCE","/"});
 if(root.rc||root.out.empty())throw std::runtime_error("cannot identify running system root");
 auto rootPath=root.out.substr(0,root.out.find_first_of("\r\n"));
 auto rootAnc=command({"lsblk","-s","-nrpo","PATH",rootPath});
 if(rootAnc.rc)throw std::runtime_error("cannot resolve running system ancestry");
 bool systemTarget=false;std::istringstream ra(rootAnc.out);std::string x;while(ra>>x)if(x==path||x=="/dev/"+parent)systemTarget=true;
 bool bruteOnTarget=false;
 if(systemTarget){
  auto exeSource=command({"findmnt","-n","-o","SOURCE","-T","/proc/self/exe"});
  if(!exeSource.rc&&!exeSource.out.empty()){
   auto exePath=exeSource.out.substr(0,exeSource.out.find_first_of("\r\n"));
   auto exeAnc=command({"lsblk","-s","-nrpo","PATH",exePath});
   if(!exeAnc.rc){std::istringstream ei(exeAnc.out);std::string ep;while(ei>>ep)if(ep==path||ep=="/dev/"+parent)bruteOnTarget=true;}
  }
  std::cerr<<"\n============================================================\n"
           <<"              SYSTEM PARTITION DETECTED\n"
           <<"============================================================\n"
           <<"Target specifications:\n"
           <<"  Partition:    "<<path<<"\n"
           <<"  Size:         "<<(size.empty()?"Unknown":size+" bytes")<<"\n"
           <<"  Parent disk:  "<<"/dev/"+parent<<"\n"
           <<"  Model:        "<<(field(disk.out,"MODEL").empty()?"Unknown":field(disk.out,"MODEL"))<<"\n"
           <<"  Serial:       "<<diskSerial<<"\n"
           <<"  Transport:    "<<(field(disk.out,"TRAN").empty()?"Unknown":field(disk.out,"TRAN"))<<"\n"
           <<"  Root device:  YES\n"
           <<"  System disk:  YES\n"
           <<"  techBrute on target: "<<(bruteOnTarget?"YES":"NO / could not verify")<<"\n\n"
           <<"WARNING: SYSTEM PARTITION SANITIZATION\n"
           <<"This partition belongs to the running operating system. Sanitizing it can permanently\n"
           <<"destroy system data, immediately crash or freeze the OS, and make the system unbootable.\n"
           <<"This operation is irreversible.\n"
           <<"\nTHIS IS THE FOLLOWING CONSEQUENCE OF THIS OPERATION:\n"
           <<"  - The running operating system may crash or become unusable during sanitization.\n"
           <<"  - The target system partition and data stored on it may be permanently destroyed.\n"
           <<"  - techBrute and its supporting runtime files may become inaccessible.\n"
           <<"  - Drive communication or completion verification may be lost.\n"
           <<"  - The system may become unbootable.\n";
  if(bruteOnTarget)std::cerr<<"CRITICAL: techBrute itself is running from this drive. Erasing a partition\n"
                              <<"that contains the running program or its supporting files may corrupt\n"
                              <<"the whole disk, not merely interrupt techBrute.\n";
  std::cerr<<"============================================================\n";
 }
 if(systemTarget&&multiPass)throw std::runtime_error("OPERATION FORBIDDEN: --multi-pass is prohibited on the main/system drive. This restriction cannot be overridden.");
 if(!mounts.empty()&&!systemTarget)throw std::runtime_error("partition is mounted; unmount it before sanitizing");
 auto holders=fs::path("/sys/class/block")/fs::path(path).filename()/"holders";
 if(fs::exists(holders)&&fs::directory_iterator(holders)!=fs::directory_iterator()&&!systemTarget)throw std::runtime_error("partition has active holders; refusing sanitize");
 const std::string identity="SANITIZE-PARTITION "+path+" "+diskSerial;
 std::cout<<"Operation: SANITIZE\nTarget partition: "<<path<<" ("<<size<<" bytes)\nParent disk: "<<"/dev/"+parent<<" "<<model<<"\nParent serial: "<<diskSerial<<"\nBackend: Linux BLKSECDISCARD (partition-range secure discard)\nPasses: "<<(multiPass?2:1)<<"\nOnly this partition range is targeted; partition table and adjacent partitions are preserved.\n";
 if(!execute){std::cout<<"DRY RUN: no sanitize request issued. Add --execute and type exactly: "<<identity<<"\n";return 0;}
 if(systemTarget&&!authorize_system_sanitize(safeMode))throw std::runtime_error("system partition authorization failed; sanitize cancelled");
 std::cerr<<"Type exactly "<<identity<<"\n> "<<std::flush;std::string confirm;if(!std::getline(std::cin,confirm)||confirm!=identity)throw std::runtime_error("partition identity confirmation mismatch");
 std::cerr<<"Final confirmation — type exactly: I understand this will permanently erase all data on this partition\n> "<<std::flush;std::string phrase;if(!std::getline(std::cin,phrase)||phrase!="I understand this will permanently erase all data on this partition")throw std::runtime_error("partition confirmation mismatch");
 int fd=open(path.c_str(),O_WRONLY|O_CLOEXEC);if(fd<0)throw std::runtime_error("cannot open partition for sanitize");
 uint64_t range[2]={0,0};try{range[1]=std::stoull(size);}catch(...){close(fd);throw std::runtime_error("cannot verify partition byte size");}
 if(range[1]==0){close(fd);throw std::runtime_error("partition size is zero or unavailable");}
 for(int pass=1;pass<=(multiPass?2:1);++pass){
  std::cout<<"Starting sanitize pass "<<pass<<" of "<<(multiPass?2:1)<<" using the same partition-range backend.\n";
  if(ioctl(fd,BLKSECDISCARD,range)!=0){int err=errno;close(fd);throw std::runtime_error("partition sanitize request failed on pass "+std::to_string(pass)+" (BLKSECDISCARD errno "+std::to_string(err)+"); no weaker fallback or subsequent pass was attempted");}
  std::cout<<"SANITIZE pass "<<pass<<" completed according to the kernel/device return status.\n";
 }
 close(fd);
 std::cout<<"SANITIZE SUCCESS: all "<<(multiPass?2:1)<<" partition-range pass(es) completed according to BLKSECDISCARD return status. This is not independent forensic verification of flash remapping or all physical cells.\n";return 0;
}
}
