// Reports systemd's final service result to an active techBrute monitor.
// ExecStopPost runs for normal stops, signal exits and OOM kills.
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <cstdlib>
#include <cstring>
#include <string>

static std::string env(const char* key) {
    const char* value=std::getenv(key);
    return value ? value : "unknown";
}
int main() {
    const std::string result=env("SERVICE_RESULT");
    const std::string code=env("EXIT_CODE");
    const std::string status=env("EXIT_STATUS");
    const std::string payload="{\"event\":\"TPD_TERMINATED\",\"port\":\"*\",\"service_result\":\""+
        result+"\",\"exit_code\":\""+code+"\",\"exit_status\":\""+status+"\"}";
    int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0);
    if(fd<0) return 0; // heartbeat timeout remains the independent fallback
    sockaddr_un address{}; address.sun_family=AF_UNIX;
    const char* path="/run/techbrute/techpowerdetector.sock";
    std::strncpy(address.sun_path,path,sizeof(address.sun_path)-1);
    (void)sendto(fd,payload.data(),payload.size(),MSG_NOSIGNAL,
                 reinterpret_cast<sockaddr*>(&address),sizeof(address));
    close(fd);
    return 0; // never block systemd shutdown
}
