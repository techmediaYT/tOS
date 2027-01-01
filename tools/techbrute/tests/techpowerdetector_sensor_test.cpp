#define TECHPOWERDETECTOR_TESTING
#define main tpd_daemon_main
#include "../techpowerdetector.cpp"
#undef main
#include <cassert>
#include <filesystem>
#include <iostream>
#include <unistd.h>

static void put(const std::string& p, const std::string& v) {
    std::ofstream out(p); out << v << "\n"; out.close();
}
int main() {
    char templ[]="/tmp/tpd-power-test-XXXXXX";
    char* root=mkdtemp(templ); assert(root);
    const std::string d=root;
    PortConfig c; c.port="1-2";
    c.outMvPath=d+"/out_mv"; c.outMaPath=d+"/out_ma";
    c.inMvPath=d+"/in_mv"; c.inMaPath=d+"/in_ma";
    c.shortCircuitPath=d+"/short";
    c.minOutMv=4500; c.maxOutMv=5500; c.maxOutMa=1500;
    c.minInMv=4500; c.maxInMv=5500; c.maxInMa=1500;
    auto run=[&](double ov,double oa,double iv,double ia,double sc,const std::string& expected) {
        put(c.outMvPath,std::to_string(ov)); put(c.outMaPath,std::to_string(oa));
        put(c.inMvPath,std::to_string(iv)); put(c.inMaPath,std::to_string(ia));
        put(c.shortCircuitPath,std::to_string(sc));
        Sample s{}; std::string fault;
        const bool ok=sample(c,s,fault);
        assert(ok == expected.empty());
        assert(fault == expected);
        std::cout << "PASS: " << (expected.empty() ? "healthy baseline" : expected) << "\n";
    };
    run(5000,500,5000,300,0,"");
    run(5000,1600,5000,300,0,"POWER_OVERCURRENT");
    run(4300,500,5000,300,0,"POWER_UNDERVOLTAGE");
    run(5000,500,4300,300,0,"POWER_BROWNOUT");
    run(5600,500,5000,300,0,"POWER_SURGE");
    run(5000,500,5600,300,0,"POWER_SURGE");
    run(5000,500,5000,300,1,"POWER_SHORT_CIRCUIT");
    run(5000,500,5000,1600,0,"POWER_LIMIT_EXCEEDED");
    put(c.outMaPath,"not-a-number");
    Sample s{}; std::string fault;
    assert(!sample(c,s,fault) && fault=="SENSOR_FAULT");
    std::cout << "PASS: SENSOR_FAULT on unreadable/non-numeric sensor data\n";
    std::filesystem::remove_all(d);
    return 0;
}
