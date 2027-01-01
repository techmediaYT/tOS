#include "../techportbroker_sensors.h"
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/stat.h>

namespace fs=std::filesystem;
static void write(const fs::path& path,const std::string& value) {
    fs::create_directories(path.parent_path());
    std::ofstream out(path); out<<value;
}
int main() {
    const fs::path root=fs::temp_directory_path()/"tpd-independent-sensor-fixture";
    fs::remove_all(root);
    const fs::path sys=root/"sys";
    const fs::path config=root/"techpowerdetector.conf";
    const fs::path ov=sys/"class/hwmon/hwmon0/in1_input";
    const fs::path oc=sys/"class/hwmon/hwmon0/curr1_input";
    const fs::path iv=sys/"class/hwmon/hwmon1/in1_input";
    const fs::path ic=sys/"class/hwmon/hwmon1/curr1_input";
    const fs::path shortflag=sys/"class/hwmon/hwmon1/short_circuit_input";
    write(ov,"5000"); write(oc,"300"); write(iv,"5000"); write(ic,"200"); write(shortflag,"0");
    std::string cfg="[port 1-2.3]\n"
      "outgoing_voltage_mv="+ov.string()+"\n"
      "outgoing_current_ma="+oc.string()+"\n"
      "incoming_voltage_mv="+iv.string()+"\n"
      "incoming_current_ma="+ic.string()+"\n"
      "min_outgoing_voltage_mv=4500\nmax_outgoing_voltage_mv=5500\n"
      "max_outgoing_current_ma=900\nmin_incoming_voltage_mv=4500\n"
      "max_incoming_voltage_mv=5500\nmax_incoming_current_ma=900\n"
      "short_circuit_status="+shortflag.string()+"\n";
    write(config,cfg);
    chmod(config.c_str(),0644);
    std::string error;
    auto safe=[&](bool allow_unpowered=false) {
        return techport::independent_sensors_safe(config.string(),"1-2.3",allow_unpowered,sys.string(),error);
    };
    assert(safe());
    write(ov,"0");
    assert(!safe());
    assert(safe(true)); // a switched-off port may have zero outgoing voltage before enable
    write(ov,"5000"); write(oc,"1200");
    assert(!safe());
    write(oc,"300"); write(iv,"4200");
    assert(!safe());
    write(iv,"5000"); write(oc,"-1");\n    assert(!safe());\n    write(oc,"300"); write(shortflag,"1");
    assert(!safe());
    write(shortflag,"0");
    std::string invalid=cfg;
    const auto path_pos=invalid.find(ov.string());
    assert(path_pos!=std::string::npos);
    invalid.replace(path_pos,ov.string().size(),"/etc/passwd");
    write(config,invalid); chmod(config.c_str(),0644);
    assert(!safe());
    fs::remove_all(root);
    std::cout<<"PASS: broker independently validates configured per-port voltage/current and short-circuit sensors.\n";
    std::cout<<"PASS: unpowered enable pre-check permits low outgoing voltage but still checks incoming supply/current.\n";
    std::cout<<"PASS: unsafe values, asserted short flag and paths outside sysfs fail closed.\n";
    return 0;
}
