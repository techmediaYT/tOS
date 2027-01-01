#include "../techportbroker_hardware.h"
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

namespace fs = std::filesystem;
static void write(const fs::path& path,const std::string& value) {
    fs::create_directories(path.parent_path());
    std::ofstream out(path); out<<value;
}
int main() {
    std::string error;
    const unsigned char individual_usb2[9]={9,0x29,4,0x01,0x00,0,0,0,0};
    const unsigned char ganged_usb2[9]={9,0x29,4,0x00,0x00,0,0,0,0};
    const unsigned char no_switch_usb2[9]={9,0x29,4,0x02,0x00,0,0,0,0};
    const unsigned char individual_usb3[12]={12,0x2A,4,0x01,0x00,0,0,0,0,0,0,0};
    const unsigned char large_usb2[11]={11,0x29,8,0x01,0x00,0,0,0,0,0,0};
    const unsigned char large_usb3[13]={13,0x2A,8,0x01,0x00,0,0,0,0,0,0,0,0};
    assert(techport::hub_supports_individual_power(individual_usb2,sizeof(individual_usb2),3,error));
    assert(!techport::hub_supports_individual_power(ganged_usb2,sizeof(ganged_usb2),3,error));
    assert(!techport::hub_supports_individual_power(no_switch_usb2,sizeof(no_switch_usb2),3,error));
    assert(!techport::hub_supports_individual_power(individual_usb2,sizeof(individual_usb2),5,error));
    assert(techport::hub_supports_individual_power(individual_usb3,sizeof(individual_usb3),4,error));
    assert(techport::hub_supports_individual_power(large_usb2,sizeof(large_usb2),8,error));
    assert(techport::hub_supports_individual_power(large_usb3,sizeof(large_usb3),8,error));

    techport::HubPortState state{};
    const unsigned char usb2_powered[4]={0x00,0x01,0,0};
    const unsigned char usb3_powered[4]={0x00,0x02,0,0};
    const unsigned char overcurrent[4]={0x08,0x01,0,0};
    assert(techport::decode_port_status(usb2_powered,4,state,error,false) && state.powered);
    assert(techport::decode_port_status(usb3_powered,4,state,error,true) && state.powered);
    assert(techport::decode_port_status(overcurrent,4,state,error,false) && state.overcurrent);

    const fs::path root=fs::temp_directory_path()/"tpd-usb-topology-fixture";
    fs::remove_all(root);
    const fs::path hub=root/"devices/pci0000:00/usb1/1-2";
    const fs::path child=hub/"1-2.3";
    write(hub/"busnum","1");
    write(hub/"devnum","7");
    write(hub/"bDeviceProtocol","0");
    fs::create_directories(child);
    fs::create_directories(root/"bus/usb/devices");
    fs::create_directory_symlink(child,root/"bus/usb/devices/1-2.3");
    techport::UsbPortInfo info;
    assert(techport::resolve_usb_port("1-2.3",info,error,root.string()));
    assert(info.hub_port==3 && info.bus==1 && info.device==7 && !info.superspeed);
    assert(!techport::resolve_usb_port("../1-2.3",info,error,root.string()));
    fs::remove_all(root);
    std::cout<<"PASS: USB 2/3 hub descriptors, individual/ganged/no-switch modes, port status and sysfs topology mapping.\n";
    std::cout<<"PASS: tests never issue USB control transfers or change real hardware state.\n";
    return 0;
}
