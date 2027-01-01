#pragma once
#include <cstddef>
#include <cstdint>
#include <string>

namespace techport {
struct UsbPortInfo {
    std::string device_sysfs;
    std::string hub_sysfs;
    unsigned hub_port = 0;
    unsigned bus = 0;
    unsigned device = 0;\n    bool superspeed = false;
};
struct HubPortState {
    bool powered = false;
    bool connected = false;
    bool overcurrent = false;
    bool resetting = false;
};
bool resolve_usb_port(const std::string& port, UsbPortInfo& out, std::string& error,
                      const std::string& sysfs_root = "/sys");
bool hub_supports_individual_power(const unsigned char* descriptor, std::size_t length,
                                   unsigned port, std::string& error);
bool decode_port_status(const unsigned char* data, std::size_t length,
                        HubPortState& state, std::string& error, bool superspeed = false);
bool inspect_usb_port(const UsbPortInfo& info, HubPortState& state, std::string& error);
bool set_usb_port_power(const UsbPortInfo& info, bool enabled, std::string& error);
bool reset_usb_port(const UsbPortInfo& info, std::string& error);
}
