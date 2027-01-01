#include "techportbroker_hardware.h"
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <fcntl.h>
#include <linux/usbdevice_fs.h>
#include <regex>
#include <sys/ioctl.h>
#include <thread>
#include <unistd.h>

namespace fs = std::filesystem;
namespace techport {
namespace {
bool read_uint(const fs::path& path, unsigned& value) {
    std::ifstream in(path);
    unsigned long long parsed = 0;
    if (!(in >> parsed) || parsed > 65535) return false;
    value = static_cast<unsigned>(parsed);
    return true;
}
bool transfer(int fd, uint8_t type, uint8_t request, uint16_t value,
              uint16_t index, unsigned char* data, uint16_t length,
              std::string& error) {
    usbdevfs_ctrltransfer control{};
    control.bRequestType = type;
    control.bRequest = request;
    control.wValue = value;
    control.wIndex = index;
    control.wLength = length;
    control.timeout = 1200;
    control.data = data;
    const int result = ioctl(fd, USBDEVFS_CONTROL, &control);
    if (result < 0 || (length && result != length)) {
        error = "USB hub control transfer failed";
        return false;
    }
    return true;
}
bool open_hub(const UsbPortInfo& info, int& fd, std::string& error) {
    char path[64];
    std::snprintf(path, sizeof(path), "/dev/bus/usb/%03u/%03u", info.bus, info.device);
    fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) { error = "cannot open parent USB hub through usbfs"; return false; }
    return true;
}
bool get_hub_descriptor(int fd, unsigned port, bool superspeed, std::string& error) {
    unsigned char descriptor[128]{};
    const unsigned char descriptor_type = superspeed ? 0x2A : 0x29;
    // Read the fixed prefix first: hub descriptor length varies with port count
    // because DeviceRemovable/PortPwrCtrlMask bitmaps grow for larger hubs.
    if (!transfer(fd, 0xA0, 0x06, static_cast<uint16_t>(descriptor_type << 8),
                  0, descriptor, 3, error)) return false;
    const unsigned length = descriptor[0];
    const unsigned minimum = superspeed ? 10u : 7u;
    if (descriptor[1] != descriptor_type || length < minimum || length > sizeof(descriptor)) {
        error = "invalid or unsupported USB hub descriptor length/type";
        return false;
    }
    if (!transfer(fd, 0xA0, 0x06, static_cast<uint16_t>(descriptor_type << 8),
                  0, descriptor, static_cast<uint16_t>(length), error)) return false;
    return hub_supports_individual_power(descriptor, length, port, error);
}
bool get_status(int fd, unsigned port, bool superspeed,
                HubPortState& state, std::string& error) {
    unsigned char data[4]{};
    if (!transfer(fd, 0xA3, 0x00, 0, static_cast<uint16_t>(port), data, 4, error)) return false;
    return decode_port_status(data, sizeof(data), state, error, superspeed);
}
}
bool resolve_usb_port(const std::string& port, UsbPortInfo& out, std::string& error,
                      const std::string& sysfs_root) {
    static const std::regex valid(R"(^[0-9]+-[0-9]+(\.[0-9]+)*$)");
    if (!std::regex_match(port, valid)) { error = "invalid Linux USB port path"; return false; }
    std::error_code ec;
    const fs::path device = fs::canonical(fs::path(sysfs_root) / "bus/usb/devices" / port, ec);
    if (ec || !fs::is_directory(device)) { error = "USB port is not present in sysfs"; return false; }
    const fs::path hub = device.parent_path();
    const std::string leaf = device.filename().string();
    const auto separator = leaf.find_last_of(".-");
    if (separator == std::string::npos || separator + 1 >= leaf.size()) {
        error = "cannot determine parent hub port number";
        return false;
    }
    unsigned port_number = 0;
    try { port_number = static_cast<unsigned>(std::stoul(leaf.substr(separator + 1))); }
    catch (...) { error = "invalid USB downstream port number"; return false; }
    unsigned bus = 0, address = 0, protocol = 0;
    if (!read_uint(hub / "bDeviceProtocol", protocol)) protocol = 0;
    if (!read_uint(hub / "busnum", bus) || !read_uint(hub / "devnum", address) || !bus || !address) {
        error = "parent hub bus/device address is unavailable";
        return false;
    }
    out.device_sysfs = device.string();
    out.hub_sysfs = hub.string();
    out.hub_port = port_number;
    out.bus = bus;
    out.device = address;
    out.superspeed = protocol == 3;
    return true;
}
bool hub_supports_individual_power(const unsigned char* descriptor, std::size_t length,
                                   unsigned port, std::string& error) {
    if (!descriptor || length < 7 || descriptor[0] > length ||
        (descriptor[1] != 0x29 && descriptor[1] != 0x2A)) {
        error = "invalid USB hub descriptor";
        return false;
    }
    if (port == 0 || port > descriptor[2]) {
        error = "downstream port is outside hub descriptor range";
        return false;
    }
    const unsigned characteristics = static_cast<unsigned>(descriptor[3]) |
                                     (static_cast<unsigned>(descriptor[4]) << 8);
    const unsigned switching = characteristics & 0x3u;
    if (switching != 1u) {
        error = switching == 0u ? "hub uses ganged power switching" :
                switching == 2u ? "hub does not support port power switching" :
                                  "hub reports reserved power-switching mode";
        return false;
    }
    return true;
}
bool decode_port_status(const unsigned char* data, std::size_t length,
                        HubPortState& state, std::string& error, bool superspeed) {
    if (!data || length < 4) { error = "short USB hub port-status response"; return false; }
    const unsigned status = static_cast<unsigned>(data[0]) |
                            (static_cast<unsigned>(data[1]) << 8);
    state.connected = (status & 0x0001u) != 0;
    state.resetting = (status & 0x0010u) != 0;
    state.overcurrent = (status & 0x0008u) != 0;
    state.powered = (status & (superspeed ? 0x0200u : 0x0100u)) != 0;
    return true;
}
bool inspect_usb_port(const UsbPortInfo& info, HubPortState& state, std::string& error) {
    int fd = -1;
    if (!open_hub(info, fd, error)) return false;
    const bool descriptor_ok = get_hub_descriptor(fd, info.hub_port, info.superspeed, error);
    const bool status_ok = descriptor_ok && get_status(fd, info.hub_port, info.superspeed, state, error);
    close(fd);
    return status_ok;
}
bool set_usb_port_power(const UsbPortInfo& info, bool enabled, std::string& error) {
    int fd = -1;
    if (!open_hub(info, fd, error)) return false;
    bool ok = get_hub_descriptor(fd, info.hub_port, info.superspeed, error);
    if (ok) {
        // USB hub class request: Set/ClearPortFeature(PORT_POWER).
        ok = transfer(fd, 0x23, enabled ? 0x03 : 0x01, 0x0008,
                      static_cast<uint16_t>(info.hub_port), nullptr, 0, error);
    }
    if (ok) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        HubPortState state{};
        do {
            if (!get_status(fd, info.hub_port, info.superspeed, state, error)) { ok = false; break; }
            if (state.powered == enabled) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        } while (std::chrono::steady_clock::now() < deadline);
        if (ok && state.powered != enabled) {
            error = "USB hub did not confirm requested port-power state";
            ok = false;
        }
        if (ok && enabled && state.overcurrent) {
            error = "hub reports overcurrent after port-power operation";
            ok = false;
        }
    }
    close(fd);
    return ok;
}
bool reset_usb_port(const UsbPortInfo& info, std::string& error) {
    if (info.superspeed) {
        error = "USB 3.x warm-reset operation is not enabled by this backend";
        return false;
    }
    int fd = -1;
    if (!open_hub(info, fd, error)) return false;
    bool ok = get_hub_descriptor(fd, info.hub_port, false, error);
    HubPortState state{};
    if (ok) ok = get_status(fd, info.hub_port, false, state, error);
    if (ok && (!state.powered || !state.connected || state.overcurrent)) {
        error = "port must be powered, connected and free of overcurrent before reset";
        ok = false;
    }
    if (ok) ok = transfer(fd, 0x23, 0x03, 0x0004,
                          static_cast<uint16_t>(info.hub_port), nullptr, 0, error);
    if (ok) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        do {
            if (!get_status(fd, info.hub_port, false, state, error)) { ok = false; break; }
            if (!state.resetting) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        } while (std::chrono::steady_clock::now() < deadline);
        if (ok && (state.resetting || !state.connected || !state.powered || state.overcurrent)) {
            error = "hub did not confirm a safe, completed port reset";
            ok = false;
        }
    }
    close(fd);
    return ok;
}
}
