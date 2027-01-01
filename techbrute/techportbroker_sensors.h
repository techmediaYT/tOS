#pragma once
#include <string>

namespace techport {
bool independent_sensors_safe(const std::string& config_path,
                              const std::string& port,
                              bool allow_unpowered,
                              const std::string& sysfs_root,
                              std::string& error);
}
