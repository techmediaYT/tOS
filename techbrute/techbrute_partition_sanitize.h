#pragma once
#include <string>
namespace techbrute {
bool authorize_system_sanitize(bool safeMode);
int sanitize_partition(const std::string& path,int argc,char** argv);
}
