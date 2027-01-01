#pragma once
#include <string>
int techbrute_desv_assess(int argc, char** argv);

// Automatically invoked by the system-drive sanitization path; read-only.
int techbrute_desv_auto_assess(const std::string& disk, const std::string& treRoot);
