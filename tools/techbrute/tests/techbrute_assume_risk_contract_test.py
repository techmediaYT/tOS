#!/usr/bin/env python3
from pathlib import Path

root = Path(__file__).resolve().parents[3]
cli = (root / "tools/techbrute/techbrute.cpp").read_text()
gui = (root / "tools/techbrute/techbrute-gui.cpp").read_text()
auth = (root / "tools/techbrute/assume_risk_auth.h").read_text()
cmake = (root / "tools/techbrute/CMakeLists.txt").read_text()

assert '--assume-risk' in cli and 'authorize_assume_risk()' in cli
assert 'I understand the risks of this operation' in auth
assert 'pam_authenticate' in auth and 'pam_acct_mgmt' in auth
assert 'authenticate_account(user->pw_name)' in auth
assert 'authenticate_account("root")' in auth
assert 'root_password_is_usable()' in auth
assert 'getuid()' in auth
assert 'same-physical-device source/destination prohibition remains absolute' in auth
assert 'root_disk(src,ds), dstRoot=root_disk(*destDev,ds)' in cli
assert 'if(srcRoot==dstRoot) throw' in cli
assert 'space.available<required' in cli and '!assumeRisk' in cli
assert 'QLineEdit::Password' in gui and 'initialInput' in gui
assert 'arguments << "--assume-risk"' in gui
assert 'pkg_check_modules(PAM REQUIRED IMPORTED_TARGET pam)' in cmake
assert 'target_link_libraries(techbrute PRIVATE PkgConfig::PAM)' in cmake
print('PASS: exact phrase, caller PAM, separate root PAM, GUI password masking, and hard same-disk guard are present.')
