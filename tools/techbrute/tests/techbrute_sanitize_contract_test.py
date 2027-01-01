#!/usr/bin/env python3
from pathlib import Path
root=Path(__file__).resolve().parents[3]
s=(root/"tools/techbrute/techbrute_sanitize.cpp").read_text()
p=(root/"tools/techbrute/techbrute_partition_sanitize.cpp").read_text()
m=(root/"tools/techbrute/techbrute.cpp").read_text()
c=(root/"tools/techbrute/CMakeLists.txt").read_text()
assert 'cmd=="sanitize"' in m and 'techbrute_sanitize.cpp' in c and 'techbrute_partition_sanitize.cpp' in c
for token in ['"nvme","sanitize"', '--sanitize-crypto-scramble', '--sanitize-block-erase', 'crypto_scramble', 'block_erase', 'SANITIZE "+dev.string()+" "+serial', 'bool scsiTransport=', 'sg_opcodes', 'sg_sanitize', 'sg_inq', 'peripheral device type: disk', 'scsi_sanitize_supported', 'std::to_string(sa)', 'SCSI SANITIZE', 'tran=="usb"', 'cannot identify running system device; refusing sanitize', 'another namespace on this NVMe controller', "running system's NVMe controller ancestry", 'last sanitize operation completed without error', 'ATA reports sanitize pass ', 'Sanitize Status', 'I understand this will permanently erase all data on this drive', 'sanitize_partition', 'authorize_system_sanitize', 'secure-discard', 'DRIVE COMMUNICATION LOST', 'Cause: ', 'Sanitize completion: UNKNOWN', 'No power-off, reset, re-enumeration, or sanitize retry will be attempted', 'execvp(v[0],v.data())', 'strerror(e)', 'std::chrono::milliseconds timeout=', 'std::chrono::seconds(60)', 'kill(-c,SIGKILL)', 'process group was terminated', 'std::chrono::hours(24)', 'drive_lost("NVMe sanitize command returned status ', 'drive_lost("ATA sanitize command returned status ', 'drive_lost("SCSI SANITIZE command returned status ', 'post_sanitize_disconnect(dev,tran)', 'DISABLE_PORT', 'PHYSICAL DRIVE ACCESS REQUIRED', 'Shut the computer down completely', '--auto-disconnect', 'Automatic USB port power-off: ', 'if(autoDisconnect) post_sanitize_disconnect(dev,tran)']:
 assert token in s, token
for token in ['BLKSECDISCARD', 'SANITIZE-PARTITION', 'I understand this will permanently erase all data on this partition', 'I understand this will permanently erase the system drive']:
 assert token in p, token
assert 'bool execute=false,safeMode=false' in s and 'a=="--safe-mode"' in s
assert 'authorize_system_sanitize(safeMode)' in s and 'authorize_system_sanitize(safeMode)' in p
assert 'Are you CERTAIN you want to continue?' in p
assert '--safe-mode: Are you CERTAIN you want to continue?' in p
assert 'certainty!="YES"' in p and 'second!="YES"' in p
assert 'authorize_system_sanitize(bool safeMode)' in p
assert 'if(execute&&!authorize_system_sanitize(safeMode))' in s
assert 'systemTarget&&!authorize_system_sanitize(safeMode)' in p
assert s.index('SANITIZE SUCCESS: all ') < s.index('post_sanitize_disconnect(dev,tran)')
assert 'drive_lost(failure_detail(r,"nvme"))' in s
assert 'drive_lost(failure_detail(r,"hdparm"))' in s
assert 'bool execute=false,safeMode=false,autoDisconnect=false,multiPass=false' in s
assert 'a=="--auto-disconnect"' in s
assert 'if(autoDisconnect) post_sanitize_disconnect(dev,tran)' in s
gui=(root/"tools/techbrute/techbrute-gui.cpp").read_text()
assert 'autoDisconnect->setChecked(false)' in gui
assert 'startSanitize(autoDisconnect->isChecked())' in gui
assert 'a=="--multi-pass"' in s and 'multiPass?2:1' in s
assert 'for(int pass=1;pass<=passes;++pass)' in s
assert 'wait_nvme(controller,pass)' in s and 'wait_ata(dev.string(),pass)' in s
assert 'state==1&&sawInProgress' in s and 's.find("sanitize")!=s.npos&&(s.find("progress")!=s.npos||s.find("in process")!=s.npos)' in s
assert 'if(systemTarget&&multiPass)throw std::runtime_error' in s
assert 'bool execute=false,safeMode=false,multiPass=false' in p
assert 'if(systemTarget&&multiPass)throw std::runtime_error("OPERATION FORBIDDEN: --multi-pass is prohibited on the main/system drive' in p
assert 'for(int pass=1;pass<=(multiPass?2:1);++pass)' in p
assert 'ioctl(fd,BLKSECDISCARD,range)' in p
assert 'Operation: SANITIZE' in p
assert 'a=="--multi-pass"' in p
assert s.index('if(systemTarget&&multiPass)') < s.index('authorize_system_sanitize(safeMode)')
assert 'all "<<passes<<" controller-reported pass(es) completed' in s
print("PASS: whole-drive and partition targets share SANITIZE naming; multi-pass repeats the selected backend only after successful completion and remains forbidden on the system drive; executor-loss safeguards remain enforced.")
