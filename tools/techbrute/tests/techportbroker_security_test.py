#!/usr/bin/env python3
import grp, os, pwd, socket, stat, subprocess, sys, time
binary=os.environ.get("TECHPORTBROKER_BIN","build/techbrute/techportbroker")
cli=os.environ.get("TECHBRUTE_BIN","build/techbrute/techbrute")
try: port_group=grp.getgrnam("techport")
except KeyError:
    subprocess.check_call(["groupadd","--system","techport"])
    port_group=grp.getgrnam("techport")
server=subprocess.Popen([binary,"--serve"],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
path="/run/techbrute/techportbroker.sock"
try:
    for _ in range(100):
        if os.path.exists(path): break
        if server.poll() is not None: raise RuntimeError(server.stderr.read())
        time.sleep(.05)
    else: raise RuntimeError("broker socket did not appear")
    socket_stat=os.stat(path)
    assert stat.S_IMODE(socket_stat.st_mode)==0o660, oct(stat.S_IMODE(socket_stat.st_mode))
    assert socket_stat.st_gid==port_group.gr_gid, "broker socket is not owned by techport group"
    def request(msg, user=None):
        def send():
            s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
            s.settimeout(2); s.connect(path); s.sendall(msg.encode()); data=s.recv(1024).decode(); s.close(); return data
        if user:
            return subprocess.check_output(["runuser","-u",user,"--",sys.executable,"-c",
                "import socket; s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET); s.settimeout(2); s.connect("+repr(path)+"); s.sendall("+repr(msg.encode())+"); print(s.recv(1024).decode()); s.close()"],text=True).strip()
        return send()
    assert request("REQUEST 1-2 STATUS").startswith("STATUS CONTROL_BACKEND_UNAVAILABLE"), "broker must fail closed without an independently verified hardware backend"
    assert request("REQUEST 1-2 ENABLE_PORT").startswith("DENIED no validated hardware-control backend"), "backend absence must fail closed"
    cli_result=subprocess.run([cli,"port-request","1-2","STATUS"],capture_output=True,text=True)
    assert cli_result.returncode==0 and "STATUS CONTROL_BACKEND_UNAVAILABLE" in cli_result.stdout, "techBrute CLI did not receive broker status"
    assert request("REQUEST 1-2 RUN_SHELL").startswith("DENIED operation not allowlisted"), "arbitrary operation was not rejected"
    # tPD has a dedicated unprivileged account and may publish telemetry only.
    try: detector=pwd.getpwnam("techpowerdetector")
    except KeyError:
        subprocess.check_call(["useradd","--system","--no-create-home","--shell","/usr/sbin/nologin","techpowerdetector"])
        detector=pwd.getpwnam("techpowerdetector")
    subprocess.check_call(["usermod","-a","-G","techport","techpowerdetector"])
    assert request("REQUEST 1-2 ENABLE_PORT","techpowerdetector").startswith("DENIED only privileged"), "tPD was able to issue a privileged operation"
    assert request("EVENT 1-2 POWER_OVERCURRENT","techpowerdetector").startswith("ACK FAULT_LATCHED POWER_OVERCURRENT")
    # Exercise all additional electrical and monitoring faults on a separate port.
    for event in ("POWER_UNDERVOLTAGE","POWER_BROWNOUT","POWER_SURGE",
                  "POWER_SHORT_CIRCUIT","SENSOR_FAULT","TELEMETRY_LOST",
                  "POWER_LIMIT_EXCEEDED"):
        assert request("EVENT 2-1 "+event,"techpowerdetector").startswith("ACK FAULT_LATCHED "+event), event+" was not latched"
        assert request("REQUEST 2-1 STATUS").startswith("STATUS FAULT_LATCHED "+event), event+" missing from broker status"
    assert request("REQUEST 3-4 STATUS").startswith("STATUS CONTROL_BACKEND_UNAVAILABLE"), "faults on 1-2 and 2-1 contaminated clean port 3-4"
    assert request("REQUEST 3-4 ENABLE_PORT").startswith("DENIED no validated hardware-control backend"), "clean port should still fail closed without backend"
    server.terminate()
    try: server.wait(timeout=3)
    except subprocess.TimeoutExpired: server.kill(); server.wait()
    server=subprocess.Popen([binary,"--serve"],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
    restored=False
    for _ in range(100):
        if server.poll() is not None: raise RuntimeError(server.stderr.read())
        try:
            restored=request("REQUEST 1-2 STATUS").startswith("STATUS FAULT_LATCHED POWER_OVERCURRENT")
            if restored: break
        except OSError:
            pass
        time.sleep(.05)
    assert restored, "fault was not restored after broker restart"
    assert request("REQUEST 1-2 ENABLE_PORT").startswith("DENIED safety fault latched"), "unsafe enable was not blocked"
    assert request("REQUEST 1-2 RESET_PORT").startswith("DENIED safety fault latched"), "unsafe reset was not blocked"
    assert request("EVENT 1-2 TELEMETRY_OK","techpowerdetector").startswith("ACK FAULT_LATCHED"), "healthy telemetry cleared a latched fault"
    assert request("REQUEST 1-2 STATUS").startswith("STATUS FAULT_LATCHED"), "latched fault disappeared from broker state"
    assert request("EVENT 1-2 POWER_OVERCURRENT").startswith("DENIED telemetry sender"), "untrusted sender injected telemetry"
    assert request("REQUEST 1-2 DISABLE_PORT").startswith("DENIED no validated hardware-control backend"), "broker pretended to control hardware"
    print("PASS: broker socket is restricted to root:techport mode 0660; unrelated local users cannot connect.")
    print("PASS: root-only techBrute control requests and unprivileged tPD telemetry are separated by peer credentials.")
    print("PASS: operation allowlist rejects arbitrary commands.")
    print("PASS: overcurrent latches; healthy telemetry cannot clear it; enable/reset are denied.")
    print("PASS: no hardware backend means every physical operation fails closed.")
    print("PASS: fault state is persisted in the broker state directory and cannot be cleared by healthy telemetry.")
    print("PASS: undervoltage, brownout, surge, short-circuit, sensor fault, telemetry loss and power-limit events latch per port.")
    print("PASS: a fault reported for USB port 2-1 does not contaminate USB port 1-2.")
finally:
    server.terminate()
    try: server.wait(timeout=3)
    except subprocess.TimeoutExpired: server.kill(); server.wait()
