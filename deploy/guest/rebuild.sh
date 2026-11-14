#!/usr/bin/env bash
#
# Dung lai TOAN BO may ao phan tich cuckoo1 tu dau, khong can thao tac tay.
# Chay tren may CAPE, voi quyen root:
#
#     sudo bash deploy/guest/rebuild.sh
#
# Cac buoc: dung ISO phu -> xoa guest cu -> tao dia moi -> cai Windows tu
# dong -> cho agent.py song -> chup snapshot -> tro CAPE vao snapshot ->
# khoi dong lai cape -> kiem tra.  Toan bo mat khoang 40-60 phut.
#
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
IMG=/var/lib/libvirt/images
CAPE=/opt/CAPEv2
GUEST_IP=192.168.122.105
HOST_IP=192.168.122.1
WIN_ISO="$IMG/win11ltsc.iso"
WIN_URL="https://software-static.download.prss.microsoft.com/dbazure/888969d5-f34g-4e03-ac9d-1f9786c66749/26100.1742.240906-0331.ge_release_svc_refresh_CLIENT_LTSC_EVAL_x64FRE_en-us.iso"
WIN_SIZE=5112850432
PY_URL="https://www.python.org/ftp/python/3.10.11/python-3.10.11-amd64.exe"
AGENT_TIMEOUT_MIN=75

log()  { printf '\n\033[1m[%s] %s\033[0m\n' "$(date +%H:%M:%S)" "$*"; }
die()  { printf '\033[31mLOI: %s\033[0m\n' "$*" >&2; exit 1; }
agent_up() { timeout 2 bash -c "exec 3<>/dev/tcp/$GUEST_IP/8000" 2>/dev/null; }

[[ $EUID -eq 0 ]] || die "chay bang sudo"
[[ -e /dev/kvm ]] || die "khong co /dev/kvm - chua bat nested virtualization"
python3 -c "import libvirt" 2>/dev/null || die "thieu python3-libvirt"

# ------------------------------------------------------------------ 1. ISO
log "1. ISO Windows"
if [[ "$(stat -c%s "$WIN_ISO" 2>/dev/null || echo 0)" -ne $WIN_SIZE ]]; then
  wget -c -q --show-progress -O "$WIN_ISO" "$WIN_URL"
fi
[[ "$(stat -c%s "$WIN_ISO")" -eq $WIN_SIZE ]] || die "ISO Windows tai chua du"
echo "   OK ($WIN_SIZE byte)"

# ------------------------------------------------------------- 2. ISO phu
log "2. Dung capesetup.iso (answer file + provision + agent + Python)"
WORK=$(mktemp -d)
cp "$HERE/autounattend.xml" "$HERE/provision.cmd" "$WORK/"
cp "$CAPE/agent/agent.py" "$WORK/"
[[ -f /tmp/python-installer.exe ]] || wget -q -O /tmp/python-installer.exe "$PY_URL"
cp /tmp/python-installer.exe "$WORK/"
genisoimage -quiet -J -r -V CAPESETUP -o "$IMG/capesetup.iso" "$WORK/"
rm -rf "$WORK"
echo "   OK ($(du -h "$IMG/capesetup.iso" | cut -f1))"

# ----------------------------------------------------- 3. Xoa guest cu
log "3. Xoa may ao cu (neu co)"
python3 - <<'PY'
import libvirt
c = libvirt.open("qemu:///system")
try:
    d = c.lookupByName("cuckoo1")
except libvirt.libvirtError:
    print("   khong co guest cu"); raise SystemExit
for s in d.listAllSnapshots():
    s.delete(); print(f"   xoa snapshot {s.getName()}")
if d.isActive():
    d.destroy()
d.undefineFlags(libvirt.VIR_DOMAIN_UNDEFINE_NVRAM
                | libvirt.VIR_DOMAIN_UNDEFINE_SNAPSHOTS_METADATA)
print("   da xoa dinh nghia cuckoo1")
PY

# --------------------------------------------------- 4. Dia moi + define
log "4. Tao dia 40GB va dinh nghia may ao (BIOS)"
rm -f "$IMG/cuckoo1.qcow2"
qemu-img create -q -f qcow2 "$IMG/cuckoo1.qcow2" 40G
chown root:libvirt "$IMG"/*.qcow2 "$IMG"/*.iso 2>/dev/null || true
python3 - "$HERE/cuckoo1.xml" <<'PY'
import json, sys, time
import libvirt, libvirt_qemu
c = libvirt.open("qemu:///system")
d = c.defineXML(open(sys.argv[1]).read())
d.create()
print(f"   da bat {d.name()}")

# ISO Windows hien "Press any key to boot from CD or DVD..." trong vai giay;
# khong ai bam thi no bo qua CD va boot vao o cung TRONG -> man hinh Recovery
# 0xc0000225, va ca lan dung lai that bai. Gui phim lien tuc cho qua cho do.
def key(qcode):
    events = [{"type": "key", "data": {"down": s, "key": {"type": "qcode", "data": qcode}}}
              for s in (True, False)]
    libvirt_qemu.qemuMonitorCommand(
        d, json.dumps({"execute": "input-send-event", "arguments": {"events": events}}), 0)

time.sleep(3)
for _ in range(30):
    key("spc")
    time.sleep(1)
print("   da bam phim qua man hinh 'Press any key to boot from CD'")
PY

# ------------------------------------------------------ 5. Cho cai xong
log "5. Cho Windows cai xong va agent.py song (toi da $AGENT_TIMEOUT_MIN phut)"
for i in $(seq 1 $((AGENT_TIMEOUT_MIN * 2))); do
  if agent_up; then echo "   agent song sau $((i / 2)) phut"; break; fi
  (( i % 10 == 0 )) && echo "   $((i / 2)) phut - dia guest $(du -h "$IMG/cuckoo1.qcow2" | cut -f1)"
  sleep 30
done
agent_up || die "agent khong len sau $AGENT_TIMEOUT_MIN phut - chup man hinh: python3 $HERE/tools/qmp.py shot /tmp/s.png"
curl -s --max-time 5 "http://$GUEST_IP:8000/" | head -c 200; echo

# Cho them de Windows on dinh (dich vu nen, dang nhap tu dong xong) truoc khi chup.
sleep 90

# ------------------------------------------------------------ 6. Snapshot
log "6. Chup snapshot sach 'snapshot1' khi may ao DANG CHAY"
python3 - <<'PY'
import libvirt, xml.etree.ElementTree as ET
c = libvirt.open("qemu:///system"); d = c.lookupByName("cuckoo1")
s = d.snapshotCreateXML(
    "<domainsnapshot><name>snapshot1</name>"
    "<description>CAPE clean state</description></domainsnapshot>", 0)
state = ET.fromstring(s.getXMLDesc(0)).findtext("state")
print(f"   snapshot {s.getName()} | trang thai: {state}")
if state != "running":
    raise SystemExit("   CAPE doi snapshot o trang thai 'running'")
PY

# ---------------------------------------------------------- 7. Cau hinh CAPE
log "7. Tro CAPE vao guest va snapshot"
cp "$CAPE/conf/kvm.conf" "$CAPE/conf/kvm.conf.bak.$(date +%s)"
python3 - "$CAPE/conf/kvm.conf" "$GUEST_IP" <<'PY'
import re, sys
path, ip = sys.argv[1], sys.argv[2]
s = open(path).read()
s = re.sub(r"(?m)^machines\s*=.*$", "machines = cuckoo1", s)
block = re.search(r"(?ms)^\[cuckoo1\].*?(?=^\[|\Z)", s)
body = block.group(0)
body = re.sub(r"(?m)^ip\s*=.*$", f"ip = {ip}", body)
body = re.sub(r"(?m)^#?\s*snapshot\s*=.*$", "snapshot = snapshot1", body, count=1)
if "snapshot = snapshot1" not in body:
    body = body.rstrip("\n") + "\nsnapshot = snapshot1\n\n"
s = s.replace(block.group(0), body)
open(path, "w").write(s)
print("   kvm.conf: machines=cuckoo1, ip=" + ip + ", snapshot=snapshot1")
PY
sed -i "s/^ip *=.*/ip = $HOST_IP/" "$CAPE/conf/cuckoo.conf"
grep -nE "^ip *=" "$CAPE/conf/cuckoo.conf" | sed 's/^/   cuckoo.conf (resultserver) /'
systemctl restart cape cape-processor
sleep 30

# ------------------------------------------------------------- 8. Kiem tra
log "8. Kiem tra"
for s in cape cape-processor cape-web cape-rooter; do
  printf "   %-16s %s\n" "$s" "$(systemctl is-active "$s")"
done
journalctl -u cape -n 40 --no-pager | grep -E "useable machine|snapshot|Waiting for analysis|ERROR" | tail -5 | sed 's/^/   /'
[[ "$(systemctl is-active cape)" == active ]] || die "cape khong chay - xem: journalctl -u cape -n 80"
log "XONG. Nop thu: curl -F file=@mau.exe http://127.0.0.1:8000/apiv2/tasks/create/file/"
