# `deploy/guest/` — cấu hình máy ảo phân tích (CAPE guest)

Ba file dưới đây dựng lại được toàn bộ máy ảo Windows mà CAPEv2 dùng để
detonate mã độc. Để ở đây để việc triển khai **tái lập được**, không phải
"làm tay một lần rồi quên".

| File | Việc |
|---|---|
| `cuckoo1.xml` | Định nghĩa máy ảo cho libvirt: 4 GB RAM, 2 vCPU, UEFI (OVMF), đĩa SATA, NIC `e1000e` trên `virbr0` |
| `autounattend.xml` | Cài Windows **hoàn toàn tự động** — không bấm chuột |
| `provision.cmd` | Chạy ở lần đăng nhập đầu: tắt Defender/Update/Firewall/UAC, đặt IP tĩnh, cài Python + `agent.py` |

## Dựng lại từ đầu

```bash
# 1. Tải ISO Windows 11 Enterprise LTSC Evaluation (chính thức, miễn phí 90 ngày)
wget -O /var/lib/libvirt/images/win11ltsc.iso \
  "https://software-static.download.prss.microsoft.com/dbazure/888969d5-f34g-4e03-ac9d-1f9786c66749/26100.1742.240906-0331.ge_release_svc_refresh_CLIENT_LTSC_EVAL_x64FRE_en-us.iso"

# 2. Dựng ISO phụ chứa answer file + agent + Python
mkdir -p /tmp/capesetup
cp deploy/guest/autounattend.xml deploy/guest/provision.cmd /tmp/capesetup/
cp /opt/CAPEv2/agent/agent.py /tmp/capesetup/
wget -O /tmp/capesetup/python-installer.exe \
  https://www.python.org/ftp/python/3.10.11/python-3.10.11-amd64.exe
genisoimage -J -r -V CAPESETUP -o /var/lib/libvirt/images/capesetup.iso /tmp/capesetup/

# 3. Tạo đĩa + định nghĩa máy ảo
qemu-img create -f qcow2 /var/lib/libvirt/images/cuckoo1.qcow2 40G
virsh define deploy/guest/cuckoo1.xml
virsh start cuckoo1
```

## Ba chỗ dễ sai (đã trả giá để biết)

**1. Thứ tự boot phải khai theo TỪNG thiết bị.**
Dùng `<boot dev='cdrom'/>` chung chung với **hai** ổ CD thì UEFI có thể thử
`capesetup.iso` trước — file đó không bootable — rồi rơi vào UEFI Shell.
Phải dùng `<boot order='1'/>` ngay trong phần tử đĩa của ISO Windows.

**2. Đổi boot order xong phải xoá NVRAM.**
NVRAM của UEFI nhớ thứ tự boot cũ. Định nghĩa lại máy ảo mà giữ NVRAM thì
vẫn hỏng như cũ: `virsh undefine cuckoo1 --nvram`.

**3. ISO nhiều edition thì phải chỉ rõ cài bản nào.**
ISO LTSC Eval chứa cả `LTSC` và `LTSC N`. Thiếu khối `<InstallFrom><MetaData>`
thì Setup dừng lại hỏi, và "cài tự động" không còn tự động.

## Chống phát hiện sandbox

`cuckoo1.xml` khai báo máy ảo giả dạng phần cứng thật — mã độc hiện đại đọc
SMBIOS/CPUID để biết mình đang bị quan sát rồi tự ngủ:

```xml
<kvm><hidden state='on'/></kvm>          <!-- giấu CPUID leaf của KVM -->
<sysinfo type='smbios'>
  <system>Dell Inc. OptiPlex 7090 · serial 7KJQ2M3</system>
  <bios>American Megatrends Inc. 2.07</bios>
```

Đây đúng là vấn đề làm mẫu `a205` trong đồ án cũ bị Cuckoo chấm **0.0 điểm**
trong khi VirusTotal xác nhận 52/74 engine — xem
[`docs/07`](../../docs/07-doi-chieu-cu-moi.md).

## Mốc xác nhận thành công

```bash
curl -s --max-time 3 http://192.168.122.105:8000/      # agent.py trả lời
systemctl is-active cape                                # phải là "active", không còn "activating"
```
