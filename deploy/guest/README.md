# `deploy/guest/` — cấu hình máy ảo phân tích (CAPE guest)

Ba file dưới đây dựng lại được toàn bộ máy ảo Windows mà CAPEv2 dùng để
detonate mã độc. Để ở đây để việc triển khai **tái lập được**, không phải
"làm tay một lần rồi quên".

| File | Việc |
|---|---|
| `rebuild.sh` | **Một lệnh dựng lại toàn bộ**: ISO phụ → guest mới → cài Windows → chờ agent → snapshot → cấu hình CAPE → kiểm tra |
| `cuckoo1.xml` | Định nghĩa máy ảo cho libvirt: 4 GB RAM, 2 vCPU, **BIOS**, đĩa SATA, NIC `e1000e` trên `virbr0` |
| `tools/qmp.py` | Điều khiển chuột/bàn phím của guest qua QMP và chụp màn hình — để cứu khi guest kẹt |
| `autounattend.xml` | Cài Windows **hoàn toàn tự động** — không bấm chuột |
| `provision.cmd` | Chạy ở lần đăng nhập đầu: tắt Defender/Update/Firewall/UAC, đặt IP tĩnh, cài Python + `agent.py` |

## Dựng lại từ đầu — một lệnh

```bash
sudo bash deploy/guest/rebuild.sh
```

Khoảng 40–60 phút, không cần thao tác tay. Script tự tải ISO Windows 11
Enterprise LTSC Evaluation (bản chính thức, miễn phí 90 ngày), dựng ISO phụ,
cài Windows, chờ `agent.py` trả lời trên `192.168.122.105:8000`, chụp snapshot
`snapshot1` khi máy ảo đang chạy, trỏ `kvm.conf` vào đó, rồi khởi động lại CAPE.

Kẹt ở đâu thì chụp màn hình guest để xem:

```bash
sudo python3 deploy/guest/tools/qmp.py shot /tmp/s.png
```

## Vì sao BIOS chứ không phải UEFI

Bản đầu dùng UEFI vì Windows 11 "đòi" UEFI. Hệ quả là một chuỗi rắc rối với
snapshot — thứ CAPE bắt buộc cần để trả máy ảo về trạng thái sạch sau mỗi mẫu:

```
internal snapshots of a VM with pflash based firmware are not supported
  → chuyển NVRAM sang qcow2
Format mismatch: loader.format='raw' nvram.format='qcow2'
  → chuyển cả loader OVMF sang qcow2
  → ...vẫn chưa chắc libvirt 9.2 chịu
```

Với **BIOS** thì không có pflash, snapshot nội bộ chạy ngay. Windows 11 vẫn cài
được nhờ các khoá `LabConfig` (bỏ qua TPM, Secure Boot, CPU) — cũng chính là
cách Microsoft hỗ trợ. Sandbox không cần Secure Boot, nên đánh đổi này không
mất gì.

## Những chỗ dễ sai (đã trả giá để biết)

**1. Thứ tự boot phải khai theo TỪNG thiết bị.**
Dùng `<boot dev='cdrom'/>` chung chung với **hai** ổ CD thì UEFI có thể thử
`capesetup.iso` trước — file đó không bootable — rồi rơi vào UEFI Shell.
Phải dùng `<boot order='1'/>` ngay trong phần tử đĩa của ISO Windows.

**2. Đổi boot order xong phải xoá NVRAM.**
NVRAM của UEFI nhớ thứ tự boot cũ. Định nghĩa lại máy ảo mà giữ NVRAM thì
vẫn hỏng như cũ: `virsh undefine cuckoo1 --nvram`.

**3. `International-Core` phải có ở CẢ hai pass, không chỉ `windowsPE`.**
Đặt nó chỉ ở `windowsPE` thì Windows 11 vẫn dừng ở *"Is this the right country
or region?"*. OOBE không được bỏ qua → `FirstLogonCommands` không bao giờ chạy
→ `provision.cmd` không chạy → không có `agent.py`. Triệu chứng dễ nhầm: máy ảo
lên mạng, cổng 135/139/445/3389 mở, nhưng cổng 8000 đóng.

**4. Đừng chữa OOBE bằng registry.**
Các khoá `HKLM\SYSTEM\Setup\OOBEInProgress=0` và
`ChildCompletion\setup.exe=3` có tác dụng tức thời nhưng **không giữ được qua
reboot** trên Windows 11 LTSC 2024 — khởi động lại là OOBE quay về từ đầu. Cách
đúng là sửa `autounattend.xml` cho tử tế ngay từ đầu.

**5. ISO nhiều edition thì phải chỉ rõ cài bản nào.**
ISO LTSC Eval chứa cả `LTSC` và `LTSC N`. Thiếu khối `<InstallFrom><MetaData>`
thì Setup dừng lại hỏi, và "cài tự động" không còn tự động.

## (Lưu trữ) Snapshot với UEFI — vì sao đã bỏ

CAPE revert máy ảo về snapshot sạch sau mỗi lần phân tích. Với guest UEFI thì
vướng một chuỗi:

```
internal snapshots of a VM with pflash based firmware are not supported
  → chuyển NVRAM sang qcow2:  qemu-img convert -f raw -O qcow2 ...
Format mismatch: loader.format='raw' nvram.format='qcow2'
  → chuyển CẢ loader OVMF sang qcow2
```

Kết quả: cả `<loader>` lẫn `<nvram>` đều phải `format='qcow2'`.

```xml
<loader readonly='yes' type='pflash' format='qcow2'>/var/lib/libvirt/images/OVMF_CODE_4M.qcow2</loader>
<nvram format='qcow2'>/var/lib/libvirt/qemu/nvram/cuckoo1_VARS.qcow2</nvram>
```

Lưu ý khi định nghĩa lại domain: **define bản mới TRƯỚC rồi mới undefine bản cũ**.
Làm ngược lại mà `defineXML` lỗi thì domain biến mất khỏi libvirt (đĩa vẫn còn,
nhưng phải dựng lại định nghĩa).

Phương án dự phòng nếu snapshot vẫn không được: dùng **backing file** — giữ
`cuckoo1-clean.qcow2` chỉ đọc, cho máy ảo chạy trên overlay, sau mỗi lần phân
tích xoá overlay và tạo lại. Sạch tuyệt đối, mất 1 giây.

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
curl -s --max-time 3 http://192.168.122.105:8000/      # {"message": "CAPE Agent!", ...}
systemctl is-active cape                                # "active", không còn "activating"
journalctl -u cape -n 30 | grep "useable machine"       # CAPE thấy cuckoo1
```

## Một lỗi không nằm ở guest

`cape.service` từng crash liên tục với
`Unable to bind ResultServer on 192.168.1.1:2042`. Nguyên nhân: `ip =` trong
`/opt/CAPEv2/conf/cuckoo.conf` trỏ vào `192.168.1.1`, còn bridge thật là
`virbr0 = 192.168.122.1`. Trông như lỗi máy ảo, thực ra là một dòng cấu hình.
`rebuild.sh` tự đặt lại dòng này.
