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

## Vì sao UEFI nạp dạng ROM (không BIOS, không pflash)

Ba cách nạp firmware, chỉ một cách thoả cả hai điều kiện: Windows 11 cài được
**và** libvirt chụp được snapshot (thứ CAPE bắt buộc để trả máy về trạng thái
sạch sau mỗi mẫu).

| Cách nạp | Windows 11 cài được? | Snapshot nội bộ? |
|---|---|---|
| BIOS (SeaBIOS) | **Không** | Có |
| UEFI pflash (`OVMF_CODE` + NVRAM) | Có | **Không** |
| **UEFI ROM (`OVMF.fd`)** | **Có** | **Có** |

**BIOS không dùng được.** ISO Windows 11 LTSC dừng ở màn hình Recovery
`0xc0000225` ngay khi bootmgr nạp xong, trước cả lúc Setup chạy. Đã thử và
loại trừ: q35 và i440fx, SATA và IDE, 4 GB và 6 GB RAM, bỏ `kvm hidden`, đổi
`cache`, bỏ ổ CD phụ, và dựng lại ISO nhỏ hơn 4,5 GB bằng `genisoimage`
(không tái lập được cấu trúc boot của Microsoft: `CDBOOT: Couldn't find
BOOTMGR`). Logo Windows có hiện với i440fx, tức bootmgr chạy được rồi mới
hỏng khi nạp `boot.wim` — ISO này chỉ có đường boot UEFI dùng được.

**pflash không snapshot được.** libvirt trả lời thẳng:

```
Operation not supported: internal snapshots of a VM with pflash based
firmware are not supported
```

Và trên host này không vá được bằng NVRAM qcow2: schema libvirt 8.0 chỉ cho
`<nvram template=...>`, chưa có thuộc tính `format` (có từ 8.5).

**ROM thì được cả hai.** `/usr/share/ovmf/OVMF.fd` là bản gộp code+vars, nạp
như ROM nên không sinh file NVRAM — không còn pflash, snapshot chạy. Đánh đổi:
biến UEFI không lưu qua mỗi lần tắt máy, nên `provision.cmd` chép
`bootmgfw.efi` sang đường dẫn dự phòng `\EFI\Boot\BOOTX64.EFI`.

## Lỗi thật sự chặn snapshot: `migratable='off'`

Trước khi đụng tới firmware, snapshot đã hỏng vì một dòng khác:

```
cannot migrate domain: State blocked by non-migratable CPU device (invtsc flag)
```

`<cpu mode='host-passthrough' migratable='off'>` cho guest thấy cờ `invtsc`,
và chụp snapshot có RAM thì về bản chất là một lần migrate, nên libvirt từ
chối. Đổi thành `migratable='on'` là xong. Lỗi này dễ bị quy nhầm cho UEFI vì
cả hai cùng làm snapshot thất bại.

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

**6. Guest phải có tag kiến trúc, nếu không mọi mẫu đều `failed_analysis`.**
CAPE gắn tag `x86`/`x64` theo file nộp vào rồi tìm máy có tag khớp. Máy chỉ
khai `platform = windows` thì log báo:

```
Failing unserviceable task because no matching machine could be found.
Requested tags: 'x64'. Available machine tags: {'windows': 1}
```

Đặt `arch = x64` và `tags = x64,x86` trong `conf/kvm.conf`.

**7. Máy ảo phải ở trạng thái TẮT khi CAPE rảnh.**
CAPE tự revert snapshot khi nhận task. Nếu máy đang chạy sẵn, nó báo
`Trying to start a virtual machine that has not been turned off` rồi
`cuckoo1 is dead!`, và mọi task sau đó hỏng cho tới khi khởi động lại
`cape.service`. Sau khi can thiệp tay vào guest, nhớ `destroy` máy ảo.

**8. Guest cần `Pillow`.**
Thiếu thì module chụp màn hình của analyzer báo `No module named 'PIL'`.
Không làm hỏng phân tích nhưng mất ảnh màn hình — thứ đáng giá khi trình bày.
Cài bằng `C:\Python3\python.exe -m pip install Pillow` rồi **chụp lại
snapshot**, vì mọi thay đổi không nằm trong snapshot đều mất khi revert.

## Phương án dự phòng nếu snapshot hỏng

Giữ `cuckoo1-clean.qcow2` chỉ đọc, cho máy ảo chạy trên overlay, sau mỗi lần
phân tích xoá overlay và tạo lại. Sạch tuyệt đối nhưng máy phải khởi động lại
từ đầu mỗi lần (chậm hơn revert snapshot vài phút).

Khi định nghĩa lại domain: **define bản mới TRƯỚC rồi mới undefine bản cũ**.
Làm ngược lại mà `defineXML` lỗi thì domain biến mất khỏi libvirt (đĩa vẫn
còn, nhưng phải dựng lại định nghĩa).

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
curl -s --max-time 3 http://192.168.122.105:8000/   # {"message": "CAPE Agent!", "is_user_admin": true}
systemctl is-active cape                             # "active", không còn "activating"
journalctl -u cape -n 30 | grep "useable machine"    # CAPE thấy cuckoo1
```

`is_user_admin` phải là `true`. Nếu `false` thì agent đang chạy không có quyền
quản trị, CAPE sẽ không hook được tiến trình và báo cáo về rỗng.

Mốc cuối cùng là một lần phân tích thật cho ra hành vi, không phải báo cáo rỗng:

```
malscore: 7.0 | signatures: 17 | processes: 1 | tổng API calls: 1647
```

(số liệu thật khi detonate `putty.exe` trên guest này, 14/11/2026)

## Một lỗi không nằm ở guest

`cape.service` từng crash liên tục với
`Unable to bind ResultServer on 192.168.1.1:2042`. Nguyên nhân: `ip =` trong
`/opt/CAPEv2/conf/cuckoo.conf` trỏ vào `192.168.1.1`, còn bridge thật là
`virbr0 = 192.168.122.1`. Trông như lỗi máy ảo, thực ra là một dòng cấu hình.
`rebuild.sh` tự đặt lại dòng này.
