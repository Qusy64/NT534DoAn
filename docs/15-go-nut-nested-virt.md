# 15 — Gỡ nút thắt: vì sao CAPE không phân tích động được

> Đo ngày 31/12/2026 trên chính máy của Long. Mọi con số dưới đây là đo thật, không suy đoán.

## Triệu chứng và bằng chứng

Bật máy ảo phân tích `cuckoo1` → **cả máy ảo Ubuntu khởi động lại**. Thử 3 lần, 3 lần đều vậy:

| Lần | Việc làm | Kết quả |
|---|---|---|
| 1 | `virsh snapshot-revert cuckoo1 snapshot1 --running` | reboot |
| 2 | nộp mẫu cho CAPEv2 thật qua gateway (scheduler tự bật VM) | reboot |
| 3 | `virsh start cuckoo1` | reboot, `uptime` về 0 phút |

Bằng chứng về nguyên nhân:

- VirtualBox **có** đưa VT-x thật vào guest: `/proc/cpuinfo` có `vmx ept vpid tpr_shadow flexpriority vnmi`
- `kvm_intel.nested = Y`
- **Không** có lỗi nạp KVM trong `dmesg`
- **Không** có OOM, **không** có kernel panic trong `journalctl -k -b -1`
- CPU thật: Intel Core i5-12400F · `systemd-detect-virt` = `oracle`

Guest Ubuntu **không tự chết** — nó bị giết từ bên ngoài. Đó là VirtualBox sập (Guru Meditation) khi guest bên trong kích hoạt VT-x lồng.

## Hệ quả: CAPE chỉ chạy được một nửa

Mở bất kỳ report nào trên dashboard sẽ thấy:

```
#51 Bginfo.exe   malscore=0.5   signatures=6   tiến trình=0   API=0
                 signature TĨNH: 6/6
```

| Nửa của CAPE | Trạng thái |
|---|---|
| **Phân tích tĩnh** — bóc PE, YARA, signature tĩnh, ánh xạ MITRE | **chạy thật** |
| **Phân tích động** — chạy file trong máy ảo, ghi lời gọi API | **không chạy** |

Nên report **là thật**, nhưng tab Behavior trống. Đó cũng là lý do `Bginfo.exe` — công cụ thật của Microsoft — bị chấm `BLOCK`: chỉ có dữ liệu tĩnh, mà PE đó có TLS callback và overlay nên trông giống packer.

## ⚠ Rào đĩa đang bảo vệ máy — đừng vội dọn

`cuckoo.conf` đặt `freespace = 50000` (50 GB) nhưng đĩa chỉ còn ~47 GB, nên scheduler **từ chối nhận task**. Nghe như lỗi, nhưng nó đang là thứ **duy nhất ngăn vòng lặp sập máy**.

Dọn đủ 50 GB → scheduler nhận task → thử bật máy ảo → **sập** → khởi động lại → lại thử.

Chỉ dọn đĩa **sau khi** đã xử lý được nguyên nhân gốc.

## Làm rõ một hiểu nhầm quan trọng

**"Chuyển sang Hyper-V" KHÔNG phải "chuyển sang máy thật".**

Đổi VirtualBox sang Hyper-V **vẫn là ảo hoá lồng** — chỉ đổi hypervisor ở lớp ngoài. Máy ảo Ubuntu vẫn là máy ảo, vẫn phải bật nested virtualization để KVM bên trong chạy được Windows 11.

Nested virt của Hyper-V ổn định hơn VirtualBox, nhưng đó là **"đỡ sập hơn"**, không phải **"hết nguy cơ sập"**.

Chỉ **bare-metal** (Ubuntu chạy thẳng trên phần cứng) mới bỏ hẳn tầng lồng: lúc đó `cuckoo1` là một máy ảo KVM bình thường, không còn "lồng" gì nữa.

## Năm hướng, xếp theo khuyến nghị

| # | Hướng | Công sức | Rủi ro | Kết luận |
|---|---|---|---|---|
| **4** | **TCG** — đổi `cuckoo1` từ `kvm` sang `qemu` | **Thấp** | Thấp cho dữ liệu; mất hiệu năng; **nhiều khả năng mất cơ chế chống phát hiện sandbox** | **Làm ngay** để thoát vòng lặp sập — nhưng là giải pháp **tạm** |
| **2** | **Dual-boot Ubuntu** trên chính máy Long | Trung bình | Trung bình, có kiểm soát nếu sao lưu trước | **Nên làm** nếu chỉ có một máy |
| **3** | **Máy thứ hai** cài Ubuntu thật | Cao | Thấp — không đụng máy chính | **Nên làm** nếu có máy đạt VT-x + 8 GB RAM + 100 GB |
| 1 | CAPE thẳng trên Windows / WSL2 | Cao | Cao | **Không làm** — CAPE chính thức chỉ hỗ trợ Linux |
| 5 | Dịch vụ sandbox đám mây | Thấp | Riêng tư + lệch mục tiêu đồ án | **Không làm**, trừ cấp cứu |

**Chưa có trong bảng: cập nhật VirtualBox lên bản mới nhất.** Nested VT-x được cải thiện qua từng bản, và đây là thứ rẻ nhất để thử (~15 phút, không đụng máy ảo). Khả năng ăn không cao nhưng chi phí gần bằng 0 — **nên thử trước tiên**, trước cả hướng 4.

---

## Phương án: Bỏ nested virt — chạy CAPE không cần máy ảo lồng nhau

Gốc của sự cố là VirtualBox đưa VT-x thật vào máy ảo Ubuntu, rồi KVM bên trong máy ảo đó lại dùng chính VT-x đó cho `cuckoo1` — hai tầng ảo hóa phần cứng chồng lên nhau trên cùng một bộ CPU vật lý. Khi tầng trong (KVM) đụng tới VT-x theo cách tầng ngoài (VirtualBox) không xử lý nổi, VirtualBox "Guru Meditation" và kéo sập luôn máy ảo Ubuntu đang chứa CAPE. Phương án này không cố vá lỗi đó — nó bỏ hẳn một trong hai tầng ảo hóa, vì nested virtualization vốn là tính năng không ổn định ngay cả trên phần mềm ảo hóa tốt nhất.

Dưới đây là 5 hướng, xếp theo thứ tự được hỏi.

### 1. Chạy CAPE thẳng trên Windows của Long?

**Không được, và không nên cố.** CAPEv2 chính thức chỉ hỗ trợ Linux (Ubuntu/Debian) — script cài đặt chính thức (`cape2.sh`, `kvm-qemu.sh` mà chính đồ án này dùng ở `docs/05-trien-khai.md`) giả định `apt`, `systemd`, iptables, LVM. Không có bản Windows chính thức, không có hướng dẫn cộng đồng nào được CAPE project công nhận.

Về WSL2: WSL2 tự nó là một máy ảo chạy trên nền Hyper-V của Windows, không phải Linux chạy thẳng trên phần cứng. Muốn WSL2 chạy KVM có tăng tốc phần cứng bên trong, bạn cần Windows cấp *nested virtualization* cho chính máy ảo WSL2 đó — tức là bạn vẫn đang xếp một hypervisor lồng bên trong một hypervisor khác (Windows vật lý → Hyper-V/WSL2 → KVM lồng trong đó → Windows 11 guest), cùng kiểu cấu trúc "hai tầng ảo hóa phần cứng chồng nhau" đang gây sập hiện nay (VirtualBox → KVM) — chỉ đổi hypervisor ngoài từ VirtualBox sang Hyper-V, không loại bỏ được việc lồng nhau. Ngay cả trên phần cứng hoạt động tốt, cũng không có gì đảm bảo nested KVM dưới WSL2 ổn định — đây là tính năng còn non, không phải thứ được tài liệu hóa đầy đủ như một nền tảng production (dữ kiện đã cho không nêu bản Windows cụ thể của Long là 10 hay 11, nên không giả định ở đây). Thêm nữa, bật Hyper-V để có WSL2 có thể buộc VirtualBox đổi cách truy cập phần cứng ảo hóa (từ VT-x trực tiếp sang chạy qua Windows Hypervisor Platform/Hyper-V) — bằng chứng đã có (`systemd-detect-virt = oracle`, đo được từ bên trong máy ảo Ubuntu) chỉ xác nhận tầng ngay trong guest đang thấy VirtualBox, **không** xác nhận được bản thân VirtualBox ở tầng Windows host hiện truy cập VT-x trực tiếp hay đã qua Hyper-V — lệnh đó chạy bên trong guest, không nhìn được cách host phía ngoài đang làm việc với phần cứng. Dù chưa biết chắc trạng thái hiện tại, bật thêm Hyper-V vẫn là thêm một biến số mới (đổi backend ảo hoá của VirtualBox) trên một hệ thống đã biết là đang sập.

**Công sức:** cao nếu cố — phải bật Hyper-V, cài WSL2, tìm cách enable nested virt cho bản Windows của Long, rồi mới tới việc cài CAPE trong môi trường mà CAPE chưa từng được kiểm chứng chạy ổn.
**Rủi ro:** cao — nhiều khả năng gặp đúng kiểu lỗi đang có hoặc tệ hơn, không có cộng đồng CAPE nào để tham khảo khi hỏng.
**Kết luận: KHÔNG làm.** Không giải quyết nguyên nhân gốc (vẫn là nested), chỉ đổi nhà cung cấp hypervisor lồng nhau.

### 2. Dual-boot Ubuntu trên chính máy Long

Không xóa Windows — chỉ thu nhỏ phân vùng Windows bằng công cụ có sẵn, tạo phân vùng mới, cài Ubuntu cạnh đó, trình cài Ubuntu tự thêm mục chọn Windows vào GRUB.

**Cần làm rõ một điểm dễ nhầm trong dữ kiện đã cho:** con số "47 GB trống / 97 GB tổng" là dung lượng trống **bên trong ổ ảo LVM của máy ảo Ubuntu** (ổ ảo do VirtualBox cấp, nằm trong một file trên ổ đĩa Windows) — **không phải** dung lượng trống thật trên ổ đĩa vật lý Windows của Long. Hai con số này không liên quan gì đến nhau. Trước khi quyết định hướng này, Long phải tự kiểm tra dung lượng trống thật trên ổ đĩa Windows, lệnh này an toàn (chỉ đọc):

```powershell
# Chạy trên WINDOWS, PowerShell (không cần quyền quản trị)
Get-Volume
```

**Dung lượng cần:** tối thiểu khoảng 100 GB cho phân vùng Ubuntu (Ubuntu + CAPEv2 base ~20-30 GB, cộng file `.qcow2` của `cuckoo1` hiện đang là 19 GB, cộng chỗ cho report/log tích lũy theo thời gian). 150 GB thì thoải mái hơn, tránh phải mở rộng phân vùng lần nữa sau này.

**Việc bắt buộc trước khi đụng tới phân vùng (mất dữ liệu nếu bỏ qua):**

1. Tắt Fast Startup — tính năng này để Windows ở trạng thái "ngủ đông một phần", làm filesystem bị đánh dấu "dirty" và có thể khiến thao tác resize phân vùng từ bên ngoài (kể cả từ trình cài Ubuntu) thất bại hoặc hỏng dữ liệu:

```powershell
# Chạy trên WINDOWS, cần quyền quản trị (PowerShell as Administrator)
powercfg /h off
```

Lệnh này tắt luôn cả hibernate, không chỉ Fast Startup — chấp nhận được vì máy đang dùng để ảo hóa, không cần ngủ đông.

2. Sao lưu toàn bộ Windows **trước khi** đụng vào phân vùng. Khuyến nghị dùng giao diện đồ họa — "Control Panel → Backup and Restore (Windows 7) → Create a system image" — ghi ra ổ đĩa ngoài hoặc ổ mạng, **không** dùng lệnh dòng lệnh để làm việc này (cú pháp `wbadmin` cho system image có nhiều tùy chọn, mình không chắc chắn 100% phiên bản chính xác cho bản Windows của Long — gõ sai sẽ khiến bạn tưởng đã backup mà thực ra không, rủi ro hơn cả việc không backup; giao diện đồ họa an toàn hơn nhiều so với đoán lệnh).

**Rủi ro còn lại ngay cả khi đã backup:** resize phân vùng NTFS từ trình cài Ubuntu nhìn chung ổn định (đây là thao tác hàng triệu người đã làm), nhưng nếu ổ đĩa có sector lỗi hoặc mất điện giữa chừng thì phân vùng Windows có thể hỏng — vì vậy backup ở bước trên không phải là thủ tục, mà là điều kiện bắt buộc. GRUB cài đè lên MBR/EFI boot entry: nếu có trục trặc, Windows Boot Manager vẫn khôi phục được bằng đĩa cài Windows + `bootrec /fixboot` và `bootrec /rebuildbcd` (cú pháp chính xác cần kiểm lại tùy phiên bản Windows — đây là việc làm khi sự cố đã xảy ra, không phải việc làm trước).

**Công sức:** trung bình — thu nhỏ phân vùng, cài Ubuntu 22.04 (khoảng 30-45 phút), sau đó **phải chọn một trong hai:** cài lại CAPEv2 từ đầu theo đúng các bước đã làm thành công ở `docs/05-trien-khai.md` + `deploy/guest/`, hoặc thử di chuyển máy ảo VirtualBox hiện tại — nhưng máy ảo VirtualBox "cape-ubuntu" không di chuyển thẳng ra kim loại trần được (khác driver, khác tên thiết bị mạng/đĩa), nên thực chất đây vẫn là **cài lại từ đầu**, không có đường tắt.

**Rủi ro:** trung bình, có kiểm soát được (backup + tắt Fast Startup là hai lớp phòng ngừa chính). Không phải rủi ro kiểu "có thể sập bất cứ lúc nào" như đang gặp.

**Kết luận: ĐÂY LÀ HƯỚNG NÊN LÀM nếu Long muốn giữ nguyên một máy, không mua/mượn máy thứ hai.** Thoát vĩnh viễn khỏi nested virtualization, Windows vẫn còn nguyên, nhưng phải chấp nhận cài lại CAPE từ đầu và dành ra nửa ngày tới một ngày làm việc (kể cả thời gian backup).

### 3. Dùng máy thứ hai cài Ubuntu thật

Cấu hình tối thiểu, dựa trên tải thực tế hiện tại (CAPE + một máy ảo Windows 11 phân tích, không có mẫu chạy song song):

| Thành phần | Tối thiểu | Lý do |
|---|---|---|
| CPU | Hỗ trợ VT-x (Intel) hoặc AMD-V, **bật trong BIOS/UEFI** | KVM không chạy tăng tốc nếu thiếu — máy cũ/laptop giá rẻ đôi khi khóa tùy chọn này trong BIOS, phải kiểm tra trước, không giả định có |
| RAM | 8 GB (máy ảo Windows 11 ăn 4 GB, phần còn lại cho Ubuntu + CAPEv2 + các tiến trình `cape-processor`) | 16 GB thì thoải mái, không phải canh chỉnh |
| Ổ đĩa | ~100 GB trống, ưu tiên SSD | CAPE revert snapshot liên tục, I/O nặng; ổ cơ (HDD) làm chậm đáng kể từng lần phân tích |
| Mạng | Có cổng Ethernet hoặc Wi-Fi ổn định để gateway AMP gọi tới CAPE qua API | Theo kiến trúc hiện tại của đồ án (`AMP_CAPE_URL` trỏ sang máy sandbox) |

Kiểm tra VT-x/AMD-V sau khi đã cài Ubuntu lên máy thứ hai (cùng cách đã dùng để xác nhận trên máy hiện tại):

```bash
# Chạy trong Ubuntu (máy thứ hai, sau khi cài)
grep -o 'vmx\|svm' /proc/cpuinfo | sort -u
```

```bash
# Chạy trong Ubuntu (máy thứ hai), cài gói kiểm tra rồi chạy
sudo apt install -y cpu-checker
kvm-ok
```

Nếu `kvm-ok` báo `KVM acceleration can be used` thì máy đủ điều kiện.

**Công sức:** cao — cài Ubuntu 22.04 sạch, rồi lặp lại toàn bộ các bước đã làm (CAPEv2, `cape-rooter`, gateway AMP, và đặc biệt là phần chống phát hiện sandbox đã tốn công làm trong `cuckoo1.xml` — SMBIOS giả, `kvm hidden`). Không có cách rút ngắn đáng tin cậy: thử clone nguyên đĩa máy ảo "cape-ubuntu" sang máy vật lý khác về lý thuyết khả thi (boot live USB, `dd`/clone LVM, sửa lại UUID/fstab/initramfs/driver mạng cho phần cứng mới) nhưng rủi ro cao hơn cài sạch rất nhiều — khác driver mạng, khác driver đĩa, khác tên thiết bị — và các bước sửa chữa chính xác phụ thuộc vào máy đích cụ thể, **không nên đoán lệnh `dd`/`parted` cho việc này mà chưa biết chắc layout đĩa máy đích** — cần kiểm tra lại cú pháp từng bước trên chính máy đó, tốt hơn là cài sạch.

**Rủi ro:** thấp đối với máy Windows chính của Long (không đụng vào), nhưng phải xác nhận trước máy thứ hai thật sự có VT-x bật — nếu không, toàn bộ công cài sẽ không chạy được KVM tăng tốc, lại quay về vấn đề TCG chậm ở mục 4.

**Kết luận: ĐÁNG LÀM nếu có sẵn máy đạt tối thiểu VT-x + 8 GB RAM + 100 GB trống.** Đây là hướng sạch nhất về kiến trúc (không còn tầng ảo hóa lồng nào cả) và không rủi ro gì cho máy Windows chính. Nếu không có máy thứ hai đủ cấu hình, quay lại hướng 2.

### 4. Chạy `cuckoo1` bằng TCG (giả lập phần mềm, không cần VT-x)

Đổi loại domain từ `kvm` sang `qemu` khiến libvirt/QEMU giả lập toàn bộ CPU bằng phần mềm (TCG), không đụng tới VT-x của host nữa — máy ảo Ubuntu sẽ không còn bị kéo sập theo `cuckoo1`. Trước khi làm, một lưu ý từ chính repo: `docs/12-cai-len-may-cape.md` đã ghi nhận sẵn đúng triệu chứng này ("Máy CAPE hay offline sau khi VirtualBox crash (ảo hoá lồng)") và có cách né tạm bằng `AMP_WAIT=1800 make deploy`, đồng thời cảnh báo hệ apt trên máy CAPE "đang gãy phụ thuộc quanh qemu" do dùng bản qemu đã tuỳ biến cho sandbox (`kvm-qemu.sh`) — **không được chạy `apt --fix-broken install`** trên máy này vì có thể gỡ/hạ cấp qemu, giết luôn máy ảo phân tích. Việc sửa `cuckoo1.xml` dưới đây dùng lại đúng binary `qemu-system-x86_64` đã có (không cài gì mới), nên không chạm tới vấn đề apt đó, nhưng cần biết trước để không lỡ tay chạy `apt --fix-broken install` khi dọn dẹp.

**Sao lưu trước khi sửa — bắt buộc:**

```bash
# Chạy trong máy ảo Ubuntu "cape-ubuntu"
virsh dumpxml cuckoo1 > ~/cuckoo1-backup-$(date +%F).xml
```

Sửa domain (lệnh này mở trình soạn thảo, và `virsh edit` kiểm tra cú pháp/schema XML trước khi lưu — nếu sai cú pháp, nó báo lỗi và **không áp dụng**; nhưng đây chỉ là kiểm tra cú pháp, **không** đảm bảo cấu hình sẽ thực sự khởi động được — xem lưu ý về `host-passthrough` bên dưới):

```bash
# Chạy trong máy ảo Ubuntu "cape-ubuntu"
virsh edit cuckoo1
```

Trong đó đổi dòng mở đầu:

```xml
<domain type='kvm'>
```

thành:

```xml
<domain type='qemu'>
```

Hai lưu ý quan trọng khác cần xử lý cùng lúc, cả hai đều nằm trong khối `<features>`/`<cpu>` của `cuckoo1.xml` và đều gắn với phần "chống phát hiện sandbox" mà file này tự chú thích là "phần chống anti-VM của cải tiến 1":

1. **`<cpu mode='host-passthrough' check='none' migratable='on'>`** dùng để "lộ" CPU thật cho guest — dưới TCG, chế độ `host-passthrough` nhiều khả năng không áp dụng được (TCG không pass-through CPU thật, nó giả lập một CPU ảo). Cú pháp thay thế chính xác cần kiểm lại khi thử trực tiếp — nếu `virsh edit` hoặc `virsh start` báo lỗi ở khối `<cpu>`, cách an toàn là xóa hẳn khối đó để QEMU dùng CPU mặc định của TCG, rồi thử lại. Đừng đoán một `mode=` cụ thể để thay vào. Lưu ý: `virsh edit` chỉ chặn được lỗi cú pháp/schema lúc lưu — một `host-passthrough` không tương thích với TCG nhiều khả năng chỉ lộ ra khi thực sự `virsh start` chứ không phải lúc edit, nên **sau khi sửa xong phải thử `virsh start cuckoo1` ngay** để biết chắc, đừng coi việc lưu edit thành công là đã xong.

2. **`<features><kvm><hidden state='on'/></kvm></features>`** — đây là tính năng ẩn chữ ký CPUID của KVM, chỉ có nghĩa khi domain chạy `type='kvm'`. Dưới TCG, khối này nhiều khả năng vô nghĩa hoặc bị bỏ qua — tự kiểm tra, đừng giả định nó vẫn hoạt động như cũ.

**Hệ quả quan trọng hơn cả hiệu năng:** hai điểm trên không chỉ là chi tiết kỹ thuật vụn — chúng chính là cơ chế "chống phát hiện sandbox" mà `docs/02-cai-tien-1-cape.md` ghi là lý do đồ án đổi từ Cuckoo/VirtualBox sang CAPE/KVM ngay từ đầu (mẫu `a205` từng bị Cuckoo chấm `0.0` điểm dù VirusTotal xác nhận 52/74 engine, vì kỹ thuật anti-VM của mẫu phát hiện ra sandbox ảo). Chuyển `cuckoo1` sang TCG gần như chắc chắn làm mất chính cơ chế đó: TCG mô phỏng CPU hoàn toàn bằng phần mềm, nên bất kỳ mẫu nào đo thời gian thực thi (RDTSC) hay các đặc điểm hiệu năng khác đều phát hiện ngay đây là máy ảo giả lập — không chỉ "chạy chậm" như rủi ro hiệu năng dưới đây, mà còn "lộ sandbox" đúng kiểu lỗi đồ án từng gặp và đã cố sửa.

Nếu muốn quay lại `kvm` sau khi thử xong (file backup không dùng `--nvram` vì domain này nạp UEFI qua ROM, không có file NVRAM riêng — khác với lưu ý `--nvram` ở `deploy/guest/README.md` vốn nói về việc đổi boot order):

```bash
# Chạy trong máy ảo Ubuntu "cape-ubuntu", để khôi phục bản gốc
virsh define ~/cuckoo1-backup-2026-12-31.xml
```

**Phân tích khả thi (phần hiệu năng) — nói thẳng, không có số đo thật từ máy Long cho hướng này (chưa ai thử), chỉ có kiến thức chung về TCG:**

- TCG giả lập CPU bằng phần mềm chậm hơn KVM có tăng tốc phần cứng rất nhiều — theo kinh nghiệm cộng đồng QEMU, mức chậm đi cho tải nặng CPU thường ở khoảng một chục lần trở lên, có thể hơn nữa tùy việc guest làm gì. Đây là con số ước lượng chung, **không phải đo trên cấu hình của Long**.
- Windows 11 là hệ điều hành nặng lúc khởi động (dịch vụ nền, driver, Defender dù đã tắt một phần). Dưới TCG thuần, nhiều báo cáo cộng đồng ghi nhận thời gian boot Windows hiện đại kéo dài tới hàng chục phút thay vì dưới một phút như khi có KVM — lại là ước lượng chung, không phải số đã đo ở đây.
- CAPEv2 có timeout phân tích mặc định trong `conf/cape.conf` (khoảng 120-200 giây tùy bản, **cần Long tự mở file kiểm tra số chính xác trên máy mình** — không có trong dữ kiện đã cho).
- Nếu bản thân việc khởi động Windows 11 guest đã tốn vài phút tới hàng chục phút, thì chỉ riêng boot thôi đã có thể vượt quá hoặc nuốt gần hết timeout mặc định của CAPE — mẫu mã độc chưa kịp chạy thì phiên phân tích đã bị CAPE coi là hỏng/timeout.

**Cách kiểm tra thật thay vì đoán** — khởi động thử và đo thời gian tới khi agent phản hồi (tái dùng đúng cách đã xác nhận "mốc thành công" trong `deploy/guest/README.md`):

```bash
# Chạy trong máy ảo Ubuntu "cape-ubuntu", sau khi đã đổi sang type='qemu' và start lại domain
time until curl -s --max-time 2 http://192.168.122.105:8000/ >/dev/null; do sleep 5; done
```

Con số `time` trả về chính là thời gian boot thật trên máy của Long — so nó với timeout trong `conf/cape.conf` trước khi quyết định.

**Công sức:** thấp — chỉ sửa vài dòng XML, không cài gì mới.
**Rủi ro:** thấp cho dữ liệu (đã backup XML, máy ảo Ubuntu không còn bị ảnh hưởng vì TCG không đụng VT-x), nhưng rủi ro cao cho **hiệu năng** và có khả năng cao làm mất luôn **cơ chế chống phát hiện sandbox** — hai thứ khác nhau, cả hai cần được chấp nhận trước khi chọn hướng này.
**Kết luận: CHỈ dùng tạm để thoát vòng lặp sập máy ngay bây giờ, trong lúc dựng hướng 2 hoặc 3 lâu dài.** Không dùng làm giải pháp lâu dài cho một gateway cần phân tích nhiều mẫu — tốc độ nhiều khả năng không chịu nổi và khả năng chống phát hiện sandbox nhiều khả năng mất theo, nhưng **phải đo bằng lệnh `time` ở trên trên chính máy Long** trước khi kết luận chắc chắn, không suy ra từ con số chung chung.

### 5. Dịch vụ sandbox đám mây thay cho CAPE tự dựng

Gửi mẫu lên dịch vụ phân tích công cộng (dạng sandbox trực tuyến đa công cụ) thay vì chạy CAPE của riêng mình.

**Được:** không còn vấn đề ảo hóa nào cả — không máy ảo, không nested, không hạ tầng để bảo trì.

**Mất:**
- **Riêng tư/bảo mật:** nhiều dịch vụ công cộng miễn phí công khai mẫu và báo cáo đã nộp theo mặc định (trừ khi trả phí gói riêng tư) — nếu mẫu dùng cho đồ án có nguồn gốc nội bộ hoặc không nên công khai, đây là rò rỉ thật, không phải rủi ro lý thuyết.
- **Giấy phép/điều khoản sử dụng:** các gói miễn phí thường giới hạn số lượng request, tốc độ gọi API, và mục đích sử dụng (phi thương mại/cá nhân) — cần đọc kỹ điều khoản của từng dịch vụ cụ thể trước khi tích hợp tự động vào gateway, mình không có thông tin điều khoản hiện hành của từng dịch vụ để khẳng định chắc chắn ở đây.
- **Lệch mục tiêu đồ án:** kiến trúc hiện tại của AMP (`AMP_SANDBOX_BACKEND=cape` gọi thẳng vào CAPE nội bộ, cộng với toàn bộ phần chống phát hiện sandbox đã làm riêng cho `cuckoo1` — SMBIOS giả, `kvm hidden`) là một phần việc đã hoàn thành và là nội dung được đánh giá của đồ án NT534. Thay bằng dịch vụ ngoài nghĩa là bỏ phần việc đó, đổi luôn những gì đang được chứng minh/demo — đây là quyết định về phạm vi đồ án, không phải quyết định kỹ thuật thuần túy, Long/nhóm cần tự cân nhắc chứ đây không phải điều kỹ thuật có thể quyết thay.
- **Không chủ động được tốc độ/độ sẵn sàng:** hàng đợi của dịch vụ ngoài không do mình kiểm soát — rủi ro khi demo trực tiếp và dịch vụ phản hồi chậm hoặc gián đoạn đúng lúc.

**Công sức:** thấp về hạ tầng, nhưng phải viết lại phần tích hợp trong `amp/sandbox/` để gọi API dịch vụ ngoài thay vì CAPE nội bộ.
**Rủi ro:** riêng tư + lệch mục tiêu đồ án, không phải rủi ro kỹ thuật.
**Kết luận: KHÔNG làm**, trừ khi chỉ dùng tạm cho đúng một buổi demo cụ thể trong lúc hạ tầng CAPE thật đang sập — và kể cả vậy chỉ dùng mẫu sạch, không nhạy cảm, không phải mẫu thật dùng để đánh giá đồ án.

### Tóm tắt

| # | Hướng | Công sức | Rủi ro | Kết luận |
|---|---|---|---|---|
| 1 | CAPE thẳng trên Windows / WSL2 | Cao | Cao | Không làm |
| 2 | Dual-boot Ubuntu trên máy Long | Trung bình | Trung bình, có kiểm soát (backup trước) | **Nên làm** nếu chỉ có một máy |
| 3 | Máy thứ hai cài Ubuntu thật | Cao | Thấp (không đụng máy chính) | **Nên làm** nếu có máy đạt tối thiểu VT-x + 8 GB RAM + 100 GB |
| 4 | TCG cho `cuckoo1` (đổi `kvm`→`qemu`) | Thấp | Thấp cho dữ liệu; cao cho hiệu năng; nhiều khả năng mất cơ chế chống phát hiện sandbox (chưa đo, cần tự đo) | Dùng **tạm** để thoát vòng lặp sập, không dùng lâu dài |
| 5 | Dịch vụ sandbox đám mây | Thấp | Riêng tư + lệch mục tiêu đồ án | Không làm, trừ cấp cứu nhất thời |

Khuyến nghị thực tế theo thứ tự: dùng hướng 4 (TCG) ngay bây giờ để máy ảo Ubuntu ngừng bị kéo sập trong lúc chuẩn bị (chấp nhận mất khả năng chống phát hiện sandbox tạm thời, vì mục tiêu lúc này chỉ là ngừng sập chứ không phải phân tích thật), sau đó dựng lâu dài bằng hướng 2 (nếu chỉ có một máy) hoặc hướng 3 (nếu có máy thứ hai đạt cấu hình tối thiểu).

---

## Phương án: Đưa CAPE chạy thẳng trên máy thật (bare-metal), bỏ lớp ảo hóa lồng nhau

### Trước tiên, làm rõ một điểm quan trọng

"Chuyển CAPE sang máy thật" và "chuyển VirtualBox sang Hyper-V" **không phải cùng một việc**. Đổi từ VirtualBox sang Hyper-V vẫn là ảo hóa lồng nhau — chỉ đổi hypervisor ở lớp ngoài, máy ảo Ubuntu vẫn là máy ảo, vẫn phải bật nested virtualization để KVM bên trong nó chạy máy ảo Windows 11. Nested virt của Hyper-V được cho là ổn định hơn VirtualBox, nhưng đó là "đỡ sập hơn", không phải "hết nguy cơ sập".

Nếu đúng ý là máy thật theo nghĩa đen — Ubuntu chạy trực tiếp trên phần cứng, không qua lớp ảo hóa trung gian nào — đây mới là phương án giải quyết tận gốc: sau khi chuyển, không còn tầng nào "lồng" nữa. Ubuntu + KVM chạy thẳng trên CPU thật, máy ảo Windows 11 `cuckoo1` trở thành một máy ảo KVM bình thường (không nested).

### Vì sao điều này khớp đúng triệu chứng đã đo

Bằng chứng đã có: VirtualBox đưa VT-x thật vào guest Ubuntu (`vmx`, `ept`, `vpid`...), KVM nested đang bật, nhưng không có lỗi nạp KVM, không OOM, không kernel panic *bên trong* guest Ubuntu — nghĩa là guest Ubuntu bị giết từ bên ngoài, do tầng ảo hóa ngoài (VirtualBox) tự sập khi guest bên trong kích hoạt VT-x lồng (Guru Meditation). Bỏ hẳn tầng VirtualBox thì không còn "bên ngoài" nào để sập nữa.

### Hai lựa chọn khả thi

**Lựa chọn A — Dual-boot ngay trên máy Windows hiện tại**

Cần kiểm tra trước (chưa có số liệu, phải tự xem trên máy):
- Dung lượng trống **thật** trên ổ đĩa vật lý Windows (khác hoàn toàn với 47GB trống trong LVM — đó là trống *bên trong* VM, nằm trên một VDI, không liên quan). Dung lượng này phải đủ cho **cả hai** việc cùng lúc: phần sẽ shrink ra để cài Ubuntu mới, **và** chỗ để chứa file backup `cape-ubuntu-backup.ova` (xuất từ một VM đã cấp 100GB) trước khi xoá bớt gì — hai nhu cầu này cạnh tranh cùng một vùng trống trên cùng ổ đĩa, chưa chắc đủ chỗ cho cả hai cùng lúc.
- Trạng thái BitLocker (nếu ổ Windows mã hóa, phải backup khóa khôi phục trước khi đụng bảng phân vùng).
- Secure Boot / UEFI hay Legacy.

**Lựa chọn B — Dùng một máy vật lý riêng** nếu có sẵn — tách biệt hoàn toàn, không đụng máy Windows đang dùng, và không cần các bước shrink phân vùng ở dưới.

### Sao lưu trước khi làm bất cứ điều gì (bắt buộc, làm trước tiên, đúng thứ tự)

**0. Xác định trước đang backup đủ chưa — làm bước này ĐẦU TIÊN, trước khi copy bất cứ file nào:**
```
qemu-img info /var/lib/libvirt/images/cuckoo1.qcow2
virsh snapshot-list cuckoo1 --tree
```
Nếu `snapshot1` là *external* (một file rời, không nằm trong chính `cuckoo1.qcow2`), phải xác định đúng tên file đó và copy luôn, chứ không chỉ copy `cuckoo1.qcow2`. Làm bước này sau khi đã backup/chuyển xong là quá muộn — lúc đó có thể đã bỏ sót file.

Trên Windows (đã cài VirtualBox):
```
VBoxManage export "cape-ubuntu" --output cape-ubuntu-backup.ova
```
(dùng `--output` đầy đủ thay vì cờ tắt `-o`, vì tài liệu VBoxManage chính thức chỉ định nghĩa `--output`, tránh rủi ro lệnh bị từ chối ở phiên bản khác nhau)

Trong máy ảo Ubuntu (backup máy ảo `cuckoo1` — đảm bảo VM đang TẮT trước khi copy, để tránh bản backup không nhất quán):
```
virsh shutdown cuckoo1    # hoặc virsh destroy cuckoo1 nếu cần tắt cứng
virsh dumpxml cuckoo1 > cuckoo1.xml
virsh net-dumpxml default > libvirt-network-default.xml
cp /var/lib/libvirt/images/cuckoo1.qcow2 /path/luu/backup/cuckoo1.qcow2
```
(cần ít nhất 19GB trống ở nơi lưu; nếu bước 0 xác định có file snapshot external, copy thêm file đó)

`libvirt-network-default.xml` quan trọng vì nó chứa định nghĩa mạng NAT/DHCP đang gán IP `192.168.122.105` cho `cuckoo1` — IP mà `kvm.conf` của CAPE đang trỏ tới. Nếu libvirt cài mới không tự dựng lại đúng mạng này, `cuckoo1` có thể chạy nhưng CAPE không điều khiển được.

Trong máy ảo Ubuntu (backup cấu hình/CAPE):
```
sudo tar -czvf cape-config-backup.tar.gz /opt/CAPE /opt/amp
sudo systemctl cat cape cape-web cape-processor cape-rooter \
     amp-gateway amp-cape-stub amp-demo-files \
     > systemd-units-backup.txt
```
(`/opt/CAPE` là đường dẫn mặc định CAPEv2 — cần kiểm lại nếu cài chỗ khác trên máy thật. Các service `cape*` và `amp-*` thường có file đơn vị systemd nằm ở `/etc/systemd/system/`, **ngoài** `/opt/CAPE` và `/opt/amp` — lệnh `tar` ở trên không chụp lại các file đó, nên cần ghi riêng nội dung của chúng để tái tạo thủ công nếu bước cài lại CAPE không tự sinh ra service giống hệt.)

Nếu sẽ shrink phân vùng Windows: backup toàn bộ ổ Windows trước bằng công cụ disk-image (cần kiểm lại tên/phiên bản công cụ đang free tại thời điểm làm — không chốt tên cụ thể ở đây vì không chắc).

### Các bước chuyển (khung chung, không bịa chi tiết chưa chắc)

1. Export VM và sao lưu như mục trên để có bản backup sống (đã bao gồm kiểm tra snapshot, mạng libvirt, systemd units).
2. Tạo USB cài Ubuntu 22.04.5 (đúng bản đang dùng, để khớp kernel/driver).
3. Trên Windows — shrink phân vùng để lấy chỗ cho Ubuntu:
```
diskpart
list disk
select disk 0
list volume
select volume <số VOLUME lấy từ kết quả "list volume" ở trên — KHÔNG phải số phân vùng từ "list partition", hai cách đánh số có thể khác nhau>
shrink desired=<MB cần lấy>
```
(**phải tự kiểm lại số disk/volume thật trên máy trước khi chạy, và lấy đúng số từ "list volume" chứ không suy ra từ Disk Management hay "list partition"** — chọn sai volume là mất dữ liệu Windows)
4. Boot từ USB, cài Ubuntu vào vùng trống (chọn partitioning thủ công, không đụng phân vùng Windows).
5. Cài lại CAPE/KVM/libvirt theo đúng bản đã dùng, rồi phục hồi cấu hình từ backup thay vì viết lại từ đầu:
```
sudo tar -xzvf cape-config-backup.tar.gz -C /
```
Đối chiếu `systemd-units-backup.txt` để xác nhận các service `cape*`/`amp-*` được cài lại tạo ra service tương đương; nếu thiếu, tự tạo lại file đơn vị systemd dựa trên nội dung đã backup.
6. Phục hồi mạng libvirt từ `libvirt-network-default.xml` nếu mạng mặc định mới không khớp (kiểm bằng `virsh net-dumpxml default` trên máy mới và so với bản backup), rồi copy `cuckoo1.qcow2` (+ file snapshot external nếu có) + `cuckoo1.xml` vào vị trí mới, sửa lại đường dẫn disk trong XML cho khớp, rồi:
```
virsh define cuckoo1.xml
```
7. **Trước khi nộp mẫu thật, xem lại `freespace` trong `cuckoo.conf` đã phục hồi.** Giá trị `freespace=50000` hiện đang cố tình chặn scheduler để tránh vòng lặp sập trên máy ảo cũ — gốc rễ đó đã hết trên bare-metal, nhưng nếu phục hồi nguyên file config mà không chỉnh lại, scheduler trên máy thật vẫn sẽ không nhận task nào. Đặt lại `freespace` theo dung lượng trống thật của ổ đĩa bare-metal mới.

### Vì sao không còn cần "bật nested virtualization"

Khác biệt cốt lõi so với phương án Hyper-V: trên bare-metal, Ubuntu là hệ điều hành nền, không còn là guest của ai. KVM chạy VT-x thật trực tiếp — không còn khái niệm nested. `cuckoo1` là guest một tầng, như KVM chạy bình thường trên bất kỳ máy chủ Linux nào.

### Mạng — Tailscale

Không còn NAT hai lớp (Windows → VirtualBox NAT → KVM NAT) nên đơn giản hơn phương án Hyper-V: Tailscale chạy trên Ubuntu bare-metal nối thẳng NIC thật. Giữ nguyên mạng libvirt NAT nội bộ (192.168.122.0/24, đã phục hồi từ `libvirt-network-default.xml` ở bước trên) cho `cuckoo1` là đủ — nhưng tự kiểm tra ufw trên bản cài mới có chặn cổng 8000 (CAPE web) hay Tailscale không, vì cấu hình cũ có thể đã tắt ufw mà không ai nhớ ghi lại.

### Kiểm tra lại sau khi chuyển

- Trong Ubuntu bare-metal: `kvm-ok` và xem `/proc/cpuinfo` có `vmx` — giờ là VT-x thật của CPU, không "lộ" qua tầng ảo hóa nào.
- `systemd-detect-virt` phải trả về `none` (trước đây trả `oracle`).
- `virsh start cuckoo1`, để chạy vài giờ — vì không còn tầng ngoài, nếu máy thật tự khởi động lại thì đó là lỗi khác hẳn (driver, nguồn...), không còn liên quan nested virt.
- Xác nhận `freespace` trong `cuckoo.conf` đã được chỉnh lại (bước 7 ở trên) trước khi coi scheduler là "hoạt động bình thường".
- Nộp mẫu thật qua gateway AMP, theo dõi log CAPE, xác nhận máy ảo không bị kill giữa chừng và task thực sự được scheduler nhận (không chỉ là VM sống sót).

### Nếu thất bại thì quay lại thế nào

Toàn bộ quá trình trên không xóa máy ảo VirtualBox cũ — chỉ cài thêm Ubuntu mới cạnh Windows. Đường lùi: giữ nguyên máy ảo `cape-ubuntu` cũ, không gỡ VirtualBox, không xóa VDI, cho tới khi xác nhận bản bare-metal chạy ổn ít nhất vài ngày. Rủi ro thật sự nằm ở bước shrink phân vùng Windows — chọn sai volume hoặc shrink quá tay có thể hỏng Windows; đây là lý do bước backup toàn ổ Windows không được bỏ qua.

### Đánh giá

- **Công sức**: cao — cài hệ điều hành nền mới, phục hồi cấu hình, định nghĩa lại VM KVM, mạng libvirt và systemd units. Không phải "chuyển file là xong".
- **Rủi ro**: trung bình-cao, tập trung ở bước đụng phân vùng Windows thật. Rủi ro ở lớp CAPE/KVM giảm được phần nào nhờ phục hồi từ backup thay vì viết lại, **nhưng không phải là thấp** — bản backup ở trên đã được mở rộng để gồm cả mạng libvirt và systemd units đúng là vì bản nháp ban đầu thiếu hai phần đó; nếu bỏ qua, rủi ro ở lớp này sẽ cao hơn mô tả.
- **Khả năng thành công**: về mặt kỹ thuật, loại bỏ đúng nguyên nhân gốc (ảo hóa lồng) — không còn tầng nào để sập. Nhưng khả năng thành công *chung* của kế hoạch còn phụ thuộc một điều kiện nhị phân chưa đo: máy Windows có đủ dung lượng đĩa thật trống cho cả phần cài Ubuntu lẫn file backup OVA hay không. Chừng nào chưa đo con số đó trên máy thật, không nên gọi chung khả năng thành công là "cao" — đúng hơn là "cao về mặt kỹ thuật, có điều kiện về dung lượng đĩa chưa xác nhận".

### Lựa chọn nhẹ hơn để so sánh (không phải máy thật)

Nếu cài lại OS ngay lúc này quá nhiều việc, đổi VirtualBox → Hyper-V vẫn là ảo hóa lồng, chỉ đổi hypervisor ngoài — ít xâm lấn hơn nhưng không giải quyết tận gốc, vẫn có khả năng sập, chỉ thấp hơn. Nêu ra để so sánh mức đánh đổi công sức/triệt để, không phải điều được hỏi ở đây.

---

Câu bạn hỏi ("làm sao chuyển CAPE sang máy thật") là một hướng **khác hẳn** với bản nháp đang được rà soát ở trên (bản đó là phương án *giữ nguyên VirtualBox và vá lỗi nested*). Vì hai hướng này xung đột về chiến lược, mình trả lời thẳng câu hỏi thật của bạn trước — tức là cách bỏ hẳn lớp ảo hoá lồng (nested) và đưa CAPE (hoặc ít nhất là máy phân tích) ra phần cứng thật.

## Vì sao "chuyển sang máy thật" là hướng đúng về mặt kỹ thuật

Lỗi Guru Meditation khi nested VT-x (VirtualBox giả lập VT-x cho Ubuntu, rồi Ubuntu lại dùng VT-x đó để chạy KVM) là lỗi **kiến trúc**, không phải lỗi cấu hình. Vá bằng cách đổi CPU model, giảm RAM, update VirtualBox chỉ giảm tần suất crash chứ không triệt tiêu được gốc rễ — vì gốc rễ là "ảo hoá ảo hoá" (hypervisor-trong-hypervisor), một tổ hợp mà engine nested của VirtualBox vốn chưa ổn định ở mọi tải. Bỏ hẳn một lớp lồng là cách duy nhất loại trừ triệt để lớp lỗi này.

## Hai mức "máy thật" khác nhau — cần chọn đúng mức

**Mức 1 — Bỏ lớp VirtualBox, giữ KVM (ít việc nhất, vẫn dùng VM Windows 11 làm sandbox):**
Đưa Ubuntu (CAPE host) chạy trực tiếp trên phần cứng (không qua VirtualBox nữa). KVM lúc đó nói chuyện thẳng với VT-x thật của CPU thay vì VT-x giả lập — chỉ còn 1 lớp ảo hoá (KVM → Windows 11), hết nested, hết Guru Meditation. cuckoo1 (file qcow2, domain XML libvirt) gần như không cần đổi gì vì KVM/libvirt đọc được ngay trên máy thật.

**Mức 2 — Máy phân tích là phần cứng thật 100%, không ảo hoá gì:**
CAPE có sẵn machinery module tên **`physical`** — không cần KVM hay hypervisor nào cả, chỉ cần **FOG** (hệ thống khôi phục ảnh đĩa qua mạng/PXE) để trả máy phân tích về trạng thái sạch sau mỗi lần chạy mẫu. Đây là cách chống mẫu độc "biết mình đang ở trong VM" tốt nhất, nhưng đòi hỏi một máy Windows vật lý riêng + hạ tầng FOG — nặng công hơn nhiều so với mức 1.
Tài liệu: [Machinery Modules](https://capev2.readthedocs.io/en/latest/customization/machinery.html), [Creation of the Physical Machine](https://capev2.readthedocs.io/en/latest/installation/guest_physical/creation.html), [CAPE + FOG để phân tích trên máy thật](https://nexusfuzzy.medium.com/using-cape-sandbox-and-fog-to-analyze-malware-on-physical-machines-4dda328d4e2c).

Với tình huống của bạn (đang kẹt vì nested VirtualBox, chưa phải vì mẫu độc phát hiện VM), **Mức 1 là đủ** và ít công sức hơn hẳn Mức 2.

## Chọn nền cho Mức 1: dual-boot máy hiện tại, hay máy thứ hai?

| | Dual-boot máy Win hiện tại | Máy vật lý thứ hai (kể cả máy cũ) |
|---|---|---|
| Công sức | Trung bình (cần chia lại ổ đĩa) | Thấp hơn về rủi ro, cần có máy |
| Rủi ro | Có — đụng vào bảng phân vùng ổ đĩa đang chứa Windows | Thấp — không đụng gì vào máy Win đang dùng |
| Dùng Windows song song lúc đang phân tích mẫu | Không (phải chọn OS lúc khởi động) | Có, hai máy độc lập |
| Chi phí | 0 (nhưng cần ổ trống thật trên đĩa vật lý) | Cần phần cứng thứ hai hỗ trợ VT-x |

**Lưu ý quan trọng dễ nhầm:** "47 GB trống, LVM không còn chỗ giãn" trong mô tả hiện tại là trống **bên trong ổ ảo 98 GB của máy ảo cape-ubuntu**, không phải trống trên ổ đĩa vật lý Windows của bạn. Hai thứ khác nhau hoàn toàn. Để dual-boot, bạn cần kiểm dung lượng trống **thật** trên ổ đĩa vật lý Windows (Disk Management trên Windows), không liên quan đến con số 47 GB kia.

Nếu có máy cũ rảnh (dù yếu, chỉ cần CPU hỗ trợ VT-x) → nên dùng máy thứ hai, an toàn hơn nhiều vì không đụng vào Windows đang chạy việc khác. Nếu chỉ có một máy duy nhất → mới cân nhắc dual-boot.

## Các bước di chuyển cụ thể nếu chọn "bỏ VirtualBox, giữ KVM" (Mức 1)

1. **Sao lưu trước khi đụng gì** — giữ nguyên tinh thần Bước 0 trong bản nháp cũ: tắt sạch cuckoo1 (`virsh shutdown`), tắt sạch cape-ubuntu bằng `sudo shutdown now` **trong Ubuntu** (không bấm Power Off trong VirtualBox vì dễ hỏng LVM), rồi mới export.
2. **Chuyển đĩa Ubuntu ra ngoài VirtualBox:**
   ```
   VBoxManage.exe clonemedium --format RAW cape-ubuntu.vdi cape-ubuntu.img
   ```
   (bản VirtualBox cũ dùng `clonehd` thay cho `clonemedium`). File `.img` sẽ có kích thước bằng dung lượng ổ ảo (tới 98 GB), nên cần đủ chỗ đích trước khi chạy lệnh này.
3. **Ghi ảnh đó ra ổ đĩa thật** (ổ trống bạn chuẩn bị cho dual-boot, hoặc ổ của máy thứ hai) — boot bằng Linux live USB rồi `dd` ảnh vào ổ đích, hoặc dùng Clonezilla cho tiện theo dõi tiến trình. Linux nói chung boot được trên phần cứng khác máy gốc vì initrd có sẵn driver tổng quát; nếu lên máy mới mà không boot được, chroot vào bằng live USB và chạy `update-initramfs -u` + `update-grub`/`grub-install` cho ổ đĩa thật.
4. **File cuckoo1 (qcow2) không cần convert** — nó đã đúng định dạng KVM/libvirt rồi, chỉ copy nguyên file `.qcow2` (19 GB) + `virsh dumpxml cuckoo1 > cuckoo1.xml` từ bản sao lưu, rồi `virsh define cuckoo1.xml` trên máy mới và copy file qcow2 vào đúng đường dẫn `/var/lib/libvirt/images/`.
5. **Không cần nested nữa** — bỏ luôn yêu cầu `kvm_intel nested=1`, chạy thẳng `virsh start cuckoo1` trên KVM gốc của máy thật.
6. **Sửa lại cấu hình mạng:** IP của Ubuntu host sẽ đổi (không còn NAT ảo của VirtualBox nữa mà là IP LAN thật) → phải cập nhật lại địa chỉ trong `cuckoo.conf` (machinery=kvm, resultserver), trong gateway AMP (`/opt/amp`), và route tới cổng 8000/8900/9000 nếu các IP cũ bị hard-code ở đâu đó.
7. **Test lại** bằng đúng 3 kịch bản đã làm crash trước đây (`virsh snapshot-revert --running`, nộp mẫu qua gateway, `virsh start`) — lần này không còn tầng VirtualBox nên không còn đường nào để Guru Meditation xảy ra nữa.

## Rủi ro mất dữ liệu cần lường trước

Nếu chọn dual-boot: thao tác **resize/shrink phân vùng NTFS của Windows để nhường chỗ cài Ubuntu** là bước rủi ro nhất trong toàn bộ kế hoạch — mất điện hoặc lỗi giữa chừng có thể hỏng bảng phân vùng và ảnh hưởng tới dữ liệu Windows đang có trên máy. Bắt buộc có **ảnh sao lưu đầy đủ ổ đĩa Windows vật lý** (không phải chỉ snapshot máy ảo) trước khi đụng tới resize, ví dụ dùng Macrium Reflect Free hoặc Clonezilla chạy từ live USB để backup toàn ổ trước.

**Tóm lại:** nếu mục tiêu chỉ là hết crash khi bật cuckoo1, bạn không cần tới machinery `physical` phức tạp — chỉ cần đưa Ubuntu+KVM ra khỏi VirtualBox (dual-boot hoặc máy thứ hai), giữ nguyên toàn bộ cấu hình CAPE/KVM/AMP hiện có, chỉ đổi lại IP. Đây là lựa chọn vừa triệt tiêu đúng nguyên nhân gốc (nested VT-x) vừa tận dụng lại được công đã cài CAPE, thay vì phải cài lại từ đầu.

Sources:
- [Machinery Modules — CAPE Sandbox v2.5 Book](https://capev2.readthedocs.io/en/latest/customization/machinery.html)
- [Creation of the Physical Machine — CAPE Sandbox v2.5 Book](https://capev2.readthedocs.io/en/latest/installation/guest_physical/creation.html)
- [Using CAPE Sandbox and FOG to analyze malware on physical machines](https://nexusfuzzy.medium.com/using-cape-sandbox-and-fog-to-analyze-malware-on-physical-machines-4dda328d4e2c)
- [Script to convert a VirtualBox VDI to RAW disk image](https://gist.github.com/41b36e56f061ca9ad6dc30a61d9cfae3)
- [Migrate Virtual Machines to KVM Using qemu-img](https://tomsitcafe.com/2024/06/24/how-to-migrate-virtualbox-vms-to-kvm/)

---

## Nếu chưa gỡ được thì demo thế nào

Hệ thống **vẫn demo được ngay**, chỉ thiếu đúng phần phân tích động:

| Bước trong pipeline | Trạng thái |
|---|---|
| mitmproxy chặn bắt | **thật** |
| đọc header, giải nén archive, hỏi mật khẩu | **thật** |
| threat intel — VirusTotal | **thật** (key đã cài, kiểm với EICAR ra 66 engine báo độc hại) |
| ML tĩnh (PE header) | **thật** |
| CAPEv2 sandbox | **giả lập** — `amp-cape-stub`, nói đúng REST API thật |
| ML động + luật | **thật** (chấm trên báo cáo của bản giả lập) |
| quyết định BLOCK/WARN/ALLOW | **thật** |

Bật bằng `make demo-safe`. Xem [14 — Quay bằng OBS](14-quay-bang-obs.md).

Phải nói rõ trong video rằng sandbox là bản giả lập. Đừng trình bày như sandbox thật.

## Liên quan

- [12 — Cài lên máy CAPE](12-cai-len-may-cape.md)
- [14 — Quay bằng OBS](14-quay-bang-obs.md)
- `/opt/amp/data/ghi-chu/may-ao-phan-tich.txt` trên máy CAPE — bản ghi nhớ không mất khi reboot
