"""Dieu khien guest qua QMP input-send-event: chuot + ban phim.

libvirt sendKey khong lam cua so co focus duoc, con QMP thi gui duoc ca
su kien chuot lan phim o cung mot duong - dung hon va on dinh hon.
"""
import json, sys, time
import libvirt, libvirt_qemu

W, H = 1280, 800
QCODE = {}
for ch in "abcdefghijklmnopqrstuvwxyz": QCODE[ch] = ch
for ch in "0123456789": QCODE[ch] = ch
QCODE.update({' ':'spc', '\n':'ret', '-':'minus', '=':'equal', '[':'bracket_left',
              ']':'bracket_right', ';':'semicolon', "'":'apostrophe', '`':'grave_accent',
              '\\':'backslash', ',':'comma', '.':'dot', '/':'slash', '\t':'tab'})
SHIFTED = {'!':'1','@':'2','#':'3','$':'4','%':'5','^':'6','&':'7','*':'8','(':'9',
           ')':'0','_':'minus','+':'equal','{':'bracket_left','}':'bracket_right',
           ':':'semicolon','"':'apostrophe','~':'grave_accent','|':'backslash',
           '<':'comma','>':'dot','?':'slash'}


def qmp(dom, obj):
    return libvirt_qemu.qemuMonitorCommand(
        dom, json.dumps(obj), libvirt_qemu.VIR_DOMAIN_QEMU_MONITOR_COMMAND_DEFAULT)


def send_events(dom, events):
    qmp(dom, {"execute": "input-send-event", "arguments": {"events": events}})


def click(dom, x, y):
    send_events(dom, [
        {"type":"abs","data":{"axis":"x","value":int(x/W*32767)}},
        {"type":"abs","data":{"axis":"y","value":int(y/H*32767)}}])
    time.sleep(0.15)
    send_events(dom, [{"type":"btn","data":{"down":True,"button":"left"}}])
    time.sleep(0.08)
    send_events(dom, [{"type":"btn","data":{"down":False,"button":"left"}}])


def key(dom, qcode, shift=False):
    ev = []
    if shift: ev.append({"type":"key","data":{"down":True,"key":{"type":"qcode","data":"shift"}}})
    ev.append({"type":"key","data":{"down":True,"key":{"type":"qcode","data":qcode}}})
    ev.append({"type":"key","data":{"down":False,"key":{"type":"qcode","data":qcode}}})
    if shift: ev.append({"type":"key","data":{"down":False,"key":{"type":"qcode","data":"shift"}}})
    send_events(dom, ev)


def type_text(dom, text, delay=0.035):
    for ch in text:
        if ch in SHIFTED:       key(dom, SHIFTED[ch], shift=True)
        elif ch.isupper():      key(dom, ch.lower(), shift=True)
        elif ch in QCODE:       key(dom, QCODE[ch])
        else:                   continue
        time.sleep(delay)


def shot(c, dom, path):
    st = c.newStream(); dom.screenshot(st, 0)
    b = bytearray(); st.recvAll(lambda s, data, o: o.extend(data), b); st.finish()
    open(path, 'wb').write(bytes(b)); return len(b)


if __name__ == '__main__':
    c = libvirt.open('qemu:///system'); d = c.lookupByName('cuckoo1')
    a = sys.argv[1]
    if a == 'click':  click(d, int(sys.argv[2]), int(sys.argv[3])); print("  clicked")
    elif a == 'type': type_text(d, sys.argv[2]); print(f"  typed {len(sys.argv[2])}")
    elif a == 'key':  key(d, sys.argv[2]); print(f"  key {sys.argv[2]}")
    elif a == 'shot': print(f"  {shot(c, d, sys.argv[2])}B")
    c.close()
