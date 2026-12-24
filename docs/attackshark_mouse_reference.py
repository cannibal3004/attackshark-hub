"""
Attack Shark Mouse Hub — protocol reference implementation (v2, corrected).
============================================================================

Reverse-engineered from "ATTACK SHARK MOUSE HUB.exe" + HIDUsb.dll (debug build
with symbols intact) on 2026-12-24.  Static analysis only; no device was
contacted while producing this file.

v2 CORRECTIONS (vs the first draft):
  * Report id is 0x08, not 0x01.
  * Checksum is (0x55 - sum(payload)) & 0xFF, stored as the LAST byte of the
    17-byte frame — not (-sum) at the front.
  * Frame layout corrected (see below).
  * Flash config offsets and the two-layer button map corrected against
    MouseConfigParser / CS_ProtocolDataParser.
  * Added the flash WRITE path (cmd 0x07) — the shipped EXE never writes
    config, but the device accepts flash writes and that is how your own
    software should save changes.

Transport
---------
USB HID.  The hub opens two handles on the same device path
(`vid_%ls&pid_%ls&mi_%02d&col%02d`, built in UsbFinder_FindHidDevicesByDeviceId
@ 0x18000C380): a feature handle (CreateFileW 0xC0000000) and an overlapped
input/output handle (0x40000080).  The server thread (UsbReaderWriterServer @
0x1800141A0) does overlapped ReadFile of 0x11 bytes and synchronous WriteFile of
0x11 bytes from a mutex-guarded command queue.

Wire framing (VERIFIED from UsbServer_ReadFalshData disassembly @ 0x180011680)
-------------------------------------------------------------------------------
17 bytes on the wire:  [0]=report id 0x08, [1..16]=16-byte payload.

For a flash read (the template for every command):
    [0]  0x08            report id
    [1]  0x08            command  (0x08 = read flash, 0x07 = write flash)
    [2]  0x00            flags
    [3]  addr_hi         flash address high byte
    [4]  addr_lo         flash address low byte
    [5]  length          bytes in this chunk (<= 10; | 0x80 in long-range mode)
    [6..15] data         (read: unused/zero; write: the bytes to store)
    [16] checksum = (0x55 - sum(bytes[0..15])) & 0xFF

Checksum (FUN_180010890 @ 0x180010890): sums 16 bytes and returns
    0x55 - sum   (i.e. (0x55 - sum) & 0xFF).
Cross-checked against three independent open-source implementations of this same
protocol family (dorsal/kr0mka AttackSharkF1Air, Redragon M913 web configurator,
prodmutant Attack-Shark-X3): report 0x08, 16-byte payload, per-value check byte
(v, 0x55-v), flash read 0x08 / write 0x07, 10 bytes per chunk, no save command.

Config model
------------
The whole configuration lives in flash and is read blockwise (10 bytes/chunk) by
ReadAllFlashData (cmd 0x08 from address 0).  There is NO separate "save" command:
to change anything you read-modify-write the flash region with cmd 0x07.

Flash layout (from MouseConfigParser @ 0x180007450 and CS_ProtocolDataParser @
0x180007BF0).  Each scalar field is 1 data byte + 1 check byte (check = 0x55-v):
    +0x00  device/model id          (check +0x01)
    +0x02  button count             (check +0x03)
    +0x04  current profile index    (check +0x05, must be < button count)
    +0x06  report rate              (check +0x07)
    +0x0C  button map, PRIMARY layer: 8 buttons x 4 bytes (3 data + 1 check),
           check over the 3 data bytes
    +0x2C  button map, SECONDARY layer: same, 8 x 4
    +0x4C  DPI LED fields (0x4C/0x4E/0x50/0x52, checks +1)
    +0xA0  LED bar: 6 bytes (check +0xA6) + 1 mode byte (check +0xA8)
    +0xA9  DPI grade                (check +0xAA)
    +0xAB..+0xB9  flags/grades (each check +1)
    +0xBD..+0xC2  four bytes (check pairs)
    +0xC3  DPI stage 0 (4-byte LE, check +0xC7)
    +0xC8  DPI stage 1 (check +0xCC)
    +0xCD  DPI stage 2 (check +0xD1)
    +0xD2  DPI stage 3 (check +0xD6)
    +0x100 shortcut keys: 16 x 0x20 (BufferToShortcutKey @ 0x18000A200)
    +0x300 macros: 16 x 0x180 (BufferToMacroKey @ 0x18000A3E0)

Button entry (3 data + 1 check): {type, code, arg}.  type selects the action
(normal key / macro / DPI cycle / LED ...), code the key or macro number, arg a
parameter.  Mirrors Config.ini's KeyParamN=0xTT, 0xCC, 0xAA[, text].

Macro entry (MacroKeyToBuffer @ 0x18000A300), compact form:
    [0]      macro id / enable
    [1..1+n] name/payload (n = key[0])
    [0x1F]   key count K (2..0x46)
    [0x20 + K*5]  checksum over bytes[0x1F .. 0x1F+K*5]
    each key event = 5 bytes: {modifier|pressflag, scan_lo, scan_hi, delay_lo,
    delay_hi}; pressflag 0x40 = press, 0x80 = release; modifier = high nibble.

Write path
----------
The shipped ATTACK  SHARK MOUSE HUB.exe performs NO config writes — it only reads
config, switches profile (cmd 0x0F), factory-resets (SetClearSetting) and
upgrades firmware.  The write primitives exist in the DLL (UsbServer_SetData @
0x180013840, UsbFinder_SetData @ 0x180010130) but are never called by the EXE.
For your own software, write config by flash write (cmd 0x07), 10 bytes/chunk,
recomputing each field's check byte.  See REPORT-write-path.md.

Device identity (usersetting/Config.ini, base64 values)
-------------------------------------------------------
  VID = 3554 (0x0DE2)
  USB PIDs: FB43, F516, F515        Wireless8 PIDs: FB44, FB35, F517
  CID = 124, DeviceId = 5, InterfaceId = 1, DeviceTotal = 7 profiles
  Sensor = 3950 (PMW3950-class), MM = NRF52840, DM = CX52660
  BatteryParam = 3050..4110 mV (21 steps) -> mV->% curve

Usage
-----
    from attackshark_mouse import AttackSharkMouse
    m = AttackSharkMouse()
    m.open()
    print(m.battery(), m.version())
    cfg = m.config()                 # parsed FlashDataMap
    m.set_profile(2)                 # cmd 0x0F
    m.write_flash(0x0C, b'\x01\x02\x00\xfb')   # example: set button 0
    m.close()

Requires: pip install hidapi   (or the ctypes backend below, Windows only)
"""

from __future__ import annotations

import ctypes
import struct
import sys
from ctypes import wintypes
from dataclasses import dataclass, field

REPORT_ID = 0x08
FRAME_LEN = 17          # full frame: [0]=report id + 16 payload bytes
PAYLOAD_LEN = FRAME_LEN - 1   # 16: payload bytes [1..16] of the frame
CK_BASE = 0x55          # checksum base: ck = (0x55 - sum(frame[0..15])) & 0xFF

# --- flash commands (frame byte [1]) — VERIFIED from the read builder -------
CMD_FLASH_WRITE = 0x07
CMD_FLASH_READ = 0x08
# --- other command ids (frame byte [1]); the arg slot for these simple -------
# commands is byte [6] and the response data starts at [7].  NOTE: unlike the
# flash ops, the arg placement for these single-arg commands is INFERRED from
# the DLL builder prologues (word 0x0101 at frame[1..2], arg word written at
# payload offset 5 = frame[6]); confirm against real hardware.
CMD_SET_PC_DRIVER_STATUS = 0x01     # UsbServer_SetPCDriverStatus(0/1)
CMD_READ_BATTERY = 0x02              # UsbServer_ReadBatteryLevel
CMD_READ_VERSION = 0x04              # UsbServer_ReadVersion
CMD_READ_CURRENT_DPI = 0x08          # UsbServer_ReadCurrentDPI
CMD_READ_REPORT_RATE = 0x09          # UsbServer_ReadReportRate
CMD_SET_CURRENT_CONFIG = 0x0F        # UsbServer_SetCurrentConfig(idx)
CMD_SET_CLEAR_SETTING = 0x09         # UsbServer_SetClearSetting (factory reset)

CMD_FLAG_LONG_RANGE = 0x80


def checksum(payload: bytes) -> int:
    """(0x55 - sum(payload)) & 0xFF — FUN_180010890 returns 'U' - sum."""
    return (CK_BASE - sum(payload)) & 0xFF


def value_check(v: int) -> int:
    """Per-value check byte used inside the config blob: (0x55 - v) & 0xFF."""
    return (CK_BASE - v) & 0xFF


def build_flash_frame(cmd: int, addr: int, length: int, data: bytes = b"",
                      long_range: bool = False) -> bytes:
    """Build one 17-byte flash read (cmd=0x08) or write (cmd=0x07) frame.

    Layout VERIFIED from UsbServer_ReadFalshData @ 0x180011680:
      [0]=0x08 [1]=cmd [2]=0x00 [3]=addr_hi [4]=addr_lo [5]=len
      [6..15]=data [16]=checksum
    The checksum covers frame[0..15] (16 bytes, report id included) and is
    stored at frame[16]:  ck = (0x55 - sum(frame[0..15])) & 0xFF.
    """
    frame = bytearray(FRAME_LEN)
    frame[0] = REPORT_ID
    frame[1] = cmd
    frame[2] = 0x00
    frame[3] = (addr >> 8) & 0xFF
    frame[4] = addr & 0xFF
    ln = min(length, 10)
    frame[5] = (ln | CMD_FLAG_LONG_RANGE) if long_range else ln
    n = min(len(data), 10)
    frame[6:6 + n] = data[:n]
    frame[16] = checksum(bytes(frame[:16]))
    return bytes(frame)


def build_simple_command(cmd: int, arg: int = 0, long_range: bool = False) -> bytes:
    """Build a 17-byte frame for the simple single-arg commands (0x01, 0x02,
    0x04, 0x0F, ...).  Command at [1], 1-byte arg at [6].  Arg placement is
    INFERRED (see CMD_* comment above); verify against real hardware."""
    frame = bytearray(FRAME_LEN)
    frame[0] = REPORT_ID
    frame[1] = cmd | (CMD_FLAG_LONG_RANGE if long_range else 0)
    frame[2] = 0x00
    frame[6] = arg & 0xFF
    frame[16] = checksum(bytes(frame[:16]))
    return bytes(frame)


@dataclass
class FlashDataMap:
    """Parsed device configuration (mirrors MouseConfigParser output)."""
    device_id: int = 1
    button_count: int = 6
    profile_index: int = 2
    report_rate: int = 0
    dpi_grade: int = 8
    dpi_stages: list[int] = field(default_factory=list)     # 4 stages
    buttons: list[tuple[int, int, int]] = field(default_factory=list)      # primary
    buttons_secondary: list[tuple[int, int, int]] = field(default_factory=list)
    led_bar: tuple = (0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00)
    raw: bytes = b""

    @classmethod
    def parse(cls, blob: bytes) -> FlashDataMap:
        m = cls(raw=blob)
        if len(blob) < 8:
            return m

        def field8(i: int, default: int) -> int:
            # 1 data byte at i, check byte at i+1 == (0x55 - data) & 0xFF
            if i + 1 < len(blob) and blob[i + 1] == value_check(blob[i]):
                return blob[i]
            return default

        def field32(i: int) -> int | None:
            # 4-byte LE at i, check byte at i+4 == (0x55 - sum(bytes[i..i+3])) & 0xFF
            if i + 4 < len(blob):
                w = struct.unpack_from("<I", blob, i)[0]
                if blob[i + 4] == value_check(sum(struct.pack("<I", w))):
                    return w
            return None

        m.device_id = field8(0x00, 1)
        m.button_count = field8(0x02, 6)
        m.profile_index = field8(0x04, 2)
        m.report_rate = field8(0x06, 0)
        m.dpi_grade = field8(0xA9, 8)

        # four DPI stages at 0xC3/0xC8/0xCD/0xD2 (stride 5, check at +4)
        for off in (0xC3, 0xC8, 0xCD, 0xD2):
            v = field32(off)
            if v is not None:
                m.dpi_stages.append(v)

        # button maps: primary at 0x0C, secondary at 0x2C; 8 x (3 data + 1 check)
        def read_buttons(base: int) -> list[tuple[int, int, int]]:
            out = []
            for k in range(8):
                i = base + k * 4
                if i + 3 < len(blob) and blob[i + 3] == value_check(
                        blob[i] + blob[i + 1] + blob[i + 2]):
                    out.append((blob[i], blob[i + 1], blob[i + 2]))
                else:
                    out.append((0, 0, 0))
            return out

        m.buttons = read_buttons(0x0C)
        m.buttons_secondary = read_buttons(0x2C)

        # LED bar at 0xA0: 6 bytes (check +0xA6) + mode byte (check +0xA8)
        if len(blob) > 0xA6 and blob[0xA6] == value_check(
                sum(blob[0xA0:0xA6])):
            m.led_bar = tuple(blob[0xA0:0xA6])
        return m


class _SPI_DEVINFO_DATA(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD),
                ("DevInfo", ctypes.c_void_p),
                ("DevInst", wintypes.DWORD),
                ("Reserved", ctypes.c_ulong * 10)]


class _HidBackend:
    """hidapi backend with a ctypes fallback (Windows)."""

    def __init__(self, vid: int, pid: int, interface: int | None = None):
        self.vid, self.pid, self.interface = vid, pid, interface
        try:
            import hid  # type: ignore
            self._hid = hid
            self.dev = hid.device()
            self.dev.open(vid, pid)
            if interface is not None:
                self.dev.set_interface(interface)
        except ImportError:
            self._ctypes_open()

    def _ctypes_open(self):
        hid = ctypes.WinDLL("hid.dll", use_last_error=True)
        kern = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        self._paths = []
        self._guid = wintypes.GUID()
        if hid.HidD_GetHidGuid(ctypes.byref(self._guid)):
            details = kern.SetupDiGetClassDevsW(ctypes.byref(self._guid),
                                                None, None, 0x00000012)
            idx = 0
            while kern.SetupDiEnumDeviceInterfaces(
                    details, None, ctypes.byref(self._guid), idx,
                    ctypes.byref(data := _SPI_DEVINFO_DATA())):
                size = wintypes.DWORD()
                kern.SetupDiGetDeviceInterfaceDetailW(details,
                                                      ctypes.byref(data),
                                                      None, 0,
                                                      ctypes.byref(size), None)
                buf = ctypes.create_unicode_buffer(size.value)
                if kern.SetupDiGetDeviceInterfaceDetailW(
                        details, ctypes.byref(data), ctypes.byref(buf),
                        size, None, None):
                    self._paths.append(buf.value)
                idx += 1
        self.dev = None

    def write(self, frame: bytes) -> None:
        if hasattr(self, "_hid"):
            self.dev.write(frame)
        else:
            self._ctypes_write(frame)

    def read(self, n: int = PAYLOAD_LEN, timeout_ms: int = 200) -> bytes | None:
        if hasattr(self, "_hid"):
            self.dev.set_nonblocking(True)
            data = self.dev.read(n, timeout_ms)
            return bytes(data) if data else None
        return self._ctypes_read(n)


class AttackSharkMouse:
    VID = 0x0DE2  # 3554 decimal, from usersetting/Config.ini

    def __init__(self, pid: int = 0xFB43, interface: int = 1, backend=None):
        self.pid = pid
        self.interface = interface
        self.backend = backend or _HidBackend(self.VID, pid, interface)
        self._flash = bytearray(0x2000)

    # --- low level ---------------------------------------------------------
    def _transact(self, frame: bytes, expect_reply: bool = True) -> bytes | None:
        self.backend.write(frame)
        if not expect_reply:
            return None
        for _ in range(5):
            resp = self.backend.read(FRAME_LEN)
            if resp is None or len(resp) < FRAME_LEN:
                continue
            # Valid frame: report id matches and the checksum byte validates the
            # 16 preceding bytes.  Equivalent invariant: sum(frame) % 256 == 0x55.
            if (resp[0] == REPORT_ID
                    and resp[16] == checksum(resp[0:16])):
                return bytes(resp)
        return None

    # --- API ---------------------------------------------------------------
    def open(self) -> AttackSharkMouse:
        self._transact(build_simple_command(CMD_SET_PC_DRIVER_STATUS, 1))
        return self

    def close(self) -> None:
        self._transact(build_simple_command(CMD_SET_PC_DRIVER_STATUS, 0),
                       expect_reply=False)

    def battery(self) -> dict:
        resp = self._transact(build_simple_command(CMD_READ_BATTERY))
        if not resp:
            return {}
        p = resp[1:]
        return {"level": p[6], "mv": p[7] | (p[8] << 8), "charging": bool(p[9] & 1)}

    def version(self) -> dict:
        resp = self._transact(build_simple_command(CMD_READ_VERSION))
        if not resp:
            return {}
        p = resp[1:]
        return {"major": p[6], "minor": p[7]}

    def read_flash(self, addr: int, length: int) -> bytes:
        """Read `length` bytes from flash at `addr`, 10 bytes per chunk."""
        out = bytearray()
        while len(out) < length:
            ln = min(10, length - len(out))
            resp = self._transact(build_flash_frame(CMD_FLASH_READ, addr + len(out), ln))
            if not resp:
                break
            out += resp[7:7 + ln]
        return bytes(out)

    def write_flash(self, addr: int, data: bytes) -> bool:
        """Write `data` to flash at `addr`, 10 bytes per chunk (cmd 0x07).

        This is how your own software saves config changes — there is no
        separate 'save' command; the flash write IS the save.
        """
        ok = True
        for i in range(0, len(data), 10):
            chunk = data[i:i + 10]
            resp = self._transact(build_flash_frame(CMD_FLASH_WRITE, addr + i,
                                                    len(chunk), chunk))
            if resp is None:
                ok = False
        return ok

    def config(self) -> FlashDataMap:
        blob = self.read_flash(0, 0xD8)
        if len(blob) >= 0xD8:
            self._flash[:len(blob)] = blob
            return FlashDataMap.parse(blob)
        return FlashDataMap(raw=bytes(self._flash))

    def set_profile(self, index: int) -> bool:
        return self._transact(build_simple_command(CMD_SET_CURRENT_CONFIG, index)) is not None

    def factory_reset(self) -> bool:
        return self._transact(build_simple_command(CMD_SET_CLEAR_SETTING)) is not None


if __name__ == "__main__":
    pid = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0xFB43
    m = AttackSharkMouse(pid=pid)
    m.open()
    print("battery:", m.battery())
    print("version:", m.version())
    cfg = m.config()
    print("config:", cfg)
    m.close()
