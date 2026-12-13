"""Wireshark extcap interface: live Zigbee capture from Wireshark's interface list.

After `zbdemod extcap-install`, Wireshark lists "Zigbee / IEEE 802.15.4 (HackRF One / USRP)"
as a capture interface. Its options dialog sets the channel, gains and receiver
options; decoded frames then appear in Wireshark live. A recording can be
selected instead of the radio.

extcap protocol (see the Wireshark Developer's Guide, "Extcap"):

    --extcap-interfaces                          list interfaces
    --extcap-dlts   --extcap-interface IF        link-layer type of IF
    --extcap-config --extcap-interface IF        options for the capture dialog
    --capture       --extcap-interface IF --fifo PATH [options]
                                                 write a PCAP stream to PATH
"""

from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import traceback
from pathlib import Path
from types import SimpleNamespace

from . import __version__, phy
from .pcap import LINKTYPE_IEEE802_15_4_TAP, PcapWriter
from .radio import ppm_arg

INTERFACE = "zbdemod"
DISPLAY = "Zigbee / IEEE 802.15.4 (HackRF One / USRP)"
HELP_URL = "https://github.com/venglin/zigbee-sniffer"
WRAPPER = "zbdemod-extcap"
DEFAULT_CHANNEL = 11


# ----------------------------------------------------------------- protocol
def interfaces_text() -> str:
    return (
        f"extcap {{version={__version__}}}{{help={HELP_URL}}}\n"
        f"interface {{value={INTERFACE}}}{{display={DISPLAY}}}\n"
    )


def dlts_text() -> str:
    return f"dlt {{number={LINKTYPE_IEEE802_15_4_TAP}}}{{name=IEEE802_15_4_TAP}}{{display=IEEE 802.15.4 TAP}}\n"


def config_text() -> str:
    lines = [
        "arg {number=0}{call=--channel}{display=Channel}"
        "{tooltip=IEEE 802.15.4 channel in the 2.4 GHz band}{type=selector}{group=Radio}"
    ]
    for ch in range(11, 27):
        default = "true" if ch == DEFAULT_CHANNEL else "false"
        lines.append(
            f"value {{arg=0}}{{value={ch}}}{{display={ch} ({phy.channel_freq(ch) / 1e6:.0f} MHz)}}"
            f"{{default={default}}}"
        )
    lines += [
        "arg {number=1}{call=--lna}{display=LNA gain (dB)}{tooltip=0-40 dB in 8 dB steps}"
        "{type=integer}{range=0,40}{default=40}{group=Radio}",
        "arg {number=2}{call=--vga}{display=VGA gain (dB)}"
        "{tooltip=0-62 dB in 2 dB steps; lower it if signals clip}"
        "{type=integer}{range=0,62}{default=30}{group=Radio}",
        "arg {number=3}{call=--amp}{display=RF amplifier (+14 dB)}"
        "{tooltip=HackRF front-end amplifier; often damaged, leave off if signals vanish}"
        "{type=boolflag}{default=false}{group=Radio}",
        "arg {number=4}{call=--serial}{display=Serial number}"
        "{tooltip=HackRF or USRP serial number; empty = first one found}{type=string}{group=Radio}",
        "arg {number=5}{call=--bad}{display=Include frames with a bad FCS}"
        "{tooltip=Wireshark marks them as having a wrong FCS}{type=boolflag}{default=false}{group=Receiver}",
        "arg {number=6}{call=--method}{display=Symbol decoder}{type=selector}{group=Receiver}",
        "value {arg=6}{value=coherent}{display=coherent (most sensitive)}{default=true}",
        "value {arg=6}{value=disc}{display=FM discriminator}{default=false}",
        "arg {number=7}{call=--threshold}{display=Detection threshold}"
        "{tooltip=0 = default for the decoder (0.22 coherent, 0.45 discriminator)}"
        "{type=double}{range=0,1}{default=0}{group=Receiver}",
        "arg {number=8}{call=--file}{display=Decode a recording instead of the radio}"
        "{tooltip=.cs8, .cs16 or .cf32 file made with 'zbdemod record' (uses its .json sidecar)}"
        "{type=fileselect}{mustexist=true}{group=Input}",
        "arg {number=9}{call=--sdr}{display=Radio}{type=selector}{group=Radio}",
        "value {arg=9}{value=auto}{display=auto (HackRF, else USRP)}{default=true}",
        "value {arg=9}{value=hackrf}{display=HackRF One}{default=false}",
        "value {arg=9}{value=uhd}{display=USRP B200/B210 (UHD)}{default=false}",
        "arg {number=10}{call=--gain}{display=USRP gain (dB)}"
        "{tooltip=UHD RX gain, B210: 0-76 dB; lower it if signals clip}"
        "{type=integer}{range=0,76}{default=70}{group=Radio}",
        "arg {number=11}{call=--antenna}{display=USRP antenna port}{type=selector}{group=Radio}",
        "value {arg=11}{value=RX2}{display=RX2}{default=true}",
        "value {arg=11}{value=TX/RX}{display=TX/RX}{default=false}",
        "arg {number=12}{call=--ppm}{display=Frequency correction (ppm)}"
        "{tooltip=Reference oscillator error in ppm, or 'pps' to measure it from a GPS PPS pulse "
        "on the USRP time input}"
        "{type=string}{default=0}{validation=^(pps|[-+]?[0-9]+([.][0-9]+)?)$}{group=Radio}",
    ]
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="zbdemod-extcap", description="Wireshark extcap for zigbee-sniffer")
    p.add_argument("--extcap-interfaces", action="store_true")
    p.add_argument("--extcap-version")
    p.add_argument("--extcap-interface")
    p.add_argument("--extcap-dlts", action="store_true")
    p.add_argument("--extcap-config", action="store_true")
    p.add_argument("--extcap-capture-filter")
    p.add_argument("--capture", action="store_true")
    p.add_argument("--fifo")
    p.add_argument("--channel", type=int, default=DEFAULT_CHANNEL)
    p.add_argument("--lna", type=int, default=40)
    p.add_argument("--vga", type=int, default=30)
    p.add_argument("--amp", action="store_true")
    p.add_argument("--serial", default="")
    p.add_argument("--sdr", choices=["auto", "hackrf", "uhd"], default="auto")
    p.add_argument("--gain", type=float, default=70.0)
    p.add_argument("--antenna", default="RX2")
    p.add_argument("--ppm", type=ppm_arg, default=0.0)
    p.add_argument("--bad", action="store_true")
    p.add_argument("--method", choices=["coherent", "disc"], default="coherent")
    p.add_argument("--threshold", type=float, default=0.0)
    p.add_argument("--file", default="")
    return p


def main(argv: list[str] | None = None) -> int:
    args, _unknown = build_parser().parse_known_args(argv)
    if args.extcap_interfaces:
        sys.stdout.write(interfaces_text())
        return 0
    if args.extcap_interface and args.extcap_interface != INTERFACE:
        print(f"unknown interface {args.extcap_interface!r}", file=sys.stderr)
        return 1
    if args.extcap_dlts:
        sys.stdout.write(dlts_text())
        return 0
    if args.extcap_config:
        sys.stdout.write(config_text())
        return 0
    if args.capture:
        if not args.fifo:
            print("--capture needs --fifo", file=sys.stderr)
            return 1
        return capture(args)
    build_parser().print_help(sys.stderr)
    return 1


# ------------------------------------------------------------------ capture
LOG_NAME = "zbdemod-extcap.log"


def divert_output() -> tuple:
    """Wireshark reports anything an extcap writes to stderr as an error when
    the capture ends. UHD ([INFO] lines, 'O' on overflow), libusb and our own
    status lines all write there, so point the process's stdout and stderr
    (file descriptors 1 and 2, and on Windows the standard handles native code
    may use) at a log file in the temp folder. Returns (a stream on the original
    stderr for errors Wireshark should show, the log path or None)."""
    sys.stdout.flush()
    sys.stderr.flush()
    real = os.fdopen(os.dup(2), "w", buffering=1, encoding="utf-8", errors="replace")
    path: Path | None = Path(tempfile.gettempdir()) / LOG_NAME
    try:
        log = open(path, "w", encoding="utf-8", errors="replace")
    except OSError:
        log, path = open(os.devnull, "w"), None
    for fd in (1, 2):
        os.dup2(log.fileno(), fd)
    if sys.platform == "win32":
        import ctypes
        import msvcrt

        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.SetStdHandle.argtypes = [ctypes.c_uint32, ctypes.c_void_p]
        handle = msvcrt.get_osfhandle(log.fileno())
        for std in (-11, -12):  # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            kernel32.SetStdHandle(std & 0xFFFFFFFF, handle)
    return real, path


def _last_note(path: Path | None) -> str:
    """The last '# ...' line our code logged (e.g. why the radio stopped)."""
    if path is None:
        return ""
    sys.stderr.flush()
    try:
        notes = [ln[2:].strip() for ln in path.read_text(encoding="utf-8", errors="replace").splitlines()
                 if ln.startswith("# ")]
    except OSError:
        return ""
    return notes[-1] if notes else ""


def _raise_interrupt(signum, frame) -> None:
    raise KeyboardInterrupt


def _parent_pids() -> list[int]:
    """Parent and grandparent process ids (Windows). From a virtual environment,
    Scripts\\python.exe is a launcher that runs the real interpreter as its child:
    when Wireshark terminates the wrapper's cmd.exe the launcher lives on, so the
    grandparent has to be watched as well."""
    import ctypes
    from ctypes import wintypes as w

    class Entry(ctypes.Structure):
        _fields_ = [
            ("dwSize", w.DWORD),
            ("cntUsage", w.DWORD),
            ("th32ProcessID", w.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", w.DWORD),
            ("cntThreads", w.DWORD),
            ("th32ParentProcessID", w.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", w.DWORD),
            ("szExeFile", ctypes.c_wchar * 260),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    kernel32.CreateToolhelp32Snapshot.argtypes = [w.DWORD, w.DWORD]
    kernel32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(Entry)]
    kernel32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(Entry)]
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    parents: dict[int, int] = {}
    snap = kernel32.CreateToolhelp32Snapshot(0x2, 0)  # TH32CS_SNAPPROCESS
    if snap and snap != ctypes.c_void_p(-1).value:
        e = Entry()
        e.dwSize = ctypes.sizeof(Entry)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(e))
        while ok:
            parents[e.th32ProcessID] = e.th32ParentProcessID
            ok = kernel32.Process32NextW(snap, ctypes.byref(e))
        kernel32.CloseHandle(snap)
    pids = [os.getppid()]
    grand = parents.get(pids[0])
    if grand:
        pids.append(grand)
    return pids


def _stop_with_parent() -> None:
    """Raise KeyboardInterrupt in the main thread when we should stop, so the
    radio is closed cleanly: on SIGTERM (Wireshark on Linux/macOS), or when the
    parent or grandparent process dies (Windows: Wireshark terminates the .bat
    wrapper's cmd.exe, which would otherwise leave this process running with the
    radio open)."""
    if hasattr(signal, "SIGTERM"):
        try:
            signal.signal(signal.SIGTERM, _raise_interrupt)
        except ValueError:  # not in the main thread
            pass
    if sys.platform != "win32":
        return
    import _thread
    import ctypes

    SYNCHRONIZE = 0x00100000
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel32.WaitForMultipleObjects.argtypes = [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32]
    handles = [h for h in (kernel32.OpenProcess(SYNCHRONIZE, 0, pid) for pid in _parent_pids()) if h]
    if not handles:
        return
    array = (ctypes.c_void_p * len(handles))(*handles)

    def watch() -> None:
        kernel32.WaitForMultipleObjects(len(handles), array, 0, 0xFFFFFFFF)  # any of them
        _thread.interrupt_main()

    threading.Thread(target=watch, daemon=True).start()


def capture(args) -> int:
    err, log = divert_output()
    see_log = f" (log: {log})" if log else ""
    from . import cli

    try:
        fifo = open(args.fifo, "wb", buffering=0)
    except OSError as exc:
        print(f"cannot open {args.fifo}: {exc}", file=err)
        return 1
    writer = PcapWriter(fifo)
    printer = cli.Printer(False, writer, quiet=True, pcap_bad=args.bad)
    common = dict(
        threshold=args.threshold or None,
        bad=args.bad,
        method=args.method,
        detector=None,
        hex=False,
    )
    if args.file:
        ns = SimpleNamespace(input=args.file, fs=None, offset=None, channel=None, format=None, **common)
        try:
            cli.decode_file(ns, printer, verbose=False)
        except cli.PipeClosed:
            pass
        except (OSError, ValueError) as exc:
            print(f"cannot decode {args.file}: {exc}", file=err)
            return 1
        return 0

    ns = SimpleNamespace(
        sdr=args.sdr,
        gain=args.gain,
        antenna=args.antenna,
        ppm=args.ppm,
        uhd_args="",
        channel=args.channel,
        offset=cli.DEFAULT_OFFSET,
        fs=cli.DEFAULT_FS,
        lna=args.lna,
        vga=args.vga,
        amp=args.amp,
        serial=args.serial or None,
        duration=0,
        status=0,
        **common,
    )
    _stop_with_parent()
    try:
        rc = cli.run_live(ns, printer, verbose=False)
    except SystemExit as exc:  # no radio: open_sdr() explains why
        if exc.code not in (None, 0):
            print(exc.code if isinstance(exc.code, str) else "no radio", file=err)
        return 1
    except Exception as exc:
        traceback.print_exc()  # into the log
        print(f"zbdemod: {type(exc).__name__}: {exc}{see_log}", file=err)
        return 1
    if rc:
        print(f"zbdemod: {_last_note(log) or 'capture failed'}{see_log}", file=err)
    return rc


# ------------------------------------------------------------------ install
def find_tshark() -> str | None:
    for cand in (
        shutil.which("tshark"),
        r"C:\Program Files\Wireshark\tshark.exe",
        "/Applications/Wireshark.app/Contents/MacOS/tshark",
    ):
        if cand and Path(cand).is_file():
            return cand
    return None


def personal_extcap_dir() -> Path:
    """Wireshark's personal extcap folder (asked from tshark when available)."""
    tshark = find_tshark()
    if tshark:
        try:
            out = subprocess.run([tshark, "-G", "folders"], capture_output=True, text=True, timeout=30).stdout
            for line in out.splitlines():
                if line.startswith("Personal Extcap path:"):
                    return Path(line.split(":", 1)[1].strip())
        except (OSError, subprocess.SubprocessError):
            pass
    if sys.platform == "win32":
        return Path(os.environ["APPDATA"]) / "Wireshark" / "extcap"
    return Path.home() / ".local" / "lib" / "wireshark" / "extcap"


def wrapper_text(python: str, package_parent: str, windows: bool) -> str:
    if windows:
        return (
            "@echo off\r\n"
            "rem Wireshark extcap wrapper for zigbee-sniffer (written by 'zbdemod extcap-install')\r\n"
            f'set "PYTHONPATH={package_parent};%PYTHONPATH%"\r\n'
            f'"{python}" -m zbdemod.extcap %*\r\n'
        )
    return (
        "#!/bin/sh\n"
        "# Wireshark extcap wrapper for zigbee-sniffer (written by 'zbdemod extcap-install')\n"
        f'PYTHONPATH="{package_parent}${{PYTHONPATH:+:$PYTHONPATH}}" exec "{python}" -m zbdemod.extcap "$@"\n'
    )


def install(target: str | None = None, uninstall: bool = False) -> int:
    windows = sys.platform == "win32"
    folder = Path(target) if target else personal_extcap_dir()
    path = folder / (WRAPPER + (".bat" if windows else ""))
    if uninstall:
        if path.exists():
            path.unlink()
            print(f"removed {path}")
        else:
            print(f"nothing to remove ({path} does not exist)")
        return 0
    folder.mkdir(parents=True, exist_ok=True)
    package_parent = str(Path(__file__).resolve().parent.parent)
    text = wrapper_text(sys.executable, package_parent, windows)
    if windows:
        path.write_bytes(text.encode("mbcs"))
    else:
        path.write_text(text)
        path.chmod(0o755)
    print(f"installed {path}")
    print(f"Restart Wireshark (or use Capture > Refresh Interfaces) and pick '{DISPLAY}'.")
    print("Uninstall with: zbdemod extcap-install --uninstall")
    return 0


if __name__ == "__main__":
    sys.exit(main())
