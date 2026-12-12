"""Minimal ctypes binding to UHD's C API for streaming RX from a USRP (B200/B210
and clones), with the same interface as hackrf.HackRF.

Samples arrive on `self.queue` as raw little-endian int16 IQ `bytes` (cs16;
the B2xx 12-bit ADC is scaled to the full int16 range by UHD).

uhd.dll / libuhd is looked up in: $UHD_DLL, the UHD installer's folder
(C:\\Program Files\\UHD\\bin), PothosSDR, radioconda, PATH.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import queue
import sys
import threading
from pathlib import Path

import numpy as np

_CANDIDATE_DIRS = [
    r"C:\Program Files\UHD\bin",
    r"C:\Program Files (x86)\UHD\bin",
    r"C:\Program Files\PothosSDR\bin",
    os.path.expandvars(r"%USERPROFILE%\radioconda\Library\bin"),
    r"C:\radioconda\Library\bin",
]

_POLICY_AUTO = 65  # UHD_TUNE_REQUEST_POLICY_AUTO
_STREAM_START = 97  # UHD_STREAM_MODE_START_CONTINUOUS
_STREAM_STOP = 111  # UHD_STREAM_MODE_STOP_CONTINUOUS
_MD_TIMEOUT = 0x1
_MD_OVERFLOW = 0x8

FULL_SCALE = 32768.0
CLIP_LEVEL = 32000  # |I| or |Q| at or above this counts as clipped (12-bit ADC << 4)


class UHDError(RuntimeError):
    pass


class _TuneRequest(ctypes.Structure):
    _fields_ = [
        ("target_freq", ctypes.c_double),
        ("rf_freq_policy", ctypes.c_int),
        ("rf_freq", ctypes.c_double),
        ("dsp_freq_policy", ctypes.c_int),
        ("dsp_freq", ctypes.c_double),
        ("args", ctypes.c_char_p),
    ]


class _TuneResult(ctypes.Structure):
    _fields_ = [
        ("clipped_rf_freq", ctypes.c_double),
        ("target_rf_freq", ctypes.c_double),
        ("actual_rf_freq", ctypes.c_double),
        ("target_dsp_freq", ctypes.c_double),
        ("actual_dsp_freq", ctypes.c_double),
    ]


class _StreamArgs(ctypes.Structure):
    _fields_ = [
        ("cpu_format", ctypes.c_char_p),
        ("otw_format", ctypes.c_char_p),
        ("args", ctypes.c_char_p),
        ("channel_list", ctypes.POINTER(ctypes.c_size_t)),
        ("n_channels", ctypes.c_int),
    ]


class _StreamCmd(ctypes.Structure):
    _fields_ = [
        ("stream_mode", ctypes.c_int),
        ("num_samps", ctypes.c_size_t),
        ("stream_now", ctypes.c_bool),
        ("time_spec_full_secs", ctypes.c_int64),
        ("time_spec_frac_secs", ctypes.c_double),
    ]


def _library_paths() -> list[Path]:
    name = "uhd.dll" if sys.platform == "win32" else ("libuhd.dylib" if sys.platform == "darwin" else "libuhd.so")
    paths = []
    env = os.environ.get("UHD_DLL")
    if env:
        paths.append(Path(env))
    if sys.platform == "win32":
        paths += [Path(d) / name for d in _CANDIDATE_DIRS]
    return paths


def _load_library() -> ctypes.CDLL:
    for p in _library_paths():
        if p.is_file():
            if sys.platform == "win32":
                os.add_dll_directory(str(p.parent))  # libusb-1.0.dll and friends
            _default_images_dir(p.parent)
            return ctypes.CDLL(str(p))
    found = ctypes.util.find_library("uhd")
    if found:
        return ctypes.CDLL(found)
    raise UHDError("UHD library not found; install UHD or set UHD_DLL to the full path of uhd.dll / libuhd")


def _default_images_dir(bin_dir: Path) -> None:
    """Point UHD at the FPGA/firmware images installed next to this uhd.dll,
    unless the user chose a folder (UHD_PKG_PATH may name another SDR bundle)."""
    if os.environ.get("UHD_IMAGES_DIR"):
        return
    images = bin_dir.parent / "share" / "uhd" / "images"
    if images.is_dir():
        os.environ["UHD_IMAGES_DIR"] = str(images)


def _bind(lib: ctypes.CDLL) -> None:
    vp, sz, dbl, cp = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_double, ctypes.c_char_p
    P = ctypes.POINTER
    sig = {
        "uhd_usrp_make": [P(vp), cp],
        "uhd_usrp_free": [P(vp)],
        "uhd_usrp_last_error": [vp, cp, sz],
        "uhd_get_last_error": [cp, sz],
        "uhd_usrp_get_mboard_name": [vp, sz, cp, sz],
        "uhd_usrp_set_rx_rate": [vp, dbl, sz],
        "uhd_usrp_get_rx_rate": [vp, sz, P(dbl)],
        "uhd_usrp_set_rx_freq": [vp, P(_TuneRequest), sz, P(_TuneResult)],
        "uhd_usrp_set_rx_gain": [vp, dbl, sz, cp],
        "uhd_usrp_get_rx_gain": [vp, sz, cp, P(dbl)],
        "uhd_usrp_set_rx_agc": [vp, ctypes.c_bool, sz],
        "uhd_usrp_set_rx_bandwidth": [vp, dbl, sz],
        "uhd_usrp_get_rx_bandwidth": [vp, sz, P(dbl)],
        "uhd_usrp_set_rx_antenna": [vp, cp, sz],
        "uhd_usrp_get_rx_antenna": [vp, sz, cp, sz],
        "uhd_usrp_get_rx_stream": [vp, P(_StreamArgs), vp],
        "uhd_rx_streamer_make": [P(vp)],
        "uhd_rx_streamer_free": [P(vp)],
        "uhd_rx_streamer_max_num_samps": [vp, P(sz)],
        "uhd_rx_streamer_issue_stream_cmd": [vp, P(_StreamCmd)],
        "uhd_rx_streamer_recv": [vp, P(vp), sz, P(vp), dbl, ctypes.c_bool, P(sz)],
        "uhd_rx_streamer_last_error": [vp, cp, sz],
        "uhd_rx_metadata_make": [P(vp)],
        "uhd_rx_metadata_free": [P(vp)],
        "uhd_rx_metadata_error_code": [vp, P(ctypes.c_int)],
    }
    for name, args in sig.items():
        fn = getattr(lib, name)
        fn.argtypes = args
        fn.restype = ctypes.c_int


class USRP:
    """Streaming receiver for UHD devices. Same interface as hackrf.HackRF:
    configure / retune / start / stop / close, raw blocks on `queue`."""

    sample_format = "cs16"
    bytes_per_sample = 4

    def __init__(self, serial: str | None = None, args: str = "", queue_blocks: int = 256, block_samples: int = 65536):
        self.lib = lib = _load_library()
        _bind(lib)
        dev_args = ",".join(a for a in (args, f"serial={serial}" if serial else "") if a)
        self.dev = ctypes.c_void_p()
        rc = lib.uhd_usrp_make(ctypes.byref(self.dev), dev_args.encode())
        if rc != 0 or not self.dev:
            raise UHDError(f"cannot open a USRP ({dev_args or 'first device'}): {self._global_error()}")
        self.rx = ctypes.c_void_p()
        self.md = ctypes.c_void_p()
        self._check(lib.uhd_rx_streamer_make(ctypes.byref(self.rx)), "rx_streamer_make")
        self._check(lib.uhd_rx_metadata_make(ctypes.byref(self.md)), "rx_metadata_make")
        buf = ctypes.create_string_buffer(64)
        self.name = "USRP"
        if lib.uhd_usrp_get_mboard_name(self.dev, 0, buf, 64) == 0 and buf.value:
            self.name = buf.value.decode(errors="replace")
        if serial:
            self.name += f" {serial}"

        self.queue: queue.Queue[bytes] = queue.Queue(maxsize=queue_blocks)
        self.block_samples = block_samples
        self.dropped_bytes = 0
        self.received_bytes = 0
        self.overflows = 0
        self._discard = 0
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._run = False
        self._failed: str | None = None
        self.streaming = False
        self.stream_ready = False
        self.gain_db = None
        self.antenna = None
        self.bb_filter_hz = None
        self.fs = None

    # --------------------------------------------------------------- errors
    def _global_error(self) -> str:
        buf = ctypes.create_string_buffer(512)
        self.lib.uhd_get_last_error(buf, 512)
        return buf.value.decode(errors="replace").strip() or "unknown error"

    def _check(self, rc: int, what: str) -> None:
        if rc != 0:
            buf = ctypes.create_string_buffer(512)
            if self.dev:
                self.lib.uhd_usrp_last_error(self.dev, buf, 512)
            msg = buf.value.decode(errors="replace").strip() or self._global_error()
            raise UHDError(f"{what} failed ({rc}): {msg}")

    # ------------------------------------------------------------- settings
    def configure(
        self,
        freq_hz: float,
        sample_rate: float = 8e6,
        gain_db: float | None = 70,
        antenna: str | None = "RX2",
        bb_filter_hz: float | None = None,
    ) -> None:
        lib, dev = self.lib, self.dev
        if antenna:
            self._check(lib.uhd_usrp_set_rx_antenna(dev, antenna.encode(), 0), "set_rx_antenna")
        buf = ctypes.create_string_buffer(32)
        if lib.uhd_usrp_get_rx_antenna(dev, 0, buf, 32) == 0:
            self.antenna = buf.value.decode(errors="replace")
        self._check(lib.uhd_usrp_set_rx_rate(dev, float(sample_rate), 0), "set_rx_rate")
        rate = ctypes.c_double()
        self._check(lib.uhd_usrp_get_rx_rate(dev, 0, ctypes.byref(rate)), "get_rx_rate")
        if abs(rate.value - sample_rate) > 1:
            raise UHDError(f"the USRP cannot sample at {sample_rate / 1e6:g} Msps (got {rate.value / 1e6:g})")
        self.fs = rate.value
        bw = bb_filter_hz if bb_filter_hz else 0.875 * sample_rate
        self._check(lib.uhd_usrp_set_rx_bandwidth(dev, float(bw), 0), "set_rx_bandwidth")
        got = ctypes.c_double()
        if lib.uhd_usrp_get_rx_bandwidth(dev, 0, ctypes.byref(got)) == 0:
            bw = got.value
        self.bb_filter_hz = bw
        self.set_gain(gain_db)
        self._tune(freq_hz)

    def set_gain(self, gain_db: float | None) -> None:
        """Overall RX gain in dB (B2xx: 0-76); None = the AD9361 AGC."""
        lib, dev = self.lib, self.dev
        if gain_db is None:
            self._check(lib.uhd_usrp_set_rx_agc(dev, True, 0), "set_rx_agc")
            self.gain_db = None
            return
        lib.uhd_usrp_set_rx_agc(dev, False, 0)  # not every device has an AGC
        self._check(lib.uhd_usrp_set_rx_gain(dev, float(gain_db), 0, b""), "set_rx_gain")
        g = ctypes.c_double()
        self._check(lib.uhd_usrp_get_rx_gain(dev, 0, b"", ctypes.byref(g)), "get_rx_gain")
        self.gain_db = g.value

    def describe(self) -> str:
        gain = "AGC" if self.gain_db is None else f"{self.gain_db:g} dB"
        return f"{self.name}, antenna {self.antenna}, gain {gain}, analog BW {self.bb_filter_hz / 1e6:g} MHz"

    def _tune(self, freq_hz: float) -> None:
        req = _TuneRequest(float(freq_hz), _POLICY_AUTO, 0.0, _POLICY_AUTO, 0.0, b"")
        res = _TuneResult()
        self._check(self.lib.uhd_usrp_set_rx_freq(self.dev, ctypes.byref(req), 0, ctypes.byref(res)), "set_rx_freq")

    def retune(self, freq_hz: float, settle_samples: int = 0) -> None:
        """Change frequency while streaming; drops queued and `settle_samples` of new data."""
        self._tune(freq_hz)
        with self._lock:
            self._discard = settle_samples * self.bytes_per_sample
            while True:
                try:
                    self.queue.get_nowait()
                except queue.Empty:
                    break

    # ------------------------------------------------------------ streaming
    def _stream_cmd(self, mode: int) -> None:
        cmd = _StreamCmd(mode, 0, True, 0, 0.0)
        self._check(self.lib.uhd_rx_streamer_issue_stream_cmd(self.rx, ctypes.byref(cmd)), "issue_stream_cmd")

    def start(self) -> None:
        if not self.stream_ready:
            chans = (ctypes.c_size_t * 1)(0)
            sargs = _StreamArgs(b"sc16", b"sc16", b"", chans, 1)
            self._check(self.lib.uhd_usrp_get_rx_stream(self.dev, ctypes.byref(sargs), self.rx), "get_rx_stream")
            self.stream_ready = True
        self._run = True
        self._failed = None
        self._thread = threading.Thread(target=self._reader, name="uhd-rx", daemon=True)
        self._thread.start()  # reading before the stream starts avoids an initial overflow
        self._stream_cmd(_STREAM_START)
        self.streaming = True

    def _reader(self) -> None:
        lib = self.lib
        n = self.block_samples
        buf = np.empty(2 * n, dtype=np.int16)
        ptrs = (ctypes.c_void_p * 1)(buf.ctypes.data)
        got = ctypes.c_size_t()
        code = ctypes.c_int()
        while self._run:
            rc = lib.uhd_rx_streamer_recv(self.rx, ptrs, n, ctypes.byref(self.md), 1.0, False, ctypes.byref(got))
            if rc != 0:
                msg = ctypes.create_string_buffer(512)
                lib.uhd_rx_streamer_last_error(self.rx, msg, 512)
                self._failed = msg.value.decode(errors="replace") or f"recv error {rc}"
                break
            lib.uhd_rx_metadata_error_code(self.md, ctypes.byref(code))
            if code.value == _MD_OVERFLOW:
                self.overflows += 1
            elif code.value not in (0, _MD_TIMEOUT):
                self._failed = f"receive error 0x{code.value:x}"
                break
            k = got.value
            if not k:
                continue
            data = buf[: 2 * k].tobytes()
            self.received_bytes += len(data)
            with self._lock:
                if self._discard > 0:
                    self._discard -= len(data)
                    continue
            try:
                self.queue.put_nowait(data)
            except queue.Full:
                self.dropped_bytes += len(data)

    def is_streaming(self) -> bool:
        return self.streaming and self._thread is not None and self._thread.is_alive()

    @property
    def error(self) -> str | None:
        return self._failed

    def stop(self) -> None:
        if not self.streaming:
            return
        self._run = False
        try:
            self._stream_cmd(_STREAM_STOP)
        except UHDError:
            pass
        if self._thread:
            self._thread.join(timeout=3)
        self.streaming = False

    def close(self) -> None:
        self.stop()
        lib = self.lib
        if self.md:
            lib.uhd_rx_metadata_free(ctypes.byref(self.md))
            self.md = ctypes.c_void_p()
        if self.rx:
            lib.uhd_rx_streamer_free(ctypes.byref(self.rx))
            self.rx = ctypes.c_void_p()
        if self.dev:
            lib.uhd_usrp_free(ctypes.byref(self.dev))
            self.dev = ctypes.c_void_p()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
