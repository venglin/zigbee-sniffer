"""SDR selection and sample formats (no hardware needed)."""

import json
import queue
from types import SimpleNamespace

import numpy as np
import pytest

from zbdemod import cli, hackrf, radio, sim, usrp


def _args(**kw):
    base = dict(sdr="auto", offset=2e6, fs=8e6, lna=40, vga=30, amp=False, gain=70.0, antenna="RX2",
                uhd_args="", serial=None)
    base.update(kw)
    return SimpleNamespace(**base)


def test_int16_to_complex_scaling():
    raw = np.array([32767, -32768, 16384, 0], dtype="<i2").tobytes()
    iq = cli.int16_to_complex(raw)
    assert iq.dtype == np.complex64
    assert np.allclose(iq, [32767 / 32768 - 1j, 0.5 + 0j])


def test_gain_arg():
    assert radio.gain_arg("agc") is None
    assert radio.gain_arg(" AGC ") is None
    assert radio.gain_arg("62.5") == 62.5


def test_auto_falls_back_to_uhd(monkeypatch):
    opened = []

    def no_hackrf(args, lo):
        raise hackrf.HackRFError("HackRF not found")

    monkeypatch.setattr(radio, "_open_hackrf", no_hackrf)
    monkeypatch.setattr(radio, "_open_uhd", lambda args, lo: opened.append(lo) or "usrp")
    assert radio.open_radio(_args(), 11) == "usrp"
    assert opened == [2405e6 + 2e6]


def test_explicit_hackrf_does_not_fall_back(monkeypatch):
    def no_hackrf(args, lo):
        raise hackrf.HackRFError("HackRF not found")

    monkeypatch.setattr(radio, "_open_hackrf", no_hackrf)
    monkeypatch.setattr(radio, "_open_uhd", lambda args, lo: pytest.fail("UHD must not be tried"))
    with pytest.raises(radio.RadioError, match="HackRF"):
        radio.open_radio(_args(sdr="hackrf"), 11)


def test_no_radio_lists_both_errors(monkeypatch):
    def no_hackrf(args, lo):
        raise hackrf.HackRFError("HackRF not found")

    def no_uhd(args, lo):
        raise usrp.UHDError("no devices found")

    monkeypatch.setattr(radio, "_open_hackrf", no_hackrf)
    monkeypatch.setattr(radio, "_open_uhd", no_uhd)
    with pytest.raises(radio.RadioError, match="HackRF.*UHD: no devices found"):
        radio.open_radio(_args(), 15)
    with pytest.raises(SystemExit, match="no SDR found"):
        cli.open_sdr(_args(), 15)


def test_sdr_from_environment(monkeypatch):
    monkeypatch.setenv("ZBDEMOD_SDR", "uhd")
    monkeypatch.setattr(radio, "_open_hackrf", lambda args, lo: pytest.fail("HackRF must not be tried"))
    monkeypatch.setattr(radio, "_open_uhd", lambda args, lo: "usrp")
    assert radio.open_radio(_args(sdr=None), 20) == "usrp"


def test_uhd_library_missing(monkeypatch):
    monkeypatch.setattr(usrp, "_library_paths", lambda: [])
    monkeypatch.setattr(usrp.ctypes.util, "find_library", lambda name: None)
    with pytest.raises(usrp.UHDError, match="UHD library not found"):
        usrp.USRP()


class _FakeCs16Radio:
    """Stands in for a USRP: cs16 blocks on a queue."""

    sample_format = "cs16"
    bytes_per_sample = 4

    def __init__(self, x: np.ndarray):
        self.queue = queue.Queue()
        iq = np.empty(2 * len(x), dtype="<i2")
        iq[0::2] = np.clip(np.round(x.real * 32768), -32768, 32767)
        iq[1::2] = np.clip(np.round(x.imag * 32768), -32768, 32767)
        raw = iq.tobytes()
        for i in range(0, len(raw), 65536 * 4):
            self.queue.put(raw[i : i + 65536 * 4])


def test_cs16_stream_decodes():
    rng = np.random.default_rng(7)
    psdus = [sim.random_mpdu(rng, n) for n in (20, 60, 127)]
    x, _ = sim.make_stream(psdus, fs=8e6, snr_db=15, cfo_hz=30e3, if_hz=-2e6, seed=3)
    x = (x * 0.05).astype(np.complex64)  # well below full scale, like a real front end
    stream = cli._Stream(_FakeCs16Radio(x), 8e6)
    demod = cli.Demodulator(fs=8e6, offset_hz=2e6)
    got = []
    while (iq := stream.next_iq(timeout=0.01)) is not None:
        got += [f.psdu for f in demod.process(iq) if f.fcs_ok]
    got += [f.psdu for f in demod.flush() if f.fcs_ok]
    assert got == psdus
    assert stream.clip == 0


def test_decode_cs16_recording(tmp_path):
    rng = np.random.default_rng(8)
    psdus = [sim.random_mpdu(rng, n) for n in (30, 90)]
    x, _ = sim.make_stream(psdus, fs=8e6, snr_db=20, if_hz=-2e6, seed=4)
    x = x * 0.05
    iq = np.empty(2 * len(x), dtype="<i2")
    iq[0::2], iq[1::2] = np.round(x.real * 32768), np.round(x.imag * 32768)
    rec = tmp_path / "cap.cs16"
    rec.write_bytes(iq.tobytes())
    rec.with_suffix(".cs16.json").write_text(json.dumps({"format": "cs16", "sample_rate": 8e6, "offset_hz": 2e6}))

    frames = []

    class Sink:
        def frame(self, f, wall):
            frames.append(f.psdu)

    args = SimpleNamespace(input=str(rec), fs=None, offset=None, channel=None, format=None, threshold=None,
                           bad=False, method="coherent", detector=None)
    cli.decode_file(args, Sink(), verbose=False)
    assert frames == psdus


def test_cli_accepts_uhd_options():
    args = cli.build_parser().parse_args(["live", "-c", "11", "--sdr", "uhd", "--gain", "agc", "--antenna", "TX/RX"])
    assert (args.sdr, args.gain, args.antenna) == ("uhd", None, "TX/RX")
    args = cli.build_parser().parse_args(["scan"])
    assert args.sdr is None and args.gain == radio.DEFAULT_UHD_GAIN


# ------------------------------------------------------------ ppm / PPS
def _pps_times(ppm, n, start=1234.5, tick=1 / 32e6, jitter_s=0.0, seed=1):
    rng = np.random.default_rng(seed)
    k = np.arange(n)
    t = start + k * (1 + ppm * 1e-6) + rng.normal(0, jitter_s, n) if jitter_s else start + k * (1 + ppm * 1e-6)
    return np.round(t / tick) * tick  # the device latches whole master-clock ticks


def test_pps_estimator_quantised_and_jittery():
    est = usrp.PPSEstimator()
    for t in _pps_times(-0.895, 11, jitter_s=30e-9):
        assert est.add(float(t))
    assert est.seconds == 10
    assert est.ppm == pytest.approx(-0.895, abs=0.01)


def test_pps_estimator_missed_pulse_and_glitch():
    est = usrp.PPSEstimator()
    t = list(_pps_times(2.5, 8))
    del t[3]  # a pulse the poller did not see: 2 s interval
    for x in t:
        assert est.add(float(x))
    assert est.seconds == 7 and est.ppm == pytest.approx(2.5, abs=0.01)
    assert not est.add(t[-1] + 0.5)  # not a whole second: start again from here
    assert est.rejected == 1 and est.seconds == 0 and est.ppm is None


def test_pps_estimator_window():
    est = usrp.PPSEstimator(window=10)
    for x in _pps_times(1.0, 30):
        est.add(float(x))
    assert est.seconds == 10


class _FakeUHD:
    """Just enough of uhd.dll for USRP(): records tune requests and serves
    PPS times from a reference oscillator `ppm` off."""

    def __init__(self, ppm=0.0, pps=True, source=b"external"):
        self.ppm, self.pps, self.n, self.pps_on = ppm, pps, 0, source
        self.tunes = []
        self.time_source = None

    def __getattr__(self, name):
        return lambda *a: 0

    def uhd_usrp_make(self, ptr, args):
        ptr._obj.value = 1
        self.args = args
        return 0

    def uhd_usrp_set_rx_freq(self, dev, req, chan, res):
        r = req._obj
        self.tunes.append((r.target_freq, r.rf_freq_policy))
        return 0

    def uhd_usrp_set_time_source(self, dev, src, mb):
        self.time_source = src
        return 0

    def uhd_usrp_get_time_last_pps(self, dev, mb, full, frac):
        if self.pps and self.time_source == self.pps_on:
            self.n += 1  # a new pulse on every poll keeps the test fast
        t = float(_pps_times(self.ppm, self.n + 1)[-1])
        full._obj.value, frac._obj.value = int(t), t - int(t)
        return 0


def _fake_usrp(monkeypatch, **kw):
    lib = _FakeUHD(**kw)
    monkeypatch.setattr(usrp, "_load_library", lambda: lib)
    monkeypatch.setattr(usrp, "_bind", lambda lib: None)
    return usrp.USRP(), lib


def test_usrp_pps_correction_scales_tune(monkeypatch):
    dev, lib = _fake_usrp(monkeypatch, ppm=-0.895)
    dev._tune(2407e6)
    assert lib.tunes[-1] == (2407e6, usrp._POLICY_AUTO)
    ppm = dev.calibrate_pps(5, track=False)
    assert lib.time_source == b"external"
    assert ppm == pytest.approx(-0.895, abs=0.01)
    # a slow oscillator puts the LO low: ask for proportionally more
    target, policy = lib.tunes[-1]
    assert target == pytest.approx(2407e6 / (1 - 0.895e-6), abs=30) and policy == usrp._POLICY_AUTO
    assert dev.clock_status().startswith(("PPS -0.89", "PPS -0.90"))
    dev.ppm = -0.5  # drift: trimmed by the DSP only, the RF PLL is left alone
    dev._trim()
    target, policy = lib.tunes[-1]
    assert target == pytest.approx(2407e6 / (1 - 0.5e-6), abs=1) and policy == usrp._POLICY_NONE
    dev.close()


def test_usrp_pps_on_gpsdo(monkeypatch):
    monkeypatch.setattr(usrp, "PPS_TIMEOUT_S", 0.2)
    dev, lib = _fake_usrp(monkeypatch, ppm=1.5, source=b"gpsdo")
    assert dev.calibrate_pps(5, track=False) == pytest.approx(1.5, abs=0.01)
    assert lib.time_source == b"gpsdo"


def test_usrp_buffers(monkeypatch):
    _, lib = _fake_usrp(monkeypatch)
    assert lib.args == b"num_recv_frames=512"
    usrp.USRP(serial="X", args="num_recv_frames=64")
    assert lib.args == b"num_recv_frames=64,serial=X"


def test_usrp_no_pps(monkeypatch):
    monkeypatch.setattr(usrp, "PPS_TIMEOUT_S", 0.2)
    dev, _ = _fake_usrp(monkeypatch, pps=False)
    with pytest.raises(usrp.UHDError, match="no PPS pulse"):
        dev.calibrate_pps(5, track=False)


def test_usrp_manual_ppm(monkeypatch):
    dev, lib = _fake_usrp(monkeypatch)
    dev.set_ppm(2.0)
    dev._tune(2480e6)
    assert lib.tunes[-1][0] == pytest.approx(2480e6 / (1 + 2e-6))
    assert dev.clock_status() == "correction +2 ppm"


def test_hackrf_manual_ppm():
    calls = []
    dev = object.__new__(hackrf.HackRF)
    dev.lib = SimpleNamespace(hackrf_set_freq=lambda d, hz: calls.append(hz) or 0)
    dev.dev = None
    dev.ppm = 0.0
    dev._set_freq(2405e6)
    dev.set_ppm(-10)
    dev._set_freq(2405e6)
    assert calls == [2405000000, round(2405e6 / (1 - 10e-6))]


def test_ppm_option(monkeypatch):
    assert radio.ppm_arg("PPS") == "pps" and radio.ppm_arg("-1.5") == -1.5
    args = cli.build_parser().parse_args(["live", "-c", "11", "--ppm", "pps", "--pps-seconds", "10"])
    assert (args.ppm, args.pps_seconds) == ("pps", 10.0)
    assert cli.build_parser().parse_args(["map"]).ppm == 0.0
    # PPS lives on the USRP: auto skips the HackRF, an explicit HackRF is refused
    monkeypatch.setattr(radio, "_open_hackrf", lambda args, lo: pytest.fail("HackRF must not be tried"))
    monkeypatch.setattr(radio, "_open_uhd", lambda args, lo: "usrp")
    assert radio.open_radio(_args(ppm="pps"), 11) == "usrp"
    with pytest.raises(radio.RadioError, match="no PPS input"):
        radio.open_radio(_args(sdr="hackrf", ppm="pps"), 11)

    def no_pps(args, lo):
        raise usrp.UHDError("no PPS pulse on the time input")

    monkeypatch.setattr(radio, "_open_uhd", no_pps)
    with pytest.raises(radio.RadioError, match="^UHD: no PPS pulse"):
        radio.open_radio(_args(ppm="pps"), 11)


def test_dll_folders_stay_off_the_process_search_path(monkeypatch, tmp_path):
    """os.add_dll_directory() on an SDR bundle's folder made UHD load the bundle's
    old MSVCP140.dll and crash; vendor DLLs are loaded by full path instead."""
    for name in ("hackrf.dll", "libhackrf.so.0", "libhackrf.dylib"):
        (tmp_path / name).write_bytes(b"")
    loaded = []
    monkeypatch.setattr(hackrf, "_CANDIDATE_DIRS", [str(tmp_path)])
    monkeypatch.setattr(hackrf, "load_dll", lambda p: loaded.append(p) or "lib")
    monkeypatch.setattr(hackrf.os, "add_dll_directory", lambda d: pytest.fail("process-wide DLL folder"),
                        raising=False)
    monkeypatch.delenv("HACKRF_DLL", raising=False)
    assert hackrf._load_library() == "lib" and loaded[0].parent == tmp_path
