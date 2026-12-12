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
