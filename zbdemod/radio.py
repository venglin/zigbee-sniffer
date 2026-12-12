"""Pick and open the SDR: HackRF One (libhackrf) or a UHD device (USRP B200/B210
and clones). Both expose the same streaming interface (see hackrf.HackRF)."""

from __future__ import annotations

import os
import sys

from . import phy

SDRS = ("auto", "hackrf", "uhd")
DEFAULT_UHD_GAIN = 70.0  # B210: best decode rate at 68-72 dB; clipping starts near 74
DEFAULT_PPS_SECONDS = 5.0  # PPS measurement before streaming starts (~0.01 ppm with a GPS pulse)


class RadioError(RuntimeError):
    pass


def gain_arg(text: str) -> float | None:
    """--gain value: dB, or 'agc' for the receiver's automatic gain control."""
    if text.strip().lower() == "agc":
        return None
    return float(text)


def ppm_arg(text: str) -> float | str:
    """--ppm value: the oscillator error in ppm, or 'pps' to measure it from a
    PPS pulse on the USRP time input."""
    if text.strip().lower() == "pps":
        return "pps"
    return float(text)


def open_radio(args, channel: int):
    """Open and configure the SDR chosen by args.sdr (auto: HackRF, then UHD),
    tuned to `channel` + args.offset, with the frequency correction args.ppm
    (ppm, or 'pps': measured from the USRP's PPS input, so auto means UHD)."""
    from .hackrf import HackRFError
    from .usrp import UHDError

    choice = getattr(args, "sdr", None) or os.environ.get("ZBDEMOD_SDR") or "auto"
    if choice not in SDRS:
        raise RadioError(f"unknown SDR {choice!r} (choose from {', '.join(SDRS)})")
    lo = phy.channel_freq(channel) + args.offset
    pps = getattr(args, "ppm", 0) == "pps"
    if pps and choice == "hackrf":
        raise RadioError("HackRF has no PPS input; give the correction as --ppm <value>")
    errors = []
    if choice == "hackrf" or (choice == "auto" and not pps):
        try:
            return _open_hackrf(args, lo)
        except HackRFError as exc:
            if choice == "hackrf":
                raise RadioError(f"HackRF: {exc}") from exc
            errors.append(f"HackRF: {exc}")
    try:
        return _open_uhd(args, lo)
    except UHDError as exc:
        if pps:
            raise RadioError(f"UHD: {exc}") from exc
        errors.append(f"UHD: {exc}")
    raise RadioError("no SDR found (" + "; ".join(errors) + ")")


def _open_hackrf(args, lo: float):
    from .hackrf import HackRF

    dev = HackRF(serial=getattr(args, "serial", None))
    try:
        dev.set_ppm(getattr(args, "ppm", 0) or 0)
        dev.configure(lo, args.fs, args.lna, args.vga, args.amp)
    except BaseException:
        dev.close()
        raise
    return dev


def _open_uhd(args, lo: float):
    from .usrp import USRP

    dev = USRP(serial=getattr(args, "serial", None), args=getattr(args, "uhd_args", None) or "")
    try:
        ppm = getattr(args, "ppm", 0) or 0
        if ppm != "pps":
            dev.set_ppm(ppm)
        gain = getattr(args, "gain", DEFAULT_UHD_GAIN)  # None = AGC
        dev.configure(lo, args.fs, gain, getattr(args, "antenna", None) or "RX2")
        if ppm == "pps":  # after configure: the sample rate sets the clock the PPS is timed with
            seconds = getattr(args, "pps_seconds", None) or DEFAULT_PPS_SECONDS
            print(f"# measuring the reference oscillator against PPS for {seconds:g} s ...", file=sys.stderr)
            dev.calibrate_pps(seconds)  # retunes with the measured correction
    except BaseException:
        dev.close()
        raise
    return dev
