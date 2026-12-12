"""Pick and open the SDR: HackRF One (libhackrf) or a UHD device (USRP B200/B210
and clones). Both expose the same streaming interface (see hackrf.HackRF)."""

from __future__ import annotations

import os

from . import phy

SDRS = ("auto", "hackrf", "uhd")
DEFAULT_UHD_GAIN = 70.0  # B210: best decode rate at 68-72 dB; clipping starts near 74


class RadioError(RuntimeError):
    pass


def gain_arg(text: str) -> float | None:
    """--gain value: dB, or 'agc' for the receiver's automatic gain control."""
    if text.strip().lower() == "agc":
        return None
    return float(text)


def open_radio(args, channel: int):
    """Open and configure the SDR chosen by args.sdr (auto: HackRF, then UHD),
    tuned to `channel` + args.offset."""
    from .hackrf import HackRFError
    from .usrp import UHDError

    choice = getattr(args, "sdr", None) or os.environ.get("ZBDEMOD_SDR") or "auto"
    if choice not in SDRS:
        raise RadioError(f"unknown SDR {choice!r} (choose from {', '.join(SDRS)})")
    lo = phy.channel_freq(channel) + args.offset
    errors = []
    if choice in ("auto", "hackrf"):
        try:
            return _open_hackrf(args, lo)
        except HackRFError as exc:
            if choice == "hackrf":
                raise RadioError(f"HackRF: {exc}") from exc
            errors.append(f"HackRF: {exc}")
    try:
        return _open_uhd(args, lo)
    except UHDError as exc:
        errors.append(f"UHD: {exc}")
    raise RadioError("no SDR found (" + "; ".join(errors) + ")")


def _open_hackrf(args, lo: float):
    from .hackrf import HackRF

    dev = HackRF(serial=getattr(args, "serial", None))
    try:
        dev.configure(lo, args.fs, args.lna, args.vga, args.amp)
    except BaseException:
        dev.close()
        raise
    return dev


def _open_uhd(args, lo: float):
    from .usrp import USRP

    dev = USRP(serial=getattr(args, "serial", None), args=getattr(args, "uhd_args", None) or "")
    try:
        gain = getattr(args, "gain", DEFAULT_UHD_GAIN)  # None = AGC
        dev.configure(lo, args.fs, gain, getattr(args, "antenna", None) or "RX2")
    except BaseException:
        dev.close()
        raise
    return dev
