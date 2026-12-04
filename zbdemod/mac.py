"""IEEE 802.15.4 MAC + Zigbee NWK/APS header parsing and FCS (CRC-16/KERMIT)."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field


def _make_crc_table() -> list[int]:
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
        table.append(crc)
    return table


_CRC_TABLE = _make_crc_table()


def crc16(data: bytes) -> int:
    """ITU-T CRC-16 as used by 802.15.4 (poly 0x1021 reflected, init 0) = CRC-16/KERMIT."""
    crc = 0
    for b in data:
        crc = (crc >> 8) ^ _CRC_TABLE[(crc ^ b) & 0xFF]
    return crc


def add_fcs(mhr_and_payload: bytes) -> bytes:
    return bytes(mhr_and_payload) + struct.pack("<H", crc16(mhr_and_payload))


def fcs_ok(psdu: bytes) -> bool:
    if len(psdu) < 3:
        return False
    return crc16(psdu[:-2]) == struct.unpack_from("<H", psdu, len(psdu) - 2)[0]


FRAME_TYPES = {0: "Beacon", 1: "Data", 2: "Ack", 3: "Cmd", 5: "Multipurpose", 6: "Frag", 7: "Ext"}

MAC_COMMANDS = {
    0x01: "Association Request",
    0x02: "Association Response",
    0x03: "Disassociation",
    0x04: "Data Request",
    0x05: "PAN ID Conflict",
    0x06: "Orphan Notification",
    0x07: "Beacon Request",
    0x08: "Coordinator Realignment",
    0x09: "GTS Request",
}

NWK_COMMANDS = {
    0x01: "Route Request",
    0x02: "Route Reply",
    0x03: "Network Status",
    0x04: "Leave",
    0x05: "Route Record",
    0x06: "Rejoin Request",
    0x07: "Rejoin Response",
    0x08: "Link Status",
    0x09: "Network Report",
    0x0A: "Network Update",
    0x0B: "End Device Timeout Request",
    0x0C: "End Device Timeout Response",
    0x0D: "Link Power Delta",
}

KEY_IDS = {0: "data key", 1: "network key", 2: "key-transport key", 3: "key-load key"}


def fmt_short(addr: int) -> str:
    return "0xffff" if addr == 0xFFFF else f"0x{addr:04x}"


def fmt_ext(raw: bytes) -> str:
    """Extended (IEEE) address: little endian on air, shown MSB first like Wireshark."""
    return ":".join(f"{b:02x}" for b in reversed(raw))


@dataclass
class MacFrame:
    frame_type: int
    security: bool
    pending: bool
    ack_request: bool
    pan_compression: bool
    version: int
    seq: int | None
    dst_pan: int | None = None
    dst: str | None = None
    src_pan: int | None = None
    src: str | None = None
    payload: bytes = b""
    info: list[str] = field(default_factory=list)
    error: str | None = None
    # MAC auxiliary security header (when `security`); the payload stays encrypted.
    sec_level: int | None = None
    key_id_mode: int | None = None
    key_source: bytes | None = None
    key_index: int | None = None

    @property
    def thread_mode2(self) -> bool:
        """MAC security with Key ID Mode 2, key source 0xffffffff, index 0xff:
        the Thread well-known key used for MLE Discovery Request/Response."""
        return self.key_id_mode == 2 and self.key_source == b"\xff" * 4 and self.key_index == 0xFF

    @property
    def type_name(self) -> str:
        return FRAME_TYPES.get(self.frame_type, f"Type{self.frame_type}")

    def summary(self) -> str:
        parts = [self.type_name]
        if self.seq is not None:
            parts.append(f"seq={self.seq}")
        if self.frame_type != 2:
            pan = self.dst_pan if self.dst_pan is not None else self.src_pan
            if pan is not None:
                parts.append(f"pan=0x{pan:04x}")
            if self.src or self.dst:
                parts.append(f"{self.src or '-'} -> {self.dst or '-'}")
        flags = "".join(
            c for c, on in (("S", self.security), ("P", self.pending), ("A", self.ack_request)) if on
        )
        if flags:
            parts.append(f"[{flags}]")
        parts.extend(self.info)
        if self.error:
            parts.append(f"!{self.error}")
        return " ".join(parts)


class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ValueError("truncated")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack("<H", self.take(2))[0]

    def rest(self) -> bytes:
        out = self.data[self.pos :]
        self.pos = len(self.data)
        return out


def _addr(r: _Reader, mode: int) -> str | None:
    if mode == 2:
        return fmt_short(r.u16())
    if mode == 3:
        return fmt_ext(r.take(8))
    return None


def parse(psdu: bytes, decode_zigbee: bool = True, keys=None) -> MacFrame:
    """Parse an MPDU (PSDU including the 2-byte FCS). With `keys` (a
    zcrypto.KeyRing), secured Zigbee NWK payloads are decrypted and described."""
    body = psdu[:-2]
    r = _Reader(body)
    try:
        fc = r.u16()
    except ValueError:
        return MacFrame(0, False, False, False, False, 0, None, error="too short")
    ftype = fc & 7
    mf = MacFrame(
        frame_type=ftype,
        security=bool(fc & 0x0008),
        pending=bool(fc & 0x0010),
        ack_request=bool(fc & 0x0020),
        pan_compression=bool(fc & 0x0040),
        version=(fc >> 12) & 3,
        seq=None,
    )
    dst_mode = (fc >> 10) & 3
    src_mode = (fc >> 14) & 3
    try:
        if not fc & 0x0100:  # sequence number suppression (2015 frames only)
            mf.seq = r.u8()
        if dst_mode:
            mf.dst_pan = r.u16()
            mf.dst = _addr(r, dst_mode)
        if src_mode:
            if not mf.pan_compression:
                mf.src_pan = r.u16()
            mf.src = _addr(r, src_mode)
        if fc & 0x0200:
            mf.info.append("(IEs not parsed)")
            mf.payload = r.rest()
            return mf
        if mf.security:
            _parse_mac_aux(mf, r)
            mf.payload = r.rest()
            return mf
        mf.payload = r.rest()
        if ftype == 0:
            _parse_beacon(mf, decode_zigbee)
        elif ftype == 3 and mf.payload:
            cmd = mf.payload[0]
            mf.info.append(MAC_COMMANDS.get(cmd, f"cmd 0x{cmd:02x}"))
        elif ftype == 1 and decode_zigbee and mf.payload:
            mf.info.append(parse_nwk(mf.payload, keys))
    except ValueError as exc:
        mf.error = str(exc)
    return mf


def _parse_mac_aux(mf: MacFrame, r: _Reader) -> None:
    """802.15.4 auxiliary security header. Zigbee secures at the NWK layer, so a
    MAC-secured frame almost always comes from another stack (Thread)."""
    sc = r.u8()
    mf.sec_level = sc & 7
    mf.key_id_mode = (sc >> 3) & 3
    if not sc & 0x20:  # frame counter suppression (2015 frames only)
        r.take(4)
    if mf.key_id_mode == 2:
        mf.key_source = r.take(4)
    elif mf.key_id_mode == 3:
        mf.key_source = r.take(8)
    if mf.key_id_mode:
        mf.key_index = r.u8()
    desc = f"(MAC security, level {mf.sec_level}, key-id mode {mf.key_id_mode}"
    if mf.thread_mode2:
        desc += ": Thread well-known key, MLE Discovery"
    mf.info.append(desc + ")")


STACK_PROFILES = {1: "Zigbee", 2: "ZigbeePRO"}


def _parse_beacon(mf: MacFrame, decode_zigbee: bool) -> None:
    b = decode_beacon(mf.payload)
    mf.info.append(f"{'PAN-coord ' if b.pan_coordinator else ''}assoc={'yes' if b.assoc_permit else 'no'}")
    if decode_zigbee and b.zigbee:
        prof = STACK_PROFILES.get(b.stack_profile, f"stack{b.stack_profile}")
        mf.info.append(
            f"{prof} v{b.protocol_version} depth={b.depth} router_cap={int(b.router_capacity)} "
            f"ed_cap={int(b.end_device_capacity)} epid={b.epid}"
        )


@dataclass
class Beacon:
    """Superframe flags and the Zigbee beacon payload (when present)."""

    pan_coordinator: bool
    assoc_permit: bool
    zigbee: bool = False
    stack_profile: int | None = None
    protocol_version: int | None = None
    router_capacity: bool | None = None
    depth: int | None = None
    end_device_capacity: bool | None = None
    epid: str | None = None


def decode_beacon(payload: bytes) -> Beacon:
    r = _Reader(payload)
    sf = r.u16()
    gts = r.u8()
    if gts & 7:
        if gts & 0x80:  # GTS permit
            r.take(1)
        r.take(3 * (gts & 7))
    pend = r.u8()
    r.take(2 * (pend & 7) + 8 * ((pend >> 4) & 7))
    b = Beacon(pan_coordinator=bool(sf & 0x4000), assoc_permit=bool(sf & 0x8000))
    zb = r.rest()
    if len(zb) >= 11 and zb[0] == 0:
        b.zigbee = True
        b.stack_profile = zb[1] & 0x0F
        b.protocol_version = zb[1] >> 4
        b.router_capacity = bool(zb[2] & 0x04)
        b.depth = (zb[2] >> 3) & 0x0F
        b.end_device_capacity = bool(zb[2] & 0x80)
        b.epid = fmt_ext(zb[3:11])
    return b


@dataclass
class NwkFrame:
    """Zigbee NWK header fields (protocol version 2, Data or Command)."""

    ftype: int
    dst: int
    src: int
    radius: int
    seq: int
    end_device_initiator: bool = False
    dst_ieee: str | None = None
    src_ieee: str | None = None
    relays: list[int] = field(default_factory=list)  # closest to the destination first
    relay_index: int | None = None
    secured: bool = False
    key_id: int | None = None
    frame_counter: int | None = None
    sec_src: str | None = None  # aux header source = the device that sent this hop
    key_seq: int | None = None
    header_len: int = 0  # offset of the auxiliary security header
    aux_len: int = 0
    payload: bytes = b""  # ciphertext + MIC when secured

    @property
    def type_name(self) -> str:
        return ("Data", "Cmd", "Rsvd", "Inter-PAN")[self.ftype]

    @property
    def command(self) -> int | None:
        return self.payload[0] if self.ftype == 1 and not self.secured and self.payload else None


NWK_GREEN_POWER = "gp"
NWK_INTER_PAN = "inter-pan"
NWK_6LOWPAN = "6lowpan"


def is_6lowpan(data: bytes) -> bool:
    """Does a MAC payload start with a 6LoWPAN dispatch (Thread, other IPv6 stacks)?

    IPHC (011xxxxx), uncompressed IPv6 (0x41), FRAG1 (11000xxx) and FRAGN
    (11100xxx). None of these can be a Zigbee PRO NWK frame control (protocol
    version 2 puts 0010 in bits 2-5) or a Green Power one (0011); IPHC used to
    be misread as Zigbee Inter-PAN because its low two bits are 11."""
    if not data:
        return False
    b = data[0]
    return 0x60 <= b <= 0x7F or b == 0x41 or b & 0xF8 in (0xC0, 0xE0)


def decode_nwk(data: bytes) -> NwkFrame | str | None:
    """Decode a Zigbee NWK header.

    Returns an NwkFrame, NWK_GREEN_POWER / NWK_INTER_PAN / NWK_6LOWPAN for
    those frame kinds, or None when the payload is not Zigbee. Raises
    ValueError when truncated.
    """
    if is_6lowpan(data):
        return NWK_6LOWPAN
    r = _Reader(data)
    fc = r.u16()
    ftype = fc & 3
    proto = (fc >> 2) & 0x0F
    if proto == 3:
        return NWK_GREEN_POWER
    if proto != 2:
        return None
    if ftype == 3:  # stub NWK header 0x000b
        return NWK_INTER_PAN
    n = NwkFrame(ftype=ftype, dst=r.u16(), src=r.u16(), radius=r.u8(), seq=r.u8())
    n.end_device_initiator = bool(fc & 0x2000)
    if fc & 0x0800:
        n.dst_ieee = fmt_ext(r.take(8))
    if fc & 0x1000:
        n.src_ieee = fmt_ext(r.take(8))
    if fc & 0x0100:
        r.u8()  # multicast control
    if fc & 0x0400:
        count = r.u8()
        n.relay_index = r.u8()
        n.relays = [r.u16() for _ in range(count)]
    n.header_len = r.pos
    if fc & 0x0200:
        n.secured = True
        sc = r.u8()
        n.frame_counter = struct.unpack("<I", r.take(4))[0]
        n.key_id = (sc >> 3) & 3
        if sc & 0x20:  # extended nonce
            n.sec_src = fmt_ext(r.take(8))
        if n.key_id == 1:
            n.key_seq = r.u8()
        n.aux_len = r.pos - n.header_len
    n.payload = r.rest()
    return n


def parse_nwk(data: bytes, keys=None) -> str:
    """One-line summary of a Zigbee NWK frame and its payload (when unencrypted,
    or decrypted with one of `keys`)."""
    try:
        n = decode_nwk(data)
    except ValueError:
        return "NWK (truncated)"
    if n == NWK_GREEN_POWER:
        return "ZGP (Green Power)"
    if n == NWK_INTER_PAN:
        return "Zigbee Inter-PAN " + _parse_aps(data[2:])
    if n == NWK_6LOWPAN:
        return parse_6lowpan(data)
    if n is None:
        return f"(non-Zigbee payload, nwk-ver {(data[0] >> 2) & 0x0F})"
    parts = [f"NWK {n.type_name}"]
    parts.append(f"{fmt_short(n.src)}->{fmt_short(n.dst)} r={n.radius} nseq={n.seq}")
    if n.dst_ieee:
        parts.append(f"dstIEEE={n.dst_ieee}")
    if n.src_ieee:
        parts.append(f"srcIEEE={n.src_ieee}")
    if n.relay_index is not None:
        parts.append(f"srcroute({len(n.relays)})")
    if n.secured:
        sec = [f"enc({KEY_IDS[n.key_id]}", f"fc={n.frame_counter}"]
        if n.sec_src:
            sec.append(f"src={n.sec_src}")
        if n.key_seq is not None:
            sec.append(f"kseq={n.key_seq}")
        parts.append(" ".join(sec) + ")")
        if not keys:
            return " ".join(parts)
        plain = keys.decrypt_nwk(data, n)
        if plain is None:
            parts.append("[no key matches]")
            return " ".join(parts)
    else:
        plain = n.payload
    if plain:
        from .zdecode import describe

        parts.append(("| " if n.secured else "") + describe(n, plain).summary)
    return " ".join(parts)


UDP_PORTS = {19788: "Thread MLE", 61631: "Thread TMF/CoAP", 5683: "CoAP", 5684: "CoAPS", 5540: "Matter"}


def parse_6lowpan(data: bytes) -> str:
    """One-line summary of a 6LoWPAN frame: dispatch, and for IPHC the
    multicast destination and the UDP ports when they are visible."""
    b = data[0]
    if b == 0x41:
        return "6LoWPAN IPv6 (uncompressed)"
    if b & 0xF8 == 0xC0:
        return "6LoWPAN FRAG1"
    if b & 0xF8 == 0xE0:
        return "6LoWPAN FRAGN"
    try:
        return "6LoWPAN IPHC" + _parse_iphc(_Reader(data))
    except ValueError:
        return "6LoWPAN IPHC (truncated)"


# Inline address bytes for IPHC SAM/DAM, by (context/multicast flag, mode).
_IPHC_SRC = {(0, 0): 16, (0, 1): 8, (0, 2): 2, (0, 3): 0, (1, 0): 0, (1, 1): 8, (1, 2): 2, (1, 3): 0}
_IPHC_DST_MCAST = {0: 16, 1: 6, 2: 4, 3: 1}


def _parse_iphc(r: _Reader) -> str:
    b0, b1 = r.u8(), r.u8()
    tf, nh, hlim = (b0 >> 3) & 3, (b0 >> 2) & 1, b0 & 3
    cid, sac, sam = b1 >> 7, (b1 >> 6) & 1, (b1 >> 4) & 3
    m, dac, dam = (b1 >> 3) & 1, (b1 >> 2) & 1, b1 & 3
    if cid:
        r.u8()
    r.take((4, 3, 1, 0)[tf])
    next_header = None if nh else r.u8()
    if hlim == 0:
        r.u8()
    r.take(_IPHC_SRC[(sac, sam)])
    dst = ""
    if m and not dac:
        raw = r.take(_IPHC_DST_MCAST[dam])
        if dam == 3:
            dst = f" ff02::{raw[0]:x}"
        elif dam == 0:
            dst = " " + ":".join(f"{raw[i] << 8 | raw[i + 1]:x}" for i in range(0, 16, 2))
        else:
            dst = " multicast"
    elif m:
        r.take(6)
        dst = " multicast"
    else:
        r.take({0: 16 if not dac else 0, 1: 8, 2: 2, 3: 0}[dam])
    if nh:
        nhc = r.u8()
        if nhc & 0xF8 != 0xF0:
            return dst + f" NHC 0x{nhc:02x}"
        ports = nhc & 3
        if ports == 0:
            sport, dport = struct.unpack(">HH", r.take(4))
        elif ports == 1:
            sport, dport = struct.unpack(">H", r.take(2))[0], 0xF000 | r.u8()
        elif ports == 2:
            sport, dport = 0xF000 | r.u8(), struct.unpack(">H", r.take(2))[0]
        else:
            p = r.u8()
            sport, dport = 0xF0B0 | p >> 4, 0xF0B0 | p & 0x0F
    elif next_header == 17:
        sport, dport = struct.unpack(">HH", r.take(4))
    else:
        return dst + (f" next-header {next_header}" if next_header is not None else "")
    app = UDP_PORTS.get(dport) or UDP_PORTS.get(sport)
    return f"{dst} UDP {sport}->{dport}" + (f" ({app})" if app else "")


def _parse_aps(data: bytes) -> str:
    r = _Reader(data)
    try:
        fc = r.u8()
        ftype = fc & 3
        delivery = (fc >> 2) & 3
        name = ("Data", "Cmd", "Ack", "Inter-PAN")[ftype]
        parts = [f"APS {name}"]
        if ftype in (0, 2, 3):
            if ftype == 3 or delivery == 3:
                parts.append(f"group=0x{r.u16():04x}")
            elif not (ftype == 2 and fc & 0x10):
                parts.append(f"dep={r.u8()}")
            if not (ftype == 2 and fc & 0x10):
                cluster = r.u16()
                profile = r.u16()
                parts.append(f"cluster=0x{cluster:04x} profile=0x{profile:04x}")
                if ftype != 3:
                    parts.append(f"sep={r.u8()}")
        if ftype != 3:
            parts.append(f"cnt={r.u8()}")
        if fc & 0x20:
            parts.append("(APS encrypted)")
        return " ".join(parts)
    except ValueError:
        return "APS (truncated)"
