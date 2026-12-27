# zigbee-sniffer

A software receiver for IEEE 802.15.4 / Zigbee (2.4 GHz O-QPSK PHY) for the **HackRF One**
and **USRP B200/B210** (and its clones), written in Python with only `numpy` and `scipy`.

It demodulates frames in real time, checks the FCS, prints a decoded MAC / Zigbee NWK
summary of every frame and writes a PCAP that Wireshark dissects down to Zigbee APS/ZCL.
With your network key it decrypts the frames too:

```
01:00:00.002 ch15  -10.4dBFS snr 14.1 cfo  -35.0k lqi 255 len  28  Beacon seq=85 pan=0x1234 0x0000 -> - PAN-coord assoc=yes ZigbeePRO v2 depth=0 router_cap=1 ed_cap=1 epid=dd:dd:dd:dd:dd:dd:dd:dd
01:00:00.006 ch15  -10.4dBFS snr 14.1 cfo  -35.0k lqi 255 len  71  Data seq=9 pan=0x1234 0x0001 -> 0x0000 [A] NWK Data 0x0001->0x0000 r=30 nseq=4 enc(network key fc=501 src=02:00:00:00:00:00:00:02 kseq=0) | ZCL Basic Read Attributes Response ManufacturerName="ACME" ModelIdentifier="Demo Lamp"
01:00:00.010 ch15  -10.4dBFS snr 14.2 cfo  -35.0k lqi 255 len   5  Ack seq=9
01:00:00.011 ch15  -10.4dBFS snr 14.2 cfo  -34.9k lqi 255 len  50  Data seq=10 pan=0x1234 0x0001 -> 0xffff NWK Cmd 0x0001->0xfffc r=1 nseq=5 srcIEEE=02:00:00:00:00:00:00:02 enc(network key fc=502 src=02:00:00:00:00:00:00:02 kseq=0) | Link Status (1 neighbours): 0x0000 in1/out1
```

Highlights:

- **Sensitive.** Detection uses a chip-differential correlator and decoding is coherent.
  Together they decode 50 % of frames at **−4 dB SNR** (2 MHz bandwidth), about 8 dB better
  than a classic FM-discriminator receiver (included for comparison).
- **Robust.** It is tested with ±150 kHz carrier offset and ±100 ppm clock drift, and keeps
  the SDR's DC spike out of band by tuning the LO 2 MHz off the channel.
- **Fast enough.** About 2.5× real time on a desktop CPU (≈35 % of one core live).
- **Wireshark ready.** It writes `LINKTYPE_IEEE802_15_4_TAP` PCAPs with the channel number,
  and offers a live capture interface (extcap) in Wireshark's interface list.
- **Network map.** `zbdemod map` draws the networks, devices and radio links it hears,
  live in the browser. It works without the network key; with yours it also shows the
  router mesh with link costs, device models and network events.
- **Decryption** of Zigbee NWK frames with network keys from your own configuration
  (AES-CCM\*, pure Python).
- **No GNU Radio.** libhackrf and UHD's C API are driven directly through `ctypes`.

![zbdemod map: live map of a real Zigbee network on channel 11, decrypted with its network key](examples/map-example.png)

*`zbdemod map --keys ...` on a real home network (channel 11, 18 devices), decrypted with
its own network key. The coordinator 0x0000 sits in the middle. Router-to-router links
come from decrypted Link Status frames and are coloured by link cost (brighter = better).
Hollow devices are known only from their neighbours' reports. The frame log at the bottom
shows the decrypted Link Status lists.*

## Installation

```sh
git clone https://github.com/venglin/zigbee-sniffer
cd zigbee-sniffer
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e ".[test]"
```

Requirements: Python ≥ 3.10, `numpy`, `scipy` and the driver library of your radio.

**HackRF One** needs **libhackrf**:

- **Windows:** install [PothosSDR](https://downloads.myriadrf.org/builds/PothosSDR/).
  `hackrf.dll` is looked up in PothosSDR, radioconda, SDRangel and Universal Radio Hacker.
  Set `HACKRF_DLL` to the full path of the DLL to use another one.
- **Linux / macOS:** install libhackrf from your package manager (`libhackrf0`,
  `hackrf` in Homebrew). The library is found via `ctypes.util.find_library`.

**USRP B200/B210** (and clones) needs **UHD** 4.x with the B2xx FPGA images. Check it with
`uhd_find_devices`. The Python bindings of UHD are not needed.

- **Windows:** install UHD from Ettus (it also installs the USB driver). `uhd.dll` is
  looked up in `C:\Program Files\UHD\bin`, PothosSDR and radioconda; set `UHD_DLL` to use
  another one. Unless `UHD_IMAGES_DIR` is set, the FPGA images next to that `uhd.dll`
  are used.
- **Linux / macOS:** install `libuhd` from your package manager (or radioconda) and run
  `uhd_images_downloader`. The library is found via `ctypes.util.find_library`.

Development and real-world testing were done on Windows 11 with PothosSDR (HackRF One)
and UHD 4.11 (a B210 clone over USB 3). The DSP and tests also run on Linux (see CI),
but the radios on Linux/macOS have not been tested with hardware.

## Usage

```sh
# try it without hardware: decode the bundled synthetic recording
zbdemod file examples/synthetic.cs8 --pcap out.pcap

# ... and decrypt it with its made-up example key
zbdemod file examples/synthetic.cs8 --keys examples/synthetic.key

# find networks: hop over channels 11-26, 5 s each
zbdemod scan

# live map of the networks in range, in the browser
zbdemod map

# decode one channel live and save a PCAP (Ctrl+C stops)
zbdemod live -c 15 --pcap ch15.pcap

# the same with a USRP B210 (--sdr auto, the default, takes a HackRF if one answers)
zbdemod live -c 15 --sdr uhd

# ... with its reference oscillator measured against a GPS PPS pulse
zbdemod live -c 15 --sdr uhd --ppm pps

# record raw IQ with a .json sidecar, decode it later
# (HackRF: int8 .cs8, 16 MB/s; USRP: int16 .cs16, 32 MB/s)
zbdemod record -c 15 -d 20 -o ch15.cs8
zbdemod file ch15.cs8 --pcap ch15.pcap

# synthetic end-to-end benchmark: decoded frames vs SNR for all receiver variants
zbdemod selftest
```

`python -m zbdemod ...` works too, without installing the package.

Common options:

| option | meaning |
|---|---|
| `--pcap FILE` | write frames with a valid FCS to a PCAP file |
| `--hex` | print frame bytes |
| `--keys FILE` | decrypt with your network key(s), see below (default: `$ZBDEMOD_KEYS`) |
| `--bad` | also report (and write) frames with a bad FCS |
| `--sdr auto\|hackrf\|uhd` | radio (default `auto` or `$ZBDEMOD_SDR`: a HackRF if one answers, else a UHD device) |
| `--serial S` | serial number of the HackRF or USRP to use |
| `--lna N`, `--vga N` | HackRF gains (default 40 / 30 dB, see below) |
| `--amp` | enable the HackRF +14 dB RF amplifier |
| `--gain N\|agc` | USRP RX gain (B210: 0–76 dB, default 70, see below) or the AD9361 AGC |
| `--antenna RX2\|TX/RX` | USRP antenna port (default `RX2`) |
| `--uhd-args A` | extra UHD device arguments, e.g. `type=b200` |
| `--ppm X\|pps` | frequency correction: the oscillator error in ppm, or `pps` to measure and track it from a PPS pulse (USRP, see below) |
| `--pps-seconds N` | how long `--ppm pps` measures before receiving starts (default 5) |
| `--status N` | status line every N s: noise level, clipped samples, dropped USB blocks, CPU load |
| `--method coherent\|disc` | symbol decoder (default `coherent`) |
| `--detector diff\|disc` | frame detector (default `diff`; `disc` is the only one for `--method disc`) |
| `--threshold X` | detection threshold 0..1 (default 0.22 `diff`, 0.30 `disc`+coherent, 0.45 `disc`+`disc`) |

Output columns: local time, channel, signal power in dBFS, SNR relative to the running
noise floor, carrier offset of the transmitter relative to the SDR, an approximate LQI
derived from chip errors, PSDU length, then the decoded frame. MAC flags: `S` security,
`P` frame pending, `A` ACK requested.

### Live capture in Wireshark

Install the extcap interface once:

```sh
zbdemod extcap-install            # remove with: zbdemod extcap-install --uninstall
```

Wireshark then lists **Zigbee / IEEE 802.15.4 (HackRF One / USRP)** as a capture interface.
Its options (the gear icon) set the radio, channel, gains, decoder and detection threshold,
or select a recording instead of the radio. Frames appear live. The interface also
works from tshark, e.g. `tshark -i zbdemod -o extcap.zbdemod.channel:15`.
Wireshark shows anything an extcap prints on stderr as an error, so during a capture the
radio libraries' messages (UHD's `[INFO]` lines, `O` on overflow) and the status lines go
to `zbdemod-extcap.log` in the temp folder (`%TEMP%` on Windows) instead. Only real
errors reach Wireshark, such as no radio or a radio that stopped streaming.

Without extcap, stream PCAP through a pipe instead. Frame lines then go to stderr:

```sh
zbdemod live -c 15 --pcap - | wireshark -k -i -
```

### Network map in the browser

```sh
zbdemod map                          # radio on channel 11
zbdemod map -c 11-26 --dwell 15      # hop over all channels, 15 s each
zbdemod map --read capture.pcapng    # from a Wireshark / tshark / zbdemod capture
zbdemod map --file ch15.cs8          # from a raw IQ recording
```

`zbdemod map` starts a small local web server (standard library only, no extra
packages, works offline) at <http://localhost:8088/> and opens the browser. The page
draws every network it hears, the devices in it and the radio links between them,
and updates live (see the screenshot at the top):

- **Networks** (PAN ID, channel, extended PAN ID once a beacon is seen, encryption,
  permit join) in a list. Devices are coloured by network or by signal strength.
- **Roles** from what each device transmits. Coordinator: short address 0x0000,
  beacons with the PAN coordinator flag. Router: beacons, Link Status, relaying for
  others, source-route relay. End device: Data Request polls to its parent, the
  end-device-initiator flag. The details panel lists the evidence behind each role.
- **IEEE address and vendor** (OUI) of every device that transmits. The NWK security
  header carries the sender's IEEE address, so this works on encrypted traffic too.
- **Links.** A unicast MAC frame proves a radio link between its sender and receiver,
  and a MAC ACK confirms it. Routers lower the NWK radius by one before they rebroadcast,
  so a relay sent with radius R−1 was heard straight from the originator. That gives
  links and hop counts to the coordinator. Source routes add inferred (dashed) links.
- **Per device:** signal and SNR at the receiver, frequency offset, frames sent and
  received, NWK frame counter, first and last heard, neighbours.
- **Channel strip** with the activity on each channel. Click a channel to retune the
  radio, or *Hop all* to cycle through all 16.
- **Frame log**, filtered to the selected device.

Drag a device to pin it (double-click releases it). Positions survive a reload.
`--names FILE` labels devices: either a JSON object such as
`{"00:17:88:01:02:03:04:05": "Kitchen lamp"}` (keys can also be `"0x1a62/0x711f"`,
PAN/short address), or zigbee2mqtt's `configuration.yaml` or `database.db`. `--pcap`
saves the frames heard meanwhile. The page is served on 127.0.0.1 only, unless you
pass `--host`.

The map shows what the radio hears from where the antenna is. Devices out of its range
appear only when others address them (drawn hollow). Without the key, links between two
routers that never send each other a unicast frame stay invisible, because the neighbour
tables in Link Status frames are encrypted. With `--keys` (next section) they appear.

### Decryption with your network key

```sh
zbdemod live -c 11 --keys my-network.key
zbdemod map -c 11 --keys ~/zigbee2mqtt/data/configuration.yaml
```

`--keys FILE` (or the `ZBDEMOD_KEYS` environment variable holding a path) loads the
network key(s) of **your** network from a file:

- a text file with one key per line, 32 hex digits (`:`, `-` and spaces are allowed,
  `#` starts a comment);
- JSON: `"hex"`, `["hex", ...]`, `{"network_key": "hex"}` or `{"network_key": [16 numbers]}`;
- zigbee2mqtt's `configuration.yaml`, which keeps the key as `network_key: [1, 3, 5, ...]`.

Several keys can be listed (after a key rotation, for example). A wrong key fails the
4-byte MIC check, so every key is tried and the one that works is remembered per key
sequence number. A key copied in reverse byte order is also accepted. The key never
leaves the machine and is never printed.

NWK frames are decrypted with AES-CCM\* (security level 5), implemented in pure Python
and checked against the FIPS-197 and RFC 3610 test vectors and against Wireshark's
decoder. Frame lines then end with the decrypted payload (`| ...`): NWK commands (Link
Status with link costs, Route Record, Route Request, Network Status, Leave, Rejoin,
Network Update, End Device Timeout), ZDO (Device Announce, Parent Announce, address,
node and simple descriptor responses, neighbour and routing tables, permit joining) and
ZCL (cluster and command names, attribute reads, writes and reports).

In the map the key adds:

- **router-to-router links from Link Status** with the link cost in both directions,
  coloured from 1 (best) to 7 (worst), even for routers the receiver cannot hear but whose
  neighbours it can;
- **neighbour and routing tables** answered to a coordinator scan (e.g. zigbee2mqtt's
  network map): end devices with their parents, LQI, next hops;
- **roles from Device Announce and Node Descriptors**, power source and receiver mode;
- **manufacturer, model and firmware** from ZCL Basic attributes (device labels default
  to the model), and the clusters each device serves or controls;
- **events**: devices announcing, leaving and rejoining, network status errors, permit
  joining opened or closed, PAN ID updates.

What it does not do, on purpose: it only uses keys you configure. It does not try to
extract or guess keys, for example from a device joining the network. Payloads that
are additionally encrypted at the APS layer with a link key stay encrypted (they are
counted in the network details).

### Wireshark

PCAPs use `LINKTYPE_IEEE802_15_4_TAP` (283) with FCS-type and channel TLVs. Wireshark
decodes 802.15.4 → Zigbee NWK → APS → ZCL. Zigbee NWK traffic is encrypted with the
network key. Add the key under *Preferences → Protocols → ZigBee → Security Keys* to
decrypt it. If you capture a device joining, the network key is sent encrypted with the
well-known default trust-center link key `ZigBeeAlliance09`, which Wireshark knows.

### Gain settings

The defaults (LNA 40 dB, VGA 30 dB) matter. With HackRF's usual 32/20 dB, the noise
floor after the channel filter sat at the int8 ADC quantisation floor (≈ −52 dBFS),
and about 3× fewer frames were received. Use the `--status` line: aim for a noise floor
around −42 dBFS and lower `--vga` if the clipped-sample percentage goes above ~0.1 %.

The HackRF RF amplifier (`--amp`) is a common failure point (it is easily damaged by
strong signals or ESD). If enabling it makes signals disappear instead of getting 14 dB
stronger, the amplifier is broken. Leave it off.

On a **B210** the default `--gain 70` came from an A/B test on a real network (gain
switched at random every 2.3 s for 5 minutes). Below about 60 dB the 12-bit ADC noise
dominates and fewer frames decode. Between 62 and 74 dB the results were similar. From
74 dB on, the strongest nearby devices started to clip. The noise floor then sits around
−47 dBFS. Connect the antenna to **RX2** (`--antenna TX/RX` for the other port). UHD prints
an `O` when the host does not keep up; the `dropped` figure of the status line counts
these overflows (as an estimate: one receive block each).

### Frequency correction (PPS)

The SDR's reference oscillator is a few ppm off, and every carrier offset (the `cfo`
column, and the per-device CFO in the map) includes that error: 1 ppm is 2.4 kHz at
2.4 GHz. Decoding does not need a correction (the receiver handles ±150 kHz), but with
one the `cfo` column shows each transmitter's own crystal error.

`--ppm X` applies a known error (+ = the oscillator runs fast) to every tune request, for
both radios. `--ppm pps` measures it on a USRP with a 1 PPS pulse on its time input
(`time_source=external`, then `gpsdo`, where some FPGA images for clones put the
on-board GPS), e.g. a B210 clone with a GPS module that only delivers the
pulse, not a disciplined 10 MHz (no GPSDO). The device clock comes from the same oscillator
as the LO. UHD latches it at every pulse, so the device seconds counted per real second
give the error. The first `--pps-seconds` (5 s) are measured before receiving starts,
then a background thread keeps a least-squares fit over the last 60 pulses (31 ns
master-clock ticks and the PPS jitter average out to ~0.01 ppm). When the oscillator
drifts, for example while the board warms up, the correction moves to the FPGA's digital
down-converter only. The RF PLL keeps its lock, so the stream is not interrupted.
Channel changes tune with the current value. The status line, the radio's description
and the map show the value in use, e.g. `PPS -0.894 ppm`. If the pulses stop, the last
value is kept (`PPS lost, holding`).

The GPS needs a fix (an antenna with a view of the sky) before most modules output the
pulse. Without one, `--ppm pps` stops with "no PPS pulse on the time input". Measured on
a B210 clone: −0.89 ppm. With the correction, the median CFO of all 17 devices on the
network moved by −2.15 kHz (0.89 ppm × 2405 MHz).

## How it works

```
SDR 8 Msps, LO = channel + 2 MHz           (the DC spike falls outside the channel)
  → mix by +2 MHz                          (periodic table: fs/4 → j^n)
  → 1.3 MHz low-pass FIR, decimate ×2 → 4 Msps (2 samples per chip)
  → frame detection (default "diff"):
       · half-sine chip matched filter z[n]
       · chip-differential product x[n] = z[n] · z*[n + 1 chip]
       · normalised correlation of x with the ideal SHR (6 preamble symbols + SFD),
         one overlap-add convolution; the phase of the peak is a coarse CFO estimate
  → coherent decoder (default), on the 8 Msps complex signal:
       · half-sine matched filter for every chip
       · SFD alignment check over ±2 symbols (periodic preamble side lobes)
       · from the known SHR chips: fine CFO (FFT over 4-chip blocks, ±200 kHz),
         carrier phase and fractional timing
       · 32-chip correlation with the 16 symbol patterns, coherent decisions with
         decision-directed phase tracking
       · clock drift: per-symbol non-coherent timing peak + weighted line fit anchored
         on the SHR
  → PHR (length) → PSDU → CRC-16 (ITU-T, a.k.a. CRC-16/KERMIT)
```

Background: O-QPSK with half-sine pulses is mathematically MSK. During chip interval
*n* the instantaneous frequency has the sign `(-1)^(n+1)·a[n]·a[n-1]` (`a = ±1`), which
depends only on two neighbouring chips.

- The **`disc` variants** use this through an FM discriminator `arg(y[n]·y*[n-1])`. It
  needs no carrier phase, and a carrier offset becomes a DC term. The `disc` decoder
  correlates 31 chips, because the first chip of a symbol depends on the previous
  symbol. At low SNR, however, `arg()` amplifies noise (the FM threshold effect).
- The **chip-differential product** `z[n]·z*[n+1]` carries the same neighbouring-chip
  information without `arg()`. It keeps the amplitude, so it has no threshold effect.
  It is also complex: a carrier offset only rotates it by a constant angle (27° at
  150 kHz) instead of adding a DC term. It can therefore be summed coherently over the
  whole SHR, and the magnitude of the correlation does not depend on the offset. This
  detector is ~3.2 dB more sensitive than the discriminator-based one, and cheaper.
- The **coherent decoder** gains another ~4.4 dB over the discriminator decoder.

Pitfalls worth knowing about, all handled:

- The preamble is periodic, so the SHR correlation has strong side lobes at whole-symbol
  shifts (≈ 6/8 of the peak with 6 preamble symbols in the template), and weaker ones up
  to 8 symbols early. After the first threshold crossing, the true peak is searched over
  a full SHR length (10 symbols).
- At low SNR, noise can lift a side lobe above the true peak. The coherent decoder
  therefore checks ±2 symbol shifts and keeps the one where the SFD matches coherently.
- A detection that ends with a bad FCS must not "consume" the span of its supposed
  frame. False detections decode a garbage length field, and skipping that span could
  hide a real frame.

## Results

Synthetic benchmark (`zbdemod selftest`, 100 random frames of 5–127 bytes per point,
CFO 80 kHz, clock offset 60 ppm). Values are the share of frames decoded with a valid FCS:

| SNR (2 MHz) | −5 dB | −4 dB | −3 dB | −2 dB | −1 dB | 0 dB | 1 dB | 2 dB | 3 dB | 4 dB | 5 dB | 7 dB |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `diff` + coherent (default) | 13 % | 53 % | 82 % | 99 % | 100 % | 100 % | 100 % | 100 % | 100 % | 100 % | 100 % | 100 % |
| `disc` + coherent | 0 % | 2 % | 1 % | 16 % | 42 % | 81 % | 97 % | 100 % | 100 % | 100 % | 100 % | 100 % |
| `disc` + `disc` | 0 % | 0 % | 0 % | 0 % | 0 % | 0 % | 0 % | 2 % | 13 % | 59 % | 92 % | 100 % |

The 50 % points are −4.1 dB, −0.8 dB and 3.8 dB.

Real world: a 20 s recording of a home Zigbee network (one coordinator and about a
dozen routers, including lights), decoded with each variant. "Transmitters seen" also
counts one device of a neighbouring network:

| detector + decoder, threshold | frames with valid FCS | bad FCS | detections | transmitters seen | speed |
|---|---|---|---|---|---|
| `disc` + `disc`, 0.45 | 80 | 4 | 85 | 8 | 2.0× |
| `disc` + coherent, 0.30 | 100 | 13 | 114 | 13 | 1.8× |
| `diff` + coherent, 0.22 (default) | 115 | 37 | 157 | 15 | 2.5× |
| `diff` + coherent, 0.20 | 115 | 279 | 419 | 15 | 2.2× |

- Every frame found by a weaker variant is also found by the stronger ones.
- The weakest frames decoded by the default receiver were only ~1.5 dB above the noise
  floor.
- Lowering the threshold below the default only added false detections on real
  interference. The FCS rejects them, but with hundreds of garbage frames per minute
  one would eventually pass the 16-bit CRC by chance.

## Project layout

| path | contents |
|---|---|
| `zbdemod/phy.py` | PHY constants, chip table, MSK patterns, reference modulator |
| `zbdemod/demod.py` | streaming demodulator: `diff`/`disc` detectors, coherent/`disc` decoders |
| `zbdemod/mac.py` | FCS, IEEE 802.15.4 MAC and Zigbee NWK/APS header parser |
| `zbdemod/zcrypto.py` | AES-128 / CCM\* and NWK decryption with configured keys, key file loading |
| `zbdemod/zdecode.py` | decrypted payloads: NWK commands, APS, ZDO, ZCL |
| `zbdemod/pcap.py` | PCAP writer (802.15.4 TAP), PCAP/PCAPNG reader |
| `zbdemod/netmap.py` | network model for the map: networks, devices, roles, links |
| `zbdemod/webmap.py`, `zbdemod/web/` | `map` command: HTTP server, capture loop, browser page |
| `zbdemod/extcap.py` | Wireshark extcap interface |
| `zbdemod/radio.py` | picks and opens the SDR (`--sdr`) |
| `zbdemod/hackrf.py` | `ctypes` binding to libhackrf (streaming RX, retuning) |
| `zbdemod/usrp.py` | `ctypes` binding to UHD's C API for USRP B200/B210 (streaming RX, retuning) |
| `zbdemod/sim.py` | channel simulator (CFO, phase, clock drift, AWGN, IF offset) |
| `zbdemod/cli.py` | `live`, `scan`, `record`, `file`, `map`, `selftest`, `extcap-install` commands |
| `examples/` | synthetic IQ recording (encrypted with the made-up `synthetic.key`), its decoded PCAP, the generator script, and a screenshot of the map |
| `tests/` | pytest suite |

## Tests

```sh
pytest
```

The tests need no hardware. They cover:

- the chip table against the standard and the MSK sign rule against the modulator;
- the CRC against the example from the standard;
- all three receiver variants at ±150 kHz CFO and ±100 ppm clock drift, and the
  accuracy of the CFO estimate;
- the sensitivity advantage of the coherent decoder and of the `diff` detector;
- SFD alignment when a detection is forced 1–2 symbols off;
- an ACK 192 µs after a data frame;
- no false frames on pure noise;
- the PPS frequency estimate (tick quantisation, jitter, missed pulses, glitches), the
  direction of the ppm correction, the DSP-only drift trim, and SDR/option selection;
- the PCAP layout, PCAP/PCAPNG reading, PCAP streaming to stdout and the extcap interface;
- the network map: ACK matching, roles, parent links, broadcast-relay links and hop counts,
  source routes, merging a device's IEEE and short-address records, device names, and
  the web server (API, Host check, tuning);
- decryption: AES and CCM against FIPS-197 / RFC 3610 vectors, wrong and reversed keys,
  key file formats, NWK command / ZDO / ZCL parsing, and Link Status, neighbour tables,
  Device Announce and Basic attributes in the map.

## Limitations and ideas

- 2.4 GHz O-QPSK PHY only (channels 11–26). No sub-GHz PHYs, no 802.15.4g/e features
  beyond header parsing.
- Decryption covers the NWK layer with configured network keys only. APS-layer
  encryption with link keys is not decrypted, and keys are never extracted from traffic.
- At −4 dB the detector already finds nearly every frame, but only about half decode,
  so the decoder is the limit again. Coherent reception could in theory go ~3 dB lower.
  Candidates: forward-backward phase smoothing and a decision-directed CFO estimate over
  the whole frame.
- Several channels at once: at 20 Msps the HackRF covers four Zigbee channels (a B210
  up to 56 MHz, i.e. all 16), which a polyphase channelizer could split.

## License

[MIT](LICENSE)
