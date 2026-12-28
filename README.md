# D-Link-PLC-Utility-MacOS

Native macOS CLI and SwiftUI GUI utility for **D-Link DHP-701AV** (and compatible Broadcom/Gigle HomePlug AV2) PowerLine adapters.

Built from a clean-room protocol analysis of D-Link's Windows utility (`DHP-701AV_REVA_PLC-UTILITY-LITE_1.01_WIN.EXE` / `l2command.exe`). Zero third-party dependencies: uses macOS's built-in kernel **BPF (`/dev/bpf*`)** for raw Layer-2 Ethernet frames and **CommonCrypto** for HomePlug AV PBKDF1-SHA256 key derivation.

> **Disclaimer:** This is an unofficial community tool. It is not affiliated with or endorsed by D-Link or Broadcom, and does not include any vendor binaries, DLLs, or firmware images.

## Features

- **Discover adapters** on any local Ethernet interface (`scan`)
- **Device info** (`info`): chip ID, hardware/firmware/ROM versions, build string, ParamConfig versions, JEDEC SPI flash model, uptime, HomePlug version, max bitrate, and all uCode entries
- **Network info** (`nw-info`): AVLN membership, NID, SNID, TEI, CCo/BCCo MACs, role, access type, and status
- **Link rates / PHY stats** (`stats`): per-peer Tx/Rx PHY speeds, HPAV version, and MIMO/SISO mode
- **Simple Connect / UKE pairing** (`simple-connect start|randomize|status`)
- **Change network encryption key** (`set-key`) using HomePlug AV PBKDF1-SHA256 (`--secure` or `--simple`)
- **Restart adapter** (`restart`) and **Factory Reset** (`factory-reset --yes`)
- **Offline helpers**: `list-ifaces`, `derive-key`, and `selftest`
- **Native SwiftUI macOS app** (`D-Link PLC Utility.app`) bundling `dlink-plc`

> **Safety note:** Firmware flashing (`APFW_UPGRADE` / `0xA050`) is intentionally omitted to avoid risking bricked adapters.

## Requirements

- macOS 13.0 or later (Apple Silicon or Intel)
- Xcode Command Line Tools (`xcode-select --install`)

## Build & Test

```bash
make
make test
```

Build outputs:
- `build/dlink-plc` — standalone CLI binary
- `build/D-Link PLC Utility.app` — native SwiftUI app with `dlink-plc` bundled inside

To launch the GUI:

```bash
open "build/D-Link PLC Utility.app"
```

## CLI Usage

```bash
# Offline commands (no privileges required)
./build/dlink-plc list-ifaces
./build/dlink-plc derive-key "MyPowerlinePassphrase"
./build/dlink-plc selftest

# Live Layer-2 Ethernet commands (require sudo or /dev/bpf* read/write access)
sudo ./build/dlink-plc scan -i en0 -t 2
sudo ./build/dlink-plc info -i en0 -m aa:bb:cc:dd:ee:ff
sudo ./build/dlink-plc info -i en0 -m aa:bb:cc:dd:ee:ff --raw
sudo ./build/dlink-plc nw-info -i en0 -m aa:bb:cc:dd:ee:ff
sudo ./build/dlink-plc stats -i en0 -m aa:bb:cc:dd:ee:ff
sudo ./build/dlink-plc simple-connect -i en0 -m aa:bb:cc:dd:ee:ff start
sudo ./build/dlink-plc set-key -i en0 -m aa:bb:cc:dd:ee:ff "MyNewPassword"
sudo ./build/dlink-plc restart -i en0 -m aa:bb:cc:dd:ee:ff
sudo ./build/dlink-plc factory-reset -i en0 -m aa:bb:cc:dd:ee:ff --yes
```

Pass `--json` to `list-ifaces`, `scan`, or `info` for machine-readable output.

## Permissions (`/dev/bpf*`)

Sending and receiving raw Layer-2 Ethernet frames on macOS uses `/dev/bpf*`:
- **CLI**: prefix live commands with `sudo`, or grant your user read/write access to `/dev/bpf*` (e.g., via Wireshark's `ChmodBPF` LaunchDaemon).
- **GUI app**: runs directly if `/dev/bpf0` is writable; otherwise prompts for macOS administrator privileges via `osascript`.

`dlink-plc` sets `BIOCSHDRCMPLT = 0` so the kernel populates the interface's real source MAC address even when unprivileged `getifaddrs` redacts it to `02:00:00:00:00:00`.

## Protocol Summary

Broadcom/Gigle HomePlug AV2 **APL2C** frames use EtherType `0x8912` with a 9-byte header following the 14-byte Ethernet header:

| Offset | Size | Field | Value |
| ------ | ---- | ----- | ----- |
| `0x0E` | 1 B | `MMV` | `0x01` (discovery), `0x02` (APL2C commands) |
| `0x0F` | 2 B | `MMTYPE` | Little-endian message type |
| `0x11` | 2 B | `FMI` | `0x0000` (unfragmented) |
| `0x13` | 3 B | `OUI` | `00:1F:84` (Gigle/Broadcom) |
| `0x16` | 1 B | `seq_id` | `TL2Layer` 1-byte transaction ID |
| `0x17` | var | `body` | Message payload |

| Request | Confirm | Name | Description |
| ------- | ------- | ---- | ----------- |
| `0xA070` | `0xA071` | `GIGLE_DISCOVER` | Broadcast with `seq_id=0x01` + 16-byte signature (`a397a25553bef1fcf9796b521413e9e2`) |
| `0xA04C` | `0xA04D` | `APSTA_INFO` | Chip, HW/FW/ROM, ParamConfig, uCodes (5 B each), uptime, build info, JEDEC flash ID, HPAV version, max bitrate |
| `0xA028` | `0xA029` | `APCM_NW_INFO` | AVLN networks, NID, SNID, TEI, CCo/BCCo MACs, role, status |
| `0xA02C` | `0xA02D` | `APCM_NW_STATS` | Per-peer Tx/Rx PHY rates, HPAV version, MIMO/SISO mode |
| `0xA08C` | `0xA08D` | `APCM_UKE_CMD` | Simple Connect (`0` = start, `1` = randomize, `2` = status) |
| `0xA018` | `0xA019` | `APCM_SET_KEY` | 16-byte NMK + `0x00` (default NID) + security level |
| `0xA020` | `0xA021` | `APCM_STA_RESTART` | Restart adapter |
| `0xA054` | `0xA055` | `APFW_FACTORY_RESET` | Factory reset (`0x01`) |
| — | `0xA069` | `APL2C_ERROR_CNF` | Error response |

**Key derivation (HomePlug AV PBKDF1-SHA256, 1000 iterations):**
- NMK salt: `08 85 6d af 7c f5 81 86` (16-byte output)
- DAK salt: `08 85 6d af 7c f5 81 85` (16-byte output)
- NID: 5 iterations over NMK with empty salt (7-byte output, upper nibble of byte 6 set to security level)

## License

[MIT](LICENSE)
