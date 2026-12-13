# RPINOW Coexistence & Systemd Deployment Notes

## NetworkManager / `wpa_supplicant` Coexistence

RPINOW operates over `nl80211` `P2P_DEVICE` (`p2p-dev-wlan0`) using stock Broadcom radio firmware. Behavior differs by Wi-Fi chipset and firmware:

### Raspberry Pi 3A+ (BCM43455, firmware `7.45.265`)
- **Do NOT stop `wpa_supplicant` or NetworkManager.**
- When `wpa_supplicant` is running, `CMD_START_P2P_DEVICE` returns `-EBUSY`; `rpiNow` detects this and reuses the existing `p2p-dev-wlan0` interface without interrupting Wi-Fi STA or SSH.
- Bidirectional ESP-NOW v1 (`ch 1`, plaintext) works alongside `wpa_supplicant` whether `wlan0` is associated on 5 GHz (e.g. ch 36) or 2.4 GHz (ch 1) with the required kernel gate modules installed.
- Optional: install `tools/99-rpinow-unmanaged.conf` to `/etc/NetworkManager/conf.d/` and reload NetworkManager so NM does not probe `p2p-dev-*` as a `wifi-p2p` device.

### Raspberry Pi Zero 2 W (BCM43430/2, firmware `9.88.4.77`) Caveat
- **TX works** with `wpa_supplicant` running (5x `NO_ACK` duplicates observed on the ESP side due to `P2P_AF_TX_MAX_RETRY = 5`).
- **RX drops to zero** when `wpa_supplicant` is running: firmware `9.88.4.77` suppresses `BRCMF_E_ACTION_FRAME_RX` (event `75`) before it reaches the host driver (`brcmfmac`), whereas `43455` (`7.45.265`) forwards channel 1 action frames on `bsscfgidx=0`.
- On `43430/2`, RX works when `wpa_supplicant` is stopped (operate over serial console or Ethernet/USB gadget).

## RX Deduplication Default

- `dedupe_window` defaults to **`1.0` second** (enabled by default).
- **Justification:** On `brcmfmac`, unacknowledged action frames trigger `P2P_AF_TX_MAX_RETRY = 5`, producing 5x duplicate frames on the receiver within a short burst (~0.2–1.0 s). A 1.0 s `(src_mac, payload_hash)` window suppresses retry bursts out-of-the-box without requiring any ESP-side protocol changes, while leaving periodic telemetry (e.g. 5 s intervals) or varying payloads unaffected. Set `dedupe_window: 0` (or `--dedupe-window 0`) to disable deduplication when raw duplicate frames are needed.

## Systemd Service (`tools/rpinow.service`)

- Uses `Restart=on-failure` with `RestartSec=5` and `After=network-online.target NetworkManager.service wpa_supplicant.service`.
- Sends structured logs (`text` or `json` via `log_format`) to `journald` (`journalctl -u rpinow -f`), including periodic `stats` lines (`tx`, `rx`, `dupes`, `peers`, `uptime_s`, `last_rssi_dbm`).
