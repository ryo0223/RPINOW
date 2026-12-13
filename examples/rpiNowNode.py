#!/usr/bin/env python3
"""RPINOW sample: Pi-side ESP-NOW node using the rpinow library.

Broadcasts "hello from pi N" (or unicast with --dst) every 5 seconds
and prints received frames from ESP nodes with optional peer names and RSSI.

Usage (runs alongside NetworkManager/wpa_supplicant by default):
  sudo PYTHONPATH=../src python3 rpiNowNode.py
  sudo PYTHONPATH=../src python3 rpiNowNode.py --espnow-version 1 --channel 1
  sudo PYTHONPATH=../src python3 rpiNowNode.py --config /etc/rpinow/rpinow.json
  sudo PYTHONPATH=../src python3 rpiNowNode.py --peer c6=AA:BB:CC:DD:EE:FF --dst c6
"""

import argparse
import os
import signal
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__),
                                "..", "src"))
from rpiNow import (
    BROADCAST,
    DEFAULT_CONFIG,
    configureLogging,
    dispMac,
    loadConfig,
    nodeLabel,
    rpiNow,
)


def _parse_peer_arg(item):
    if "=" not in item:
        raise ValueError("peer must be NAME=MAC, got %r" % (item,))
    name, mac = item.split("=", 1)
    return name.strip(), mac.strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=None,
                    help="path to JSON/TOML config file")
    ap.add_argument("--iface", default=None)
    ap.add_argument("--channel", type=int, default=None,
                    help="2.4 GHz channel 1..14 (default: follow iface AP)")
    ap.add_argument("--psk", default=None,
                    help="opt-in AES-128-GCM PSK (32 hex chars or passphrase)")
    ap.add_argument("--interval", type=float, default=None)
    ap.add_argument("--espnow-version", type=int, default=None,
                    choices=[1, 2])
    ap.add_argument("--peer", action="append", default=[],
                    help="register named peer NAME=MAC (repeatable)")
    ap.add_argument("--dst", default=None,
                    help="unicast destination peer name or MAC (default: broadcast)")
    ap.add_argument("--dedupe-window", type=float, default=None,
                    help="RX duplicate suppression window in seconds (0 disables, default 1.0)")
    ap.add_argument("--stats-interval", type=float, default=None,
                    help="periodic stats log interval in seconds (0 disables, default 60.0)")
    ap.add_argument("--log-level", default=None,
                    choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    ap.add_argument("--log-format", default=None,
                    choices=["text", "json"])
    ap.add_argument("--unmask", action="store_true", default=None,
                    help="show full MAC addresses instead of masking")
    args = ap.parse_args()

    cfg = loadConfig(args.config) if args.config else dict(DEFAULT_CONFIG)
    if args.iface is not None:
        cfg["iface"] = args.iface
    if args.channel is not None:
        cfg["channel"] = args.channel
    if args.psk is not None:
        cfg["psk"] = args.psk
    if args.interval is not None:
        cfg["interval"] = args.interval
    if args.espnow_version is not None:
        cfg["version"] = args.espnow_version
    if args.dedupe_window is not None:
        cfg["dedupe_window"] = args.dedupe_window
    if args.stats_interval is not None:
        cfg["stats_interval"] = args.stats_interval
    if args.log_level is not None:
        cfg["log_level"] = args.log_level
    if args.log_format is not None:
        cfg["log_format"] = args.log_format
    if args.unmask is True:
        cfg["unmask"] = True

    peers = dict(cfg["peers"])
    for item in args.peer:
        name, mac = _parse_peer_arg(item)
        peers[name] = mac

    if os.geteuid() != 0:
        print("run with sudo", file=sys.stderr)
        return 1

    configureLogging(level=cfg["log_level"], log_format=cfg["log_format"])
    mask = not cfg["unmask"]
    running = True

    def _stop(signum, frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, _stop)

    dst = args.dst if args.dst is not None else BROADCAST

    with rpiNow(iface=cfg["iface"],
                version=cfg["version"],
                channel=cfg["channel"],
                psk=cfg["psk"],
                verbose=True,
                peers=peers,
                dedupe_window=cfg["dedupe_window"],
                stats_interval=cfg["stats_interval"]) as node:
        print("using P2P device %s, MAC %s, ch %d (%d MHz)%s"
              % (node.name, dispMac(node.mac, "Pi", mask),
                 node.channel, node.freq,
                 " [encrypted]" if cfg["psk"] else ""))
        counter = 0
        next_tx = time.monotonic() + 1.0
        try:
            while running:
                now = time.monotonic()
                if now >= next_tx:
                    msg = ("hello from pi %d" % counter).encode()
                    node.send(msg, dst=dst)
                    dst_label = args.dst if args.dst is not None else "broadcast"
                    print("TX %s: hello from pi %d" % (dst_label, counter))
                    counter += 1
                    next_tx = now + cfg["interval"]
                wait = min(0.3, max(0.0, next_tx - time.monotonic()))
                for src, payload, meta in node.poll_rx(wait):
                    text = payload.decode("utf-8", "replace")
                    label = meta["peer"] or nodeLabel(text)
                    rssi_s = (" rssi=%ddBm" % meta["rssi"]
                              if meta["rssi"] is not None else "")
                    print("RX from %s%s: %s"
                          % (dispMac(src, label, mask), rssi_s, text))
        except KeyboardInterrupt:
            pass
    print("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
