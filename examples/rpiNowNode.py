#!/usr/bin/env python3
"""RPINOW sample: Pi-side ESP-NOW node using the rpinow library.

Broadcasts "hello from pi N" every 5 seconds and prints
received unicast hellos from ESP nodes.

Usage (runs alongside NetworkManager/wpa_supplicant by default,
following wlan0's 2.4 GHz AP channel):
  sudo PYTHONPATH=../src python3 rpiNowNode.py
  sudo PYTHONPATH=../src python3 rpiNowNode.py --channel 6 --psk my-secret-psk
  sudo PYTHONPATH=../src python3 rpiNowNode.py --espnow-version 1
"""

import argparse
import os
import signal
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__),
                                "..", "src"))
from rpiNow import rpiNow, dispMac, nodeLabel


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default="wlan0")
    ap.add_argument("--channel", type=int, default=None,
                    help="2.4 GHz channel 1..14 (default: follow iface AP)")
    ap.add_argument("--psk", default=None,
                    help="opt-in AES-128-GCM PSK (32 hex chars or passphrase)")
    ap.add_argument("--interval", type=float, default=5.0)
    ap.add_argument("--espnow-version", type=int, default=2,
                    choices=[1, 2])
    ap.add_argument("--unmask", action="store_true",
                    help="show full MAC addresses instead of masking")
    args = ap.parse_args()
    if os.geteuid() != 0:
        print("run with sudo", file=sys.stderr)
        return 1
    mask = not args.unmask
    running = True

    def _stop(signum, frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, _stop)

    with rpiNow(iface=args.iface,
                version=args.espnow_version,
                channel=args.channel,
                psk=args.psk,
                verbose=True) as node:
        print("using P2P device %s, MAC %s, ch %d (%d MHz)%s"
              % (node.name, dispMac(node.mac, "Pi", mask),
                 node.channel, node.freq,
                 " [encrypted]" if args.psk else ""))
        counter = 0
        next_tx = time.monotonic() + 1.0
        try:
            while running:
                now = time.monotonic()
                if now >= next_tx:
                    node.send(("hello from pi %d"
                               % counter).encode())
                    print("TX broadcast: hello from pi %d"
                          % counter)
                    counter += 1
                    next_tx = now + args.interval
                for src, payload in node.poll(0.3):
                    text = payload.decode("utf-8", "replace")
                    print("RX from %s: %s"
                          % (dispMac(src, nodeLabel(text),
                                      mask), text))
        except KeyboardInterrupt:
            pass
    print("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
