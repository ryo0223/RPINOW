#!/usr/bin/env python3
"""RPINOW library: ESP-NOW on the Raspberry Pi Zero W onboard
Wi-Fi (BCM43438) with STOCK radio firmware.

No monitor mode, no patched firmware. Transmission uses the
driver's normal Wi-Fi Direct (P2P) action-frame path through
nl80211, from pure Python (standard library only).

Hardware result 2026-12-10: broadcast TX works, broadcast RX
does not reach the host (the stock firmware only reports
action frames addressed to this device), unicast RX works.
So ESP nodes send the Pi a unicast copy as well, using the
source MAC address in the hello frame header.

ESP-NOW v2 (default): up to 1470 bytes per packet.
--espnow-version 1 form is available via version=1.

Usage as a library:

    from rpiNow import rpiNow, BROADCAST

    with rpiNow() as node:          # needs root (sudo)
        node.send(b"hello")
        for src_mac, payload in node.poll(1.0):
            print(src_mac.hex(), payload)

Self-test (no hardware, no root):

    python3 rpiNow.py --selftest
"""


import argparse
import errno
import hashlib
import os
import select
import socket
import struct
import sys
import time

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _CryptoAESGCM
except ImportError:
    _CryptoAESGCM = None

# --- ESP-NOW constants (same as espnow_pi.py) ---
ESP_NOW_OUI = b"\x18\xfe\x34"
CATEGORY_VENDOR_SPECIFIC = 0x7F
ELEMENT_ID_VENDOR = 0xDD
ESP_NOW_TYPE = 0x04
ESP_NOW_RESVER = 0x01
MAX_PAYLOAD_V1 = 250
MAX_PAYLOAD_V2 = 1470
MAX_PAYLOAD = MAX_PAYLOAD_V2
ELEMENT_MAX_BODY = 250
MAX_ELEMENTS = 6
BROADCAST = b"\xff" * 6
MAC_HDR_LEN = 24
PAYLOAD_OFFSET = MAC_HDR_LEN + 15


def macStr(mac):
    return ":".join("%02X" % b for b in mac)


def nodeLabel(text):
    parts = text.split()
    if len(parts) >= 3 and parts[0] == "hello" and parts[1] == "from":
        name = parts[2]
        return {"ESP32-S3": "S3", "ESP32-C3": "C3",
                "ESP32": "ESP32", "ESP": "ESP", "pi": "Pi"}.get(name, name)
    return None


def dispMac(mac, label=None, mask=False):
    if not mask:
        return macStr(mac)
    s = macStr(mac[:3]) + ":XX:XX:XX"
    if label:
        s += "(%s)" % label
    return s


def buildActionFrame(src_mac, dst_mac, payload, seq=0,
                       random_values=None, version=2):
    if version not in (1, 2):
        raise ValueError("ESP-NOW version must be 1 or 2")
    max_len = MAX_PAYLOAD_V1 if version == 1 else MAX_PAYLOAD_V2
    if len(payload) > max_len:
        raise ValueError("payload too long: %d > %d"
                         % (len(payload), max_len))
    if random_values is None:
        random_values = os.urandom(4)
    # both v1 and v2 transmit as Action (subtype 13); ESP-IDF v2 uses 0xD0
    frame_control = bytes([0xD0, 0x00])
    duration = b"\x00\x00"
    seq_ctrl = struct.pack("<H", (seq & 0xFFF) << 4)
    header = frame_control + duration + dst_mac + src_mac + BROADCAST + seq_ctrl
    # v2: payload split into elements of at most 250 bytes; the
    # version byte carries the "more data" flag (bit 4) on every
    # element except the last. v1: a single element, byte 0x01.
    chunks = [payload[i:i + ELEMENT_MAX_BODY]
              for i in range(0, len(payload), ELEMENT_MAX_BODY)] \
        or [b""]
    elements = b""
    for i, chunk in enumerate(chunks):
        if version == 1:
            ver_byte = 0x01
        else:
            ver_byte = 0x02 | (0x10 if i + 1 < len(chunks) else 0x00)
        elements += (
            bytes([ELEMENT_ID_VENDOR, 5 + len(chunk)])
            + ESP_NOW_OUI
            + bytes([ESP_NOW_TYPE, ver_byte])
            + chunk
        )
    body = (
        bytes([CATEGORY_VENDOR_SPECIFIC])
        + ESP_NOW_OUI
        + random_values
        + elements
    )
    return header + body


def parseActionFrame(frame):
    if len(frame) < PAYLOAD_OFFSET:
        return None
    if (frame[0] >> 2) & 0x03 != 0 or (frame[0] >> 4) not in (0x0D, 0x0E):
        return None
    dst = frame[4:10]
    src = frame[10:16]
    body = frame[MAC_HDR_LEN:]
    if body[0] != CATEGORY_VENDOR_SPECIFIC:
        return None
    if body[1:4] != ESP_NOW_OUI:
        return None
    # Walk the vendor elements from body offset 8, concatenating
    # their bodies. Stops at the element whose "more data" bit
    # (bit 4 of the version byte) is clear; a v1 frame has one.
    payload = b""
    off = 8
    while True:
        if len(body) < off + 7:
            return None
        if body[off] != ELEMENT_ID_VENDOR:
            return None
        element_len = body[off + 1]
        if element_len < 5 or len(body) < off + 2 + element_len:
            return None
        if body[off + 2:off + 5] != ESP_NOW_OUI:
            return None
        if body[off + 5] != ESP_NOW_TYPE:
            return None
        ver_byte = body[off + 6]
        if ver_byte & 0x0F not in (1, 2):
            return None
        payload += body[off + 7:off + 2 + element_len]
        if not (ver_byte & 0x10):
            break
        off += 2 + element_len
    return {"src": src, "dst": dst, "payload": payload}


# --- generic netlink (nl80211) minimal client ---
NETLINK_GENERIC = 16
GENL_ID_CTRL = 16
NLM_F_REQUEST = 0x01
NLM_F_ACK = 0x04
NLMSG_ERROR = 2
NLMSG_DONE = 3
SOL_NETLINK = 270
NETLINK_ADD_MEMBERSHIP = 1

CTRL_CMD_GETFAMILY = 3
CTRL_ATTR_FAMILY_ID = 1
CTRL_ATTR_FAMILY_NAME = 2
CTRL_ATTR_MCAST_GROUPS = 7
CTRL_ATTR_MCAST_GRP_NAME = 1
CTRL_ATTR_MCAST_GRP_ID = 2

# nl80211 commands (include/uapi/linux/nl80211.h, kernel 6.18)
CMD_GET_INTERFACE = 5
CMD_NEW_INTERFACE = 7
CMD_DEL_INTERFACE = 8
CMD_REMAIN_ON_CHANNEL = 55
CMD_CANCEL_REMAIN_ON_CHANNEL = 56
# the ready event is reported as CMD_REMAIN_ON_CHANNEL itself
CMD_READY_ON_CHANNEL = 55
CMD_REGISTER_FRAME = 58
CMD_FRAME = 59
CMD_FRAME_TX_STATUS = 60
CMD_START_P2P_DEVICE = 89
CMD_STOP_P2P_DEVICE = 90

# nl80211 attributes
ATTR_WIPHY = 1
ATTR_IFINDEX = 3
ATTR_IFNAME = 4
ATTR_IFTYPE = 5
ATTR_MAC = 6
ATTR_WIPHY_FREQ = 38
ATTR_FRAME = 51
ATTR_DURATION = 87
ATTR_COOKIE = 88
ATTR_FRAME_MATCH = 91
ATTR_ACK = 92
ATTR_FRAME_TYPE = 101
ATTR_OFFCHANNEL_TX_OK = 108
ATTR_WDEV = 153

IFTYPE_P2P_DEVICE = 10
FREQ_CH1 = 2412
ACTION_FRAME_TYPE = 0x00D0  # mgmt, subtype 13

# --- Channel / frequency helpers (2.4 GHz + 5 GHz diagnostics) ---

def channelToFreq(channel):
    """Convert 2.4 GHz Wi-Fi channel (1..14) to center frequency in MHz."""
    ch = int(channel)
    if 1 <= ch <= 13:
        return 2407 + 5 * ch
    if ch == 14:
        return 2484
    raise ValueError("2.4 GHz channel must be 1..14, got %r" % (channel,))


def freqToChannel(freq):
    """Convert center frequency in MHz to Wi-Fi channel, or None."""
    if 2412 <= freq <= 2472 and (freq - 2407) % 5 == 0:
        return (freq - 2407) // 5
    if freq == 2484:
        return 14
    if 5005 <= freq <= 5895 and (freq - 5000) % 5 == 0:
        return (freq - 5000) // 5
    return None


def is24GhzFreq(freq):
    return 2412 <= freq <= 2484


# --- Pure-Python AES-128-GCM (stdlib fallback) & application-layer crypto ---
# Note: NOT wire-compatible with Espressif PMK/LMK CCMP encryption (which
# requires hardware/firmware key tables unavailable on stock BCM43438 and
# does not encrypt broadcast frames). This provides opt-in AES-128-GCM
# confidentiality, integrity, and replay protection at the payload layer.

_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_AES_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _aes128_expand_key(key):
    w = [list(key[4 * i:4 * i + 4]) for i in range(4)]
    for i in range(4, 44):
        temp = list(w[i - 1])
        if i % 4 == 0:
            temp = [_AES_SBOX[temp[1]] ^ _AES_RCON[i // 4 - 1],
                    _AES_SBOX[temp[2]], _AES_SBOX[temp[3]], _AES_SBOX[temp[0]]]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])
    return [bytes(b for col in w[4 * r:4 * r + 4] for b in col) for r in range(11)]


def _aes128_encrypt_block(rk, block):
    s = list(block)
    for i in range(16):
        s[i] ^= rk[0][i]
    for r in range(1, 11):
        s = [_AES_SBOX[b] for b in s]
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if r < 10:
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                s[c] ^= t ^ _xtime(a0 ^ a1)
                s[c + 1] ^= t ^ _xtime(a1 ^ a2)
                s[c + 2] ^= t ^ _xtime(a2 ^ a3)
                s[c + 3] ^= t ^ _xtime(a3 ^ a0)
        k = rk[r]
        for i in range(16):
            s[i] ^= k[i]
    return bytes(s)


def _gf128_mul(x, y):
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        lsb = v & 1
        v >>= 1
        if lsb:
            v ^= 0xE1000000000000000000000000000000
    return z


def _ghash(h_int, aad, ct):
    y = 0
    for buf in (aad, ct):
        for i in range(0, len(buf), 16):
            blk = buf[i:i + 16]
            if len(blk) < 16:
                blk = blk + b"\x00" * (16 - len(blk))
            y = _gf128_mul(y ^ int.from_bytes(blk, "big"), h_int)
    len_blk = struct.pack(">QQ", len(aad) * 8, len(ct) * 8)
    y = _gf128_mul(y ^ int.from_bytes(len_blk, "big"), h_int)
    return y.to_bytes(16, "big")


def _gctr(rk, icb, data):
    out = bytearray()
    prefix = icb[:12]
    c32 = int.from_bytes(icb[12:], "big")
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        cb = prefix + struct.pack(">I", c32 & 0xFFFFFFFF)
        ks = _aes128_encrypt_block(rk, cb)
        out.extend(a ^ b for a, b in zip(blk, ks))
        c32 += 1
    return bytes(out)


def _pure_aes128_gcm_encrypt(key, nonce, plaintext, aad):
    rk = _aes128_expand_key(key)
    h_int = int.from_bytes(_aes128_encrypt_block(rk, b"\x00" * 16), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    s0 = _aes128_encrypt_block(rk, j0)
    icb = nonce + b"\x00\x00\x00\x02"
    ct = _gctr(rk, icb, plaintext)
    gh = _ghash(h_int, aad, ct)
    tag = bytes(a ^ b for a, b in zip(s0, gh))
    return ct + tag


def _pure_aes128_gcm_decrypt(key, nonce, ct_and_tag, aad):
    if len(ct_and_tag) < 16:
        return None
    ct, tag = ct_and_tag[:-16], ct_and_tag[-16:]
    rk = _aes128_expand_key(key)
    h_int = int.from_bytes(_aes128_encrypt_block(rk, b"\x00" * 16), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    s0 = _aes128_encrypt_block(rk, j0)
    gh = _ghash(h_int, aad, ct)
    expected = bytes(a ^ b for a, b in zip(s0, gh))
    diff = 0
    for a, b in zip(tag, expected):
        diff |= a ^ b
    if diff != 0:
        return None
    icb = nonce + b"\x00\x00\x00\x02"
    return _gctr(rk, icb, ct)


CRYPTO_MAGIC = 0xE1
CRYPTO_VERSION = 0x01
CRYPTO_HDR_LEN = 10  # magic(1) + ver(1) + boot_id(4) + counter(4)
CRYPTO_TAG_LEN = 16
CRYPTO_OVERHEAD = CRYPTO_HDR_LEN + CRYPTO_TAG_LEN  # 26 bytes


def parsePsk(psk):
    """Normalize a PSK (16-byte bytes, 32-hex-char string, or passphrase)
    into a 16-byte AES-128 key."""
    if isinstance(psk, (bytes, bytearray)):
        if len(psk) != 16:
            raise ValueError("PSK bytes must be 16 bytes, got %d" % len(psk))
        return bytes(psk)
    if isinstance(psk, str):
        s = psk.strip()
        if s.startswith("hex:"):
            s = s[4:]
            raw = bytes.fromhex(s)
            if len(raw) != 16:
                raise ValueError("hex PSK must decode to 16 bytes")
            return raw
        if len(s) == 32 and all(c in "0123456789abcdefABCDEF" for c in s):
            return bytes.fromhex(s)
        if not s:
            raise ValueError("PSK passphrase cannot be empty")
        return hashlib.sha256(s.encode("utf-8")).digest()[:16]
    raise TypeError("PSK must be bytes or str")


class AppCrypto:
    """Opt-in application-layer AES-128-GCM envelope with replay window."""

    def __init__(self, psk, boot_id=None):
        self.key = parsePsk(psk)
        self.boot_id = (struct.unpack(">I", os.urandom(4))[0]
                        if boot_id is None else (boot_id & 0xFFFFFFFF))
        self.counter = 0
        self._replay = {}  # src_mac -> (boot_id, max_ctr, bitmap64)
        self._aead = _CryptoAESGCM(self.key) if _CryptoAESGCM else None

    def seal(self, src_mac, plaintext):
        self.counter = (self.counter + 1) & 0xFFFFFFFF
        if self.counter == 0:
            self.boot_id = struct.unpack(">I", os.urandom(4))[0]
            self.counter = 1
        hdr = struct.pack(">BBII", CRYPTO_MAGIC, CRYPTO_VERSION,
                          self.boot_id, self.counter)
        nonce = src_mac[2:6] + struct.pack(">II", self.boot_id, self.counter)
        aad = src_mac + hdr
        if self._aead is not None:
            ct_tag = self._aead.encrypt(nonce, plaintext, aad)
        else:
            ct_tag = _pure_aes128_gcm_encrypt(self.key, nonce, plaintext, aad)
        return hdr + ct_tag

    def open(self, src_mac, frame_payload):
        if len(frame_payload) < CRYPTO_OVERHEAD:
            return None
        magic, ver, boot_id, ctr = struct.unpack_from(">BBII", frame_payload, 0)
        if magic != CRYPTO_MAGIC or ver != CRYPTO_VERSION or ctr == 0:
            return None
        hdr = frame_payload[:CRYPTO_HDR_LEN]
        ct_tag = frame_payload[CRYPTO_HDR_LEN:]
        nonce = src_mac[2:6] + struct.pack(">II", boot_id, ctr)
        aad = src_mac + hdr
        if self._aead is not None:
            try:
                pt = self._aead.decrypt(nonce, ct_tag, aad)
            except Exception:
                return None
        else:
            pt = _pure_aes128_gcm_decrypt(self.key, nonce, ct_tag, aad)
            if pt is None:
                return None
        state = self._replay.get(src_mac)
        if state is None or state[0] != boot_id:
            self._replay[src_mac] = (boot_id, ctr, 1)
            return pt
        _, max_ctr, mask = state
        if ctr > max_ctr:
            shift = ctr - max_ctr
            mask = ((mask << shift) | 1) & ((1 << 64) - 1) if shift < 64 else 1
            self._replay[src_mac] = (boot_id, ctr, mask)
            return pt
        delta = max_ctr - ctr
        if delta >= 64 or (mask & (1 << delta)):
            return None
        mask |= (1 << delta)
        self._replay[src_mac] = (boot_id, max_ctr, mask)
        return pt


def attr(atype, payload):
    n = 4 + len(payload)
    pad = (4 - n % 4) % 4
    return struct.pack("<HH", n, atype) + payload + b"\x00" * pad


def attr_u32(atype, val):
    return attr(atype, struct.pack("<I", val))


def attr_u64(atype, val):
    return attr(atype, struct.pack("<Q", val))


def attr_u16(atype, val):
    return attr(atype, struct.pack("<H", val))


def attr_str(atype, s):
    return attr(atype, s.encode() + b"\x00")


def parse_attrs(buf, off=0):
    attrs = {}
    while off + 4 <= len(buf):
        n, t = struct.unpack_from("<HH", buf, off)
        if n < 4:
            break
        attrs.setdefault(t, []).append(buf[off + 4:off + n])
        off += (n + 3) & ~3
    return attrs


class Genl:
    def __init__(self):
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW,
                                  NETLINK_GENERIC)
        self.sock.bind((0, 0))
        self.seq = 0

    def dump(self, family, cmd, attrs=b"", timeout=3.0):
        """NLM_F_DUMP request; returns a list of (cmd, attrs)."""
        seq = self.send(family, cmd, attrs,
                        NLM_F_REQUEST | NLM_F_ACK | 0x0300)
        out = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for (mtype, mseq, mcmd, mattrs, err) in \
                    self.recv_all(deadline - time.monotonic()):
                if mtype == NLMSG_ERROR:
                    if err:
                        raise RuntimeError("dump cmd %d failed: %d"
                                           % (cmd, err))
                    continue
                if mtype == NLMSG_DONE:
                    return out
                if mcmd is not None:
                    out.append((mcmd, mattrs))
        return out

    def send(self, family, cmd, attrs=b"", flags=NLM_F_REQUEST):
        self.seq += 1
        genl = struct.pack("<BBH", cmd, 1, 0)
        msg = genl + attrs
        hdr = struct.pack("<IHHII", 16 + len(msg), family, flags,
                          self.seq, 0)
        self.sock.send(hdr + msg)
        return self.seq

    def recv_all(self, timeout=0.0):
        """Return list of (type, seq, cmd, attrs, err) tuples."""
        out = []
        r, _, _ = select.select([self.sock], [], [], timeout)
        if not r:
            return out
        data = self.sock.recv(65535)
        off = 0
        while off + 16 <= len(data):
            mlen, mtype, mflags, mseq, mpid = struct.unpack_from(
                "<IHHII", data, off)
            if mlen < 16:
                break
            payload = data[off + 16:off + mlen]
            if mtype == NLMSG_ERROR:
                err = struct.unpack_from("<i", payload, 0)[0]
                # the embedded copy of the original request header
                # carries its sequence number at payload+4+8
                eseq = mseq
                if len(payload) >= 16:
                    eseq = struct.unpack_from("<I", payload, 12)[0]
                out.append((mtype, eseq, None, {}, err))
            elif mtype == NLMSG_DONE:
                out.append((mtype, mseq, None, {}, 0))
            else:
                cmd = payload[0] if payload else None
                attrs = parse_attrs(payload, 4)
                out.append((mtype, mseq, cmd, attrs, 0))
            off += (mlen + 3) & ~3
        return out

    def request(self, family, cmd, attrs=b"", timeout=3.0,
                expect_response=True):
        """Send a request, wait for its response or error. Some
        commands have no response message and finish with the
        bare ACK; pass expect_response=False for those."""
        seq = self.send(family, cmd, attrs,
                        NLM_F_REQUEST | NLM_F_ACK)
        deadline = time.monotonic() + timeout
        events = []
        acked = False
        while time.monotonic() < deadline:
            for (mtype, mseq, mcmd, mattrs, err) in self.recv_all(
                    max(0.0, deadline - time.monotonic())):
                if mtype == NLMSG_ERROR:
                    if mseq != seq:
                        events.append((mtype, mcmd, mattrs))
                        continue
                    if err == 0:
                        acked = True
                        if not expect_response:
                            return (0, {}, events)
                        continue
                    return (err, {}, events)
                if mseq == seq and mtype == family:
                    return (0, mattrs, events)
                events.append((mtype, mcmd, mattrs))
        if acked:
            return (0, {}, events)
        return (-110, {}, events)  # ETIMEDOUT


def resolveFamily(g, name):
    err, attrs, _ = g.request(
        GENL_ID_CTRL, CTRL_CMD_GETFAMILY,
        attr_str(CTRL_ATTR_FAMILY_NAME, name))
    if err:
        raise RuntimeError("GETFAMILY %s failed: %d" % (name, err))
    fam_id = struct.unpack("<H", attrs[CTRL_ATTR_FAMILY_ID][0])[0]
    grps = []
    if CTRL_ATTR_MCAST_GROUPS in attrs:
        outer = attrs[CTRL_ATTR_MCAST_GROUPS][0]
        # nested: each entry is itself an attribute list
        off = 0
        while off + 4 <= len(outer):
            n, t = struct.unpack_from("<HH", outer, off)
            if n < 4:
                break
            sub = parse_attrs(outer[off + 4:off + n], 0)
            if CTRL_ATTR_MCAST_GRP_ID in sub:
                grps.append(struct.unpack(
                    "<I", sub[CTRL_ATTR_MCAST_GRP_ID][0])[0])
            off += (n + 3) & ~3
    return fam_id, grps




class rpiNow:
    """ESP-NOW node on the stock brcmfmac firmware.

    send() transmits by broadcast unless dst is given.
    poll() returns received (src_mac, payload) pairs; note
    that broadcast frames from other nodes are not reported
    by the stock firmware, only frames addressed to this
    device (unicast) arrive.

    Channel following: when channel=None (default), follows the
    associated AP's 2.4 GHz channel on iface (so STA + P2P-Device
    share a single channel without dropping NetworkManager/SSH).
    Encryption: pass psk=... for opt-in AES-128-GCM payload
    encryption (non-wire-compatible with ESP-NOW CCMP).
    """

    def __init__(self, iface="wlan0", version=2, channel=None,
                 psk=None, verbose=False):
        self.iface = iface
        self.version = version
        self.verbose = verbose
        self._seq = 0
        self._next_roc = 0.0
        self._roc_cookie = None
        self._created = False
        self._started_by_us = False
        self._pending_events = []
        self._crypto = AppCrypto(psk) if psk is not None else None

        g = Genl()
        self._g = g
        fam, grps = resolveFamily(g, "nl80211")
        self._fam = fam
        # mgmt frame RX and remain-on-channel events are
        # multicast on the "mlme" group; join every group
        for grp in grps:
            try:
                g.sock.setsockopt(SOL_NETLINK,
                                  NETLINK_ADD_MEMBERSHIP, grp)
            except OSError as e:
                self._diag("group %d join failed: %s" % (grp, e))
        with open("/sys/class/net/%s/ifindex" % iface) as f:
            self._ifindex = int(f.read().strip())
        err, attrs, _ = g.request(
            fam, CMD_GET_INTERFACE,
            attr_u32(ATTR_IFINDEX, self._ifindex))
        if err:
            raise RuntimeError(
                "GET_INTERFACE %s failed: %d" % (iface, err))
        wiphy = struct.unpack("<I", attrs[ATTR_WIPHY][0])[0]

        if channel is not None:
            self._auto_channel = False
            self.channel = int(channel)
            self.freq = channelToFreq(self.channel)
        else:
            self._auto_channel = True
            self.freq, self.channel = self._resolve_ap_channel(attrs)
        self._last_chan_check = time.monotonic()

        # Prefer the P2P-Device wdev the driver/wpa_supplicant created;
        # only create our own when none exists.
        candidates = []
        for (dcmd, dattrs) in g.dump(fam, CMD_GET_INTERFACE):
            if ATTR_IFTYPE not in dattrs or ATTR_WDEV not in dattrs:
                continue
            itype = struct.unpack("<I", dattrs[ATTR_IFTYPE][0])[0]
            iname = dattrs.get(ATTR_IFNAME, [b""])[0].rstrip(
                b"\0").decode("utf-8", "replace")
            self._diag("interface %s type %d" % (iname, itype))
            if itype == IFTYPE_P2P_DEVICE:
                candidates.append(
                    (struct.unpack("<Q", dattrs[ATTR_WDEV][0])[0],
                     dattrs[ATTR_MAC][0], iname))
        if not candidates:
            p2p_name = "p2p-stock0"
            err, attrs, _ = g.request(
                fam, CMD_NEW_INTERFACE,
                attr_u32(ATTR_WIPHY, wiphy)
                + attr_str(ATTR_IFNAME, p2p_name)
                + attr_u32(ATTR_IFTYPE, IFTYPE_P2P_DEVICE))
            if err:
                raise RuntimeError(
                    "NEW_INTERFACE p2p failed: %d" % err)
            candidates.append(
                (struct.unpack("<Q", attrs[ATTR_WDEV][0])[0],
                 attrs[ATTR_MAC][0], p2p_name))
            self._created = True

        # If NetworkManager / wpa_supplicant is running, it has usually
        # already started p2p-dev-wlan0 so START_P2P_DEVICE returns -EBUSY.
        # Reuse the already-started P2P-Device wdev without stopping NM.
        self._wdev = None
        busy_candidate = None
        last_err = None
        for (cwdev, cmac, cname) in candidates:
            err, _, ev = g.request(
                fam, CMD_START_P2P_DEVICE,
                attr_u64(ATTR_WDEV, cwdev),
                expect_response=False)
            if err == 0:
                self._wdev, self.mac, self.name = cwdev, cmac, cname
                self._started_by_us = True
                break
            if err == -errno.EBUSY and busy_candidate is None:
                self._diag("P2P_DEVICE %s already started (-EBUSY); "
                           "reusing alongside wpa_supplicant" % cname)
                busy_candidate = (cwdev, cmac, cname)
                last_err = err
                continue
            self._diag("START_P2P_DEVICE wdev 0x%x "
                       "failed: %d" % (cwdev, err))
            last_err = err
        if self._wdev is None and busy_candidate is not None:
            self._wdev, self.mac, self.name = busy_candidate
            self._started_by_us = False
        if self._wdev is None:
            raise RuntimeError(
                "START_P2P_DEVICE failed: %d" % last_err)

        # register for ESP-NOW frames (vendor action, Espressif OUI)
        err, _, _ = g.request(
            fam, CMD_REGISTER_FRAME,
            attr_u64(ATTR_WDEV, self._wdev)
            + attr_u16(ATTR_FRAME_TYPE, ACTION_FRAME_TYPE)
            + attr(ATTR_FRAME_MATCH,
                   bytes([CATEGORY_VENDOR_SPECIFIC]) + ESP_NOW_OUI),
            expect_response=False)
        if err:
            raise RuntimeError("REGISTER_FRAME failed: %d" % err)
        self._diag("ESP-NOW node on %s, v%d, ch %d (%d MHz)%s"
                   % (self.name, version, self.channel, self.freq,
                      ", encrypted" if self._crypto else ""))

    def _resolve_ap_channel(self, attrs):
        if ATTR_WIPHY_FREQ in attrs:
            ap_freq = struct.unpack("<I", attrs[ATTR_WIPHY_FREQ][0])[0]
            if is24GhzFreq(ap_freq):
                ch = freqToChannel(ap_freq)
                self._diag("following %s AP on ch %d (%d MHz)"
                           % (self.iface, ch, ap_freq))
                return ap_freq, ch
            if ap_freq > 2500:
                ch5 = freqToChannel(ap_freq)
                self._diag("WARNING: %s is on 5 GHz (ch %s, %d MHz); "
                           "ESP32/C3/S3/C6 only support 2.4 GHz; "
                           "falling back to ch 1 (2412 MHz)"
                           % (self.iface, ch5, ap_freq))
                return FREQ_CH1, 1
        self._diag("%s not associated on 2.4 GHz; defaulting to ch 1"
                   % self.iface)
        return FREQ_CH1, 1

    def _maybe_refresh_channel(self):
        if not self._auto_channel:
            return
        now = time.monotonic()
        if now - self._last_chan_check < 5.0:
            return
        self._last_chan_check = now
        err, attrs, ev = self._g.request(
            self._fam, CMD_GET_INTERFACE,
            attr_u32(ATTR_IFINDEX, self._ifindex),
            timeout=1.0)
        if ev:
            for item in ev:
                self._pending_events.append((item[0], 0, item[1], item[2], 0))
        if err or ATTR_WIPHY_FREQ not in attrs:
            return
        ap_freq = struct.unpack("<I", attrs[ATTR_WIPHY_FREQ][0])[0]
        if is24GhzFreq(ap_freq) and ap_freq != self.freq:
            old_ch = self.channel
            self.freq = ap_freq
            self.channel = freqToChannel(ap_freq)
            self._next_roc = 0.0
            self._diag("AP channel changed: ch %d -> ch %d (%d MHz)"
                       % (old_ch, self.channel, self.freq))

    def _diag(self, msg):
        if self.verbose:
            print("[diag] " + msg)

    def send(self, payload, dst=BROADCAST):
        wire_payload = (self._crypto.seal(self.mac, payload)
                        if self._crypto is not None else payload)
        frame = buildActionFrame(self.mac, dst, wire_payload,
                                   seq=self._seq,
                                   version=self.version)
        self._seq += 1
        self._g.send(self._fam, CMD_FRAME,
                     attr_u64(ATTR_WDEV, self._wdev)
                     + attr_u32(ATTR_WIPHY_FREQ, self.freq)
                     + attr(ATTR_OFFCHANNEL_TX_OK, b"")
                     + attr(ATTR_FRAME, frame),
                     NLM_F_REQUEST)

    def poll(self, timeout=0.3):
        """Wait up to timeout seconds; return [(src, payload)]."""
        self._maybe_refresh_channel()
        now = time.monotonic()
        if now >= self._next_roc:
            err, rattrs, ev = self._g.request(
                self._fam, CMD_REMAIN_ON_CHANNEL,
                attr_u64(ATTR_WDEV, self._wdev)
                + attr_u32(ATTR_WIPHY_FREQ, self.freq)
                + attr_u32(ATTR_DURATION, 4500),
                timeout=2.0)
            if ev:
                for item in ev:
                    self._pending_events.append(
                        (item[0], 0, item[1], item[2], 0))
            if err:
                self._diag("REMAIN_ON_CHANNEL error: %d" % err)
                self._next_roc = now + (0.5 if err == -errno.EBUSY else 4.6)
            else:
                if ATTR_COOKIE in rattrs and len(rattrs[ATTR_COOKIE][0]) >= 8:
                    self._roc_cookie = struct.unpack(
                        "<Q", rattrs[ATTR_COOKIE][0][:8])[0]
                self._next_roc = now + 4.6
        msgs = self._pending_events
        self._pending_events = []
        msgs.extend(self._g.recv_all(timeout))
        out = []
        for (mtype, mseq, cmd, mattrs, err) in msgs:
            if mtype == NLMSG_ERROR:
                continue
            if cmd == CMD_CANCEL_REMAIN_ON_CHANNEL:
                ev_cookie = None
                if ATTR_COOKIE in mattrs and len(mattrs[ATTR_COOKIE][0]) >= 8:
                    ev_cookie = struct.unpack(
                        "<Q", mattrs[ATTR_COOKIE][0][:8])[0]
                cur_cookie = getattr(self, "_roc_cookie", None)
                if cur_cookie is None or ev_cookie is None or ev_cookie == cur_cookie:
                    self._next_roc = 0.0
                    self._roc_cookie = None
                continue
            if cmd != CMD_FRAME:
                continue
            if ATTR_FRAME not in mattrs:
                continue  # TX cookie reply, not a received frame
            p = parseActionFrame(mattrs[ATTR_FRAME][0])
            if p is None:
                continue
            if self._crypto is not None:
                pt = self._crypto.open(p["src"], p["payload"])
                if pt is None:
                    self._diag("dropped unauthenticated/replayed frame from %s"
                               % macStr(p["src"]))
                    continue
                out.append((p["src"], pt))
            else:
                out.append((p["src"], p["payload"]))
        return out

    def close(self):
        if self._started_by_us:
            self._g.send(self._fam, CMD_STOP_P2P_DEVICE,
                         attr_u64(ATTR_WDEV, self._wdev))
        if self._created:
            self._g.send(self._fam, CMD_DEL_INTERFACE,
                         attr_u64(ATTR_WDEV, self._wdev))
        self._g.sock.close()
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def selftest():
    ok = 0
    total = 0

    def check(name, cond):
        nonlocal ok, total
        total += 1
        if cond:
            ok += 1
        else:
            print("FAIL: %s" % name)

    src = bytes.fromhex("B827EB112233")
    payload = b"hello from pi 42"
    f = buildActionFrame(src, BROADCAST, payload, seq=7,
                           random_values=b"\x01\x02\x03\x04", version=1)
    p = parseActionFrame(f)
    check("round-trip src", p is not None and p["src"] == src)
    check("round-trip payload", p is not None and p["payload"] == payload)
    check("subtype 13", f[0] == 0xD0)
    f2 = bytearray(f)
    f2[0] = 0xE0  # subtype 14 (action no ack), ESP-IDF v2 form
    p2 = parseActionFrame(bytes(f2))
    check("subtype 14 accepted", p2 is not None and p2["payload"] == payload)
    bad = bytearray(f)
    bad[25] = 0x00  # break the OUI
    check("bad OUI rejected", parseActionFrame(bytes(bad)) is None)
    check("masked pi label",
          dispMac(src, nodeLabel("hello from pi 1"), True)
          == "B8:27:EB:XX:XX:XX(Pi)")
    check("nl attr round-trip",
          parse_attrs(attr_u32(ATTR_WIPHY_FREQ, FREQ_CH1))[ATTR_WIPHY_FREQ][0]
          == struct.pack("<I", FREQ_CH1))
    # v2: short payload, single element, subtype 14, version 0x02
    f_v2 = buildActionFrame(src, BROADCAST, payload, seq=7,
                              random_values=b"\x01\x02\x03\x04", version=2)
    p_v2 = parseActionFrame(f_v2)
    check("v2 short round-trip",
          p_v2 is not None and p_v2["payload"] == payload
          and f_v2[0] == 0xD0 and f_v2[MAC_HDR_LEN + 14] == 0x02)
    # v2: 300 bytes -> 2 elements, first has "more data" (0x12)
    big300 = bytes(range(256)) + b"x" * 44
    f300 = buildActionFrame(src, BROADCAST, big300, seq=8,
                              random_values=b"\x01\x02\x03\x04", version=2)
    p300 = parseActionFrame(f300)
    check("v2 300-byte round-trip",
          p300 is not None and p300["payload"] == big300
          and f300[MAC_HDR_LEN + 14] == 0x12)
    # v2: 1470 bytes -> 6 elements, first five 0x12, last 0x02
    big1470 = bytes((i * 7) % 256 for i in range(1470))
    f1470 = buildActionFrame(src, BROADCAST, big1470, seq=9,
                               random_values=b"\x01\x02\x03\x04", version=2)
    p1470 = parseActionFrame(f1470)
    last_off = MAC_HDR_LEN + 8 + 5 * (2 + 255)
    check("v2 1470-byte round-trip",
          p1470 is not None and p1470["payload"] == big1470
          and f1470[last_off + 6] == 0x02
          and f1470[MAC_HDR_LEN + 14] == 0x12)
    check("v2 too long rejected",
          _raises(lambda: buildActionFrame(
              src, BROADCAST, b"x" * 1471, version=2)))
    check("v1 too long rejected",
          _raises(lambda: buildActionFrame(
              src, BROADCAST, b"x" * 251, version=1)))

    # Channel / frequency mapping
    check("ch 1 -> 2412", channelToFreq(1) == 2412)
    check("ch 6 -> 2437", channelToFreq(6) == 2437)
    check("ch 11 -> 2462", channelToFreq(11) == 2462)
    check("ch 14 -> 2484", channelToFreq(14) == 2484)
    check("2437 -> ch 6", freqToChannel(2437) == 6)
    check("5180 -> ch 36 (5GHz)", freqToChannel(5180) == 36 and not is24GhzFreq(5180))
    check("ch 0 rejected", _raises(lambda: channelToFreq(0)))
    check("ch 15 rejected", _raises(lambda: channelToFreq(15)))

    # Pure-Python AES-128-GCM vs cryptography.AESGCM (if installed)
    key16 = bytes.fromhex("00112233445566778899aabbccddeeff")
    nonce12 = bytes.fromhex("a1b2c3d4e5f60708090a0b0c")
    aad_t = b"\xaa" * 16
    for sz in (0, 1, 16, 37, 224, 1444):
        pt_t = bytes((i * 13) % 256 for i in range(sz))
        ct_pure = _pure_aes128_gcm_encrypt(key16, nonce12, pt_t, aad_t)
        dec_pure = _pure_aes128_gcm_decrypt(key16, nonce12, ct_pure, aad_t)
        check("pure AES-GCM round-trip len %d" % sz, dec_pure == pt_t)
        if _CryptoAESGCM is not None:
            ct_lib = _CryptoAESGCM(key16).encrypt(nonce12, pt_t, aad_t)
            check("pure AES-GCM matches cryptography len %d" % sz, ct_pure == ct_lib)

    # AppCrypto + frame round-trip + tamper + replay protection
    psk_a = AppCrypto("rpinow-test-psk", boot_id=0x12345678)
    psk_b = AppCrypto("rpinow-test-psk", boot_id=0x9ABCDEF0)
    psk_wrong = AppCrypto("wrong-psk", boot_id=0x11111111)
    sealed1 = psk_a.seal(src, b"secret telemetry 1")
    sealed2 = psk_a.seal(src, b"secret telemetry 2")
    sealed3 = psk_a.seal(src, b"secret telemetry 3")
    f_enc = buildActionFrame(src, BROADCAST, sealed1, seq=10, version=2)
    p_enc = parseActionFrame(f_enc)
    check("encrypted frame round-trip",
          p_enc is not None and psk_b.open(p_enc["src"], p_enc["payload"]) == b"secret telemetry 1")
    check("replay rejected",
          psk_b.open(src, sealed1) is None)
    check("out-of-order 3 accepted",
          psk_b.open(src, sealed3) == b"secret telemetry 3")
    check("out-of-order 2 accepted",
          psk_b.open(src, sealed2) == b"secret telemetry 2")
    check("duplicate 2 rejected",
          psk_b.open(src, sealed2) is None)
    tampered = bytearray(sealed3)
    tampered[-1] ^= 0x01
    check("tampered tag rejected", psk_b.open(src, bytes(tampered)) is None)
    check("wrong key rejected", psk_wrong.open(src, sealed1) is None)
    check("wrong src_mac rejected",
          AppCrypto("rpinow-test-psk").open(b"\x00" * 6, sealed1) is None)
    check("plaintext rejected when encrypted",
          psk_b.open(src, b"hello from pi 0") is None)
    psk_a_reboot = AppCrypto("rpinow-test-psk", boot_id=0x22222222)
    sealed_rb = psk_a_reboot.seal(src, b"after reboot")
    check("new boot_id accepted",
          psk_b.open(src, sealed_rb) == b"after reboot")

    class _FakeRocGenl:
        def __init__(self, rx_frames):
            self._rx = list(rx_frames)
        def recv_all(self, timeout=0.0):
            items = list(self._rx)
            self._rx.clear()
            return items

    roc_node = object.__new__(rpiNow)
    roc_node._auto_channel = False
    roc_node._pending_events = []
    roc_node._crypto = None
    roc_node._roc_cookie = 0x1234
    roc_node._next_roc = time.monotonic() + 100.0
    roc_node._g = _FakeRocGenl([(16, 0, CMD_CANCEL_REMAIN_ON_CHANNEL,
                                 parse_attrs(attr_u64(ATTR_COOKIE, 0x1234)), 0)])
    roc_node.poll(0.0)
    check("ROC expiry event resets _next_roc for immediate re-arm",
          roc_node._next_roc == 0.0 and roc_node._roc_cookie is None)

    print("selftest: %d/%d passed" % (ok, total))
    return 0 if ok == total else 1


def _raises(fn):
    try:
        fn()
    except ValueError:
        return True
    return False



def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main())
