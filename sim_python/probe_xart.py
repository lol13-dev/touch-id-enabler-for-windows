r"""
Standalone read-only Phase 6 probe (corrected host MAC AC:DE:48:00:11:22 / fe80::aede:48ff:fe00:1122):
  - Cycles CDC-NCM MI_05 Alt 0 -> Alt 1 with multicast filter 0x001E
  - Starts read-only xartstorageremoted listener on [fe80::aede:48ff:fe00:1122]:61500 FIRST
  - Sends IPv6 Unsolicited Neighbor Advertisement + Router Solicitation
  - Connects to bkremoted ([fe80::aede:48ff:fe33:4455]:52032) and polls IS_XART_AVAILABLE (0x004C)
"""

from __future__ import annotations

import argparse
import json
import logging
import pathlib
import plistlib
import random
import socket
import struct
import sys
import threading
import time
import uuid
from typing import Any, Callable, Optional

import libusb
import usb.backend.libusb1
import usb.core
import usb.util

APPLE_VID = 0x05AC
IBRIDGE_T1_PID = 0x8600
TARGET_USB_CONFIG = 2
NCM_CTRL_IFACE = 4
NCM_DATA_IFACE = 5
NCM_DATA_ALT = 1
NCM_EP_OUT = 0x04
NCM_EP_IN = 0x86

# Real host MAC from MI_04 CDC Ethernet iMACAddress (idx 10): AC:DE:48:00:11:22
HOST_MAC = bytes.fromhex("acde48001122")
PEER_MAC = bytes.fromhex("acde48334455")
HOST_IPV6 = socket.inet_pton(socket.AF_INET6, "fe80::aede:48ff:fe00:1122")
PEER_IPV6 = socket.inet_pton(socket.AF_INET6, "fe80::aede:48ff:fe33:4455")
ALL_NODES_IPV6 = socket.inet_pton(socket.AF_INET6, "ff02::1")
ALL_ROUTERS_IPV6 = socket.inet_pton(socket.AF_INET6, "ff02::2")
ALL_NODES_MAC = bytes.fromhex("333300000001")
ALL_ROUTERS_MAC = bytes.fromhex("333300000002")

BKREMOTED_PORT = 52032
XART_PORT = 61500

BRIDGEXPC_MAGIC = 0xB892
BRIDGEXPC_VERSION = 1
BRIDGEXPC_TYPE_HELLO = 1
BRIDGEXPC_TYPE_BPLIST = 2
BRIDGEXPC_HDR = struct.Struct("<HHIQ")

XART_PROTOCOL_VERSION = 1
XART_CMD_FETCH = 100
XART_CMD_SAVE = 150
XART_UINT64_KEY = "__com.apple.BridgeXPC.uint64"
XART_UUID_KEY = "__com.apple.BridgeXPC.UUID"

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_MSS = 1400


def _inet_checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _ipv6_upper_checksum(src: bytes, dst: bytes, next_hdr: int, payload: bytes) -> int:
    pseudo = src + dst + struct.pack("!I3xB", len(payload), next_hdr)
    return _inet_checksum(pseudo + payload)


def _seq_lt(a: int, b: int) -> bool:
    return ((a - b) & 0xFFFFFFFF) > 0x80000000


def _seq_le(a: int, b: int) -> bool:
    return a == b or _seq_lt(a, b)


def _get_libusb_backend() -> Any:
    backend = usb.backend.libusb1.get_backend()
    if backend is not None:
        return backend
    pkg_dir = pathlib.Path(libusb.__file__).resolve().parent
    candidates = sorted(
        pkg_dir.rglob("libusb-1.0.dll"),
        key=lambda p: (0 if "64" in str(p).lower() else 1, str(p)),
    )
    for dll in candidates:
        b = usb.backend.libusb1.get_backend(find_library=lambda _n, p=str(dll): p)
        if b is not None:
            return b
    raise RuntimeError("libusb-1.0.dll not found")


class VirtualTcpSocket:
    def __init__(self, stack: "CdcNcmIpv6Stack", local_port: int, remote_port: int) -> None:
        self.stack = stack
        self.local_port = local_port
        self.remote_port = remote_port
        self.state = "CLOSED"
        self.snd_una = random.randint(0x100000, 0x7FFFFFFF)
        self.snd_nxt = self.snd_una
        self.rcv_nxt = 0
        self.peer_wnd = 65535
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._rx_buf = bytearray()
        self._ooo_buf: dict[int, bytes] = {}
        self._unacked: list[tuple[int, int, bytes, float]] = []
        self._closed = False
        self._peer_eof = False
        self._error: Optional[str] = None

    def key(self) -> tuple[int, int]:
        return (self.local_port, self.remote_port)

    def _send_seg_locked(self, seq: int, flags: int, payload: bytes = b"") -> None:
        ack = self.rcv_nxt if (flags & TCP_ACK) else 0
        wnd = max(0, min(65535, 131072 - len(self._rx_buf)))
        opts = struct.pack("!BBH", 2, 4, TCP_MSS) if (flags & TCP_SYN) else b""
        self.stack.send_tcp_segment(
            self.local_port, self.remote_port, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, flags, wnd, opts, payload
        )

    def start_active_open(self, timeout: float = 5.0) -> None:
        with self._cond:
            self.state = "SYN_SENT"
            seq = self.snd_nxt
            self.snd_nxt = (self.snd_nxt + 1) & 0xFFFFFFFF
            self._unacked.append((seq, TCP_SYN, b"", time.monotonic()))
            self._send_seg_locked(seq, TCP_SYN)
            deadline = time.monotonic() + timeout
            while self.state == "SYN_SENT" and not self._closed:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    self._closed = True
                    self.state = "CLOSED"
                    raise TimeoutError(f"TCP connect to :{self.remote_port} timed out")
                self._cond.wait(timeout=min(rem, 0.2))
            if self.state != "ESTABLISHED":
                raise ConnectionError(self._error or f"TCP connect to :{self.remote_port} failed")

    def accept_syn(self, peer_seq: int) -> None:
        with self._cond:
            self.rcv_nxt = (peer_seq + 1) & 0xFFFFFFFF
            self.state = "SYN_RCVD"
            seq = self.snd_nxt
            self.snd_nxt = (self.snd_nxt + 1) & 0xFFFFFFFF
            self._unacked.append((seq, TCP_SYN | TCP_ACK, b"", time.monotonic()))
            self._send_seg_locked(seq, TCP_SYN | TCP_ACK)

    def send_all(self, data: bytes, timeout: float = 10.0) -> None:
        view = memoryview(data)
        offset = 0
        deadline = time.monotonic() + timeout
        with self._cond:
            while offset < len(view):
                if self._closed or self.state not in ("ESTABLISHED", "CLOSE_WAIT"):
                    raise ConnectionError(self._error or "TCP socket closed")
                in_flight = (self.snd_nxt - self.snd_una) & 0xFFFFFFFF
                avail = max(0, min(self.peer_wnd, 32768) - in_flight)
                if avail == 0:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError("TCP send window stalled")
                    self._cond.wait(timeout=min(rem, 0.1))
                    continue
                chunk_len = min(TCP_MSS, avail, len(view) - offset)
                chunk = bytes(view[offset : offset + chunk_len])
                offset += chunk_len
                flags = TCP_ACK | (TCP_PSH if offset == len(view) else 0)
                seq = self.snd_nxt
                self.snd_nxt = (self.snd_nxt + len(chunk)) & 0xFFFFFFFF
                self._unacked.append((seq, flags, chunk, time.monotonic()))
                self._send_seg_locked(seq, flags, chunk)

    def recv_exact(self, n: int, timeout: Optional[float] = None) -> bytes:
        deadline = None if timeout is None else (time.monotonic() + timeout)
        with self._cond:
            while len(self._rx_buf) < n:
                if self._error:
                    raise ConnectionError(self._error)
                if self._peer_eof or self._closed:
                    raise EOFError(f"TCP EOF ({len(self._rx_buf)}/{n}B)")
                if deadline is not None:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError(f"TCP recv_exact({n}) timed out")
                    self._cond.wait(timeout=min(rem, 0.2))
                else:
                    self._cond.wait(timeout=0.2)
            out = bytes(self._rx_buf[:n])
            del self._rx_buf[:n]
            return out

    def close(self) -> None:
        with self._cond:
            if not self._closed and self.state in ("ESTABLISHED", "CLOSE_WAIT"):
                seq = self.snd_nxt
                self.snd_nxt = (self.snd_nxt + 1) & 0xFFFFFFFF
                self.state = "FIN_WAIT_1"
                self._unacked.append((seq, TCP_FIN | TCP_ACK, b"", time.monotonic()))
                self._send_seg_locked(seq, TCP_FIN | TCP_ACK)
            self._closed = True
            self._cond.notify_all()
        self.stack.unregister_socket(self)

    def on_segment(self, seq: int, ack: int, flags: int, wnd: int, payload: bytes) -> bool:
        became_established = False
        with self._cond:
            if flags & TCP_RST:
                self._error = "TCP RST from peer"
                self._closed = True
                self.state = "CLOSED"
                self._unacked.clear()
                self._cond.notify_all()
                return False

            self.peer_wnd = max(wnd, TCP_MSS)

            if flags & TCP_ACK:
                if _seq_lt(self.snd_una, ack) and _seq_le(ack, self.snd_nxt):
                    self.snd_una = ack
                    self._unacked = [
                        (s_seq, s_fl, s_pay, s_ts)
                        for (s_seq, s_fl, s_pay, s_ts) in self._unacked
                        if _seq_lt(
                            ack,
                            (s_seq + len(s_pay) + (1 if (s_fl & (TCP_SYN | TCP_FIN)) else 0)) & 0xFFFFFFFF,
                        )
                    ]

            if self.state == "SYN_SENT":
                if (flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) and ack == self.snd_nxt:
                    self.rcv_nxt = (seq + 1) & 0xFFFFFFFF
                    self.state = "ESTABLISHED"
                    self._send_seg_locked(self.snd_nxt, TCP_ACK)
                    became_established = True
                self._cond.notify_all()
                return became_established

            if self.state == "SYN_RCVD":
                if (flags & TCP_SYN) and not (flags & TCP_ACK):
                    self._send_seg_locked(self.snd_una, TCP_SYN | TCP_ACK)
                    return False
                if (flags & TCP_ACK) and ack == self.snd_nxt:
                    self.state = "ESTABLISHED"
                    became_established = True
                else:
                    return False

            if self.state in ("ESTABLISHED", "FIN_WAIT_1", "CLOSE_WAIT"):
                need_ack = False
                if payload:
                    if seq == self.rcv_nxt:
                        self._rx_buf.extend(payload)
                        self.rcv_nxt = (self.rcv_nxt + len(payload)) & 0xFFFFFFFF
                        need_ack = True
                        while self.rcv_nxt in self._ooo_buf:
                            chunk = self._ooo_buf.pop(self.rcv_nxt)
                            self._rx_buf.extend(chunk)
                            self.rcv_nxt = (self.rcv_nxt + len(chunk)) & 0xFFFFFFFF
                    elif _seq_lt(self.rcv_nxt, seq):
                        self._ooo_buf[seq] = payload
                        need_ack = True
                    else:
                        overlap = (self.rcv_nxt - seq) & 0xFFFFFFFF
                        if overlap < len(payload):
                            tail = payload[overlap:]
                            self._rx_buf.extend(tail)
                            self.rcv_nxt = (self.rcv_nxt + len(tail)) & 0xFFFFFFFF
                        need_ack = True

                if flags & TCP_FIN:
                    if ((seq + len(payload)) & 0xFFFFFFFF) == self.rcv_nxt:
                        self.rcv_nxt = (self.rcv_nxt + 1) & 0xFFFFFFFF
                        self._peer_eof = True
                        if self.state == "ESTABLISHED":
                            self.state = "CLOSE_WAIT"
                        need_ack = True

                if need_ack:
                    self._send_seg_locked(self.snd_nxt, TCP_ACK)

            self._cond.notify_all()
            return became_established

    def retransmit_tick(self, now: float) -> None:
        with self._cond:
            if not self._unacked or self.state == "CLOSED":
                return
            for idx, (s_seq, s_fl, s_pay, last_tx) in enumerate(self._unacked):
                if now - last_tx >= 0.25:
                    self._send_seg_locked(s_seq, s_fl, s_pay)
                    self._unacked[idx] = (s_seq, s_fl, s_pay, now)
                    break


class CdcNcmIpv6Stack:
    def __init__(self) -> None:
        self.dev: Any = None
        self.in_max = 12144
        self.out_max = 12144
        self.out_div = 4
        self.out_rem = 0
        self.tx_seq = 0
        self._tx_lock = threading.Lock()
        self._sock_lock = threading.Lock()
        self._sockets: dict[tuple[int, int], VirtualTcpSocket] = {}
        self._listeners: dict[int, Callable[[VirtualTcpSocket], None]] = {}
        self._ephemeral_port = random.randint(49152, 60000)
        self._running = False
        self._rx_thread: Optional[threading.Thread] = None

    def open(self) -> None:
        backend = _get_libusb_backend()
        dev = usb.core.find(idVendor=APPLE_VID, idProduct=IBRIDGE_T1_PID, backend=backend)
        if dev is None:
            raise RuntimeError("05AC:8600 not found via libusb")
        self.dev = dev
        if dev.get_active_configuration().bConfigurationValue != TARGET_USB_CONFIG:
            dev.set_configuration(TARGET_USB_CONFIG)
        usb.util.claim_interface(dev, NCM_CTRL_IFACE)
        usb.util.claim_interface(dev, NCM_DATA_IFACE)

        # Clean Alt 0 -> Alt 1 cycle so BridgeOS sees a fresh NCM link-up
        dev.set_interface_altsetting(interface=NCM_DATA_IFACE, alternate_setting=0)
        time.sleep(0.05)

        ntb_raw = bytes(dev.ctrl_transfer(0xA1, 0x80, 0, NCM_CTRL_IFACE, 28, timeout=2000))
        (
            _wlen, _fmts, in_max, _in_div, _in_rem, _in_align, _rsv,
            out_max, out_div, out_rem, out_align, out_max_dg,
        ) = struct.unpack("<HHIHHHHIHHHH", ntb_raw)
        self.in_max = in_max
        self.out_max = out_max
        self.out_div = max(1, out_div)
        self.out_rem = out_rem % self.out_div
        logging.info(
            "CDC-NCM params: in_max=%d out_max=%d out_div=%d out_rem=%d out_align=%d max_dg=%d",
            in_max, out_max, out_div, out_rem, out_align, out_max_dg,
        )

        dev.ctrl_transfer(0x21, 0x86, 0, NCM_CTRL_IFACE, struct.pack("<I", self.in_max), timeout=2000)
        dev.set_interface_altsetting(interface=NCM_DATA_IFACE, alternate_setting=NCM_DATA_ALT)
        # Directed | Broadcast | Multicast | All-Multicast
        dev.ctrl_transfer(0x21, 0x43, 0x001E, NCM_CTRL_IFACE, None, timeout=2000)

        self._running = True
        self._rx_thread = threading.Thread(target=self._rx_loop, name="ncm-rx", daemon=True)
        self._rx_thread.start()

    def announce_link_local(self) -> None:
        # 1) Unsolicited Neighbor Advertisement for fe80::aede:48ff:fe00:1122
        opt_tlla = struct.pack("!BB", 2, 1) + HOST_MAC
        na_body = struct.pack("!BBHI", 136, 0, 0, 0x20000000) + HOST_IPV6 + opt_tlla
        na_ck = _ipv6_upper_checksum(HOST_IPV6, ALL_NODES_IPV6, 58, na_body)
        na = struct.pack("!BBHI", 136, 0, na_ck, 0x20000000) + HOST_IPV6 + opt_tlla
        self.send_ipv6(ALL_NODES_MAC, ALL_NODES_IPV6, 58, na, hop_limit=255)

        # 2) Router Solicitation from fe80::aede:48ff:fe00:1122
        opt_slla = struct.pack("!BB", 1, 1) + HOST_MAC
        rs_body = struct.pack("!BBHI", 133, 0, 0, 0) + opt_slla
        rs_ck = _ipv6_upper_checksum(HOST_IPV6, ALL_ROUTERS_IPV6, 58, rs_body)
        rs = struct.pack("!BBHI", 133, 0, rs_ck, 0) + opt_slla
        self.send_ipv6(ALL_ROUTERS_MAC, ALL_ROUTERS_IPV6, 58, rs, hop_limit=255)
        logging.info("Announced host link-local fe80::aede:48ff:fe00:1122 (%s)", HOST_MAC.hex(":"))

    def close(self) -> None:
        self._running = False
        if self._rx_thread is not None:
            self._rx_thread.join(timeout=1.5)
        with self._sock_lock:
            socks = list(self._sockets.values())
            self._sockets.clear()
        for s in socks:
            s.close()
        if self.dev is not None:
            for iface in (NCM_DATA_IFACE, NCM_CTRL_IFACE):
                try:
                    usb.util.release_interface(self.dev, iface)
                except Exception:
                    pass
            try:
                usb.util.dispose_resources(self.dev)
            except Exception:
                pass
            self.dev = None

    def listen(self, local_port: int, on_accept: Callable[[VirtualTcpSocket], None]) -> None:
        with self._sock_lock:
            self._listeners[local_port] = on_accept

    def connect(self, remote_port: int, timeout: float = 5.0) -> VirtualTcpSocket:
        with self._sock_lock:
            self._ephemeral_port = 49152 if self._ephemeral_port >= 60999 else self._ephemeral_port + 1
            sock = VirtualTcpSocket(self, self._ephemeral_port, remote_port)
            self._sockets[sock.key()] = sock
        try:
            sock.start_active_open(timeout=timeout)
        except Exception:
            self.unregister_socket(sock)
            raise
        return sock

    def unregister_socket(self, sock: VirtualTcpSocket) -> None:
        with self._sock_lock:
            self._sockets.pop(sock.key(), None)

    def _pack_ntb16(self, eth_frame: bytes) -> bytes:
        dg_offset = 28
        while (dg_offset % self.out_div) != self.out_rem:
            dg_offset += 1
        pad_before = b"\x00" * (dg_offset - 28)
        block_len = dg_offset + len(eth_frame)
        pad_after = b""
        if (block_len % 512) == 0 and (block_len + 4) <= self.out_max:
            pad_after = b"\x00\x00\x00\x00"
            block_len += 4
        nth16 = struct.pack("<4sHHHH", b"NCMH", 12, self.tx_seq & 0xFFFF, block_len, 12)
        self.tx_seq = (self.tx_seq + 1) & 0xFFFF
        ndp16 = struct.pack("<4sHHHHHH", b"NCM0", 16, 0, dg_offset, len(eth_frame), 0, 0)
        return nth16 + ndp16 + pad_before + eth_frame + pad_after

    def send_eth(self, dst_mac: bytes, ethertype: int, payload: bytes) -> None:
        frame = dst_mac + HOST_MAC + struct.pack("!H", ethertype) + payload
        with self._tx_lock:
            if self._running and self.dev is not None:
                self.dev.write(NCM_EP_OUT, self._pack_ntb16(frame), timeout=1000)

    def send_ipv6(self, dst_mac: bytes, dst_ip: bytes, next_hdr: int, payload: bytes, hop_limit: int = 64) -> None:
        ip6_hdr = struct.pack("!IHBB", 0x60000000, len(payload), next_hdr, hop_limit)
        self.send_eth(dst_mac, 0x86DD, ip6_hdr + HOST_IPV6 + dst_ip + payload)

    def send_tcp_segment(
        self, src_port: int, dst_port: int, seq: int, ack: int, flags: int, wnd: int, opts: bytes = b"", payload: bytes = b""
    ) -> None:
        doff = (20 + len(opts)) // 4
        hdr0 = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, ack, doff << 4, flags, wnd, 0, 0) + opts
        ck = _ipv6_upper_checksum(HOST_IPV6, PEER_IPV6, 6, hdr0 + payload)
        hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, ack, doff << 4, flags, wnd, ck, 0) + opts
        self.send_ipv6(PEER_MAC, PEER_IPV6, 6, hdr + payload, hop_limit=64)

    def _unpack_ntb16(self, buf: bytes) -> list[bytes]:
        frames: list[bytes] = []
        if len(buf) < 12 or buf[0:4] != b"NCMH":
            return frames
        _hlen, _seq, _blen, ndp_idx = struct.unpack_from("<HHHH", buf, 4)
        visited: set[int] = set()
        while ndp_idx and ndp_idx not in visited and ndp_idx + 8 <= len(buf):
            visited.add(ndp_idx)
            sig, ndp_len, next_ndp = struct.unpack_from("<4sHH", buf, ndp_idx)
            if sig not in (b"NCM0", b"NCM1") or ndp_len < 12:
                break
            end = min(len(buf), ndp_idx + ndp_len)
            pos = ndp_idx + 8
            while pos + 4 <= end:
                dg_idx, dg_len = struct.unpack_from("<HH", buf, pos)
                pos += 4
                if dg_idx == 0 and dg_len == 0:
                    break
                if dg_idx + dg_len <= len(buf):
                    frames.append(buf[dg_idx : dg_idx + dg_len])
            ndp_idx = next_ndp
        return frames

    def _handle_icmpv6(self, eth_src: bytes, ip_src: bytes, icmp: bytes) -> None:
        if len(icmp) < 4:
            return
        if icmp[0] == 135 and len(icmp) >= 24 and icmp[8:24] == HOST_IPV6:
            unspec = ip_src == b"\x00" * 16
            dst_ip = ALL_NODES_IPV6 if unspec else ip_src
            dst_mac = ALL_NODES_MAC if unspec else eth_src
            flags = 0x20000000 if unspec else 0x60000000
            opt = struct.pack("!BB", 2, 1) + HOST_MAC
            body = struct.pack("!BBHI", 136, 0, 0, flags) + HOST_IPV6 + opt
            ck = _ipv6_upper_checksum(HOST_IPV6, dst_ip, 58, body)
            na = struct.pack("!BBHI", 136, 0, ck, flags) + HOST_IPV6 + opt
            self.send_ipv6(dst_mac, dst_ip, 58, na, hop_limit=255)
        elif icmp[0] == 128 and len(icmp) >= 8:
            body = b"\x81\x00\x00\x00" + icmp[4:]
            ck = _ipv6_upper_checksum(HOST_IPV6, ip_src, 58, body)
            self.send_ipv6(eth_src, ip_src, 58, struct.pack("!BBH", 129, 0, ck) + icmp[4:], hop_limit=64)

    def _handle_tcp(self, ip_src: bytes, tcp: bytes) -> None:
        if ip_src != PEER_IPV6 or len(tcp) < 20:
            return
        src_p, dst_p, seq, ack, off_res, flags, wnd, _ck, _urp = struct.unpack_from("!HHIIBBHHH", tcp, 0)
        hdr_len = (off_res >> 4) * 4
        if hdr_len < 20 or hdr_len > len(tcp):
            return
        payload = tcp[hdr_len:]
        key = (dst_p, src_p)
        with self._sock_lock:
            sock = self._sockets.get(key)
            listener = self._listeners.get(dst_p)

        if sock is None:
            if (flags & TCP_SYN) and not (flags & TCP_ACK):
                logging.info("Inbound TCP SYN from BridgeOS :%d -> host :%d (listener=%s)", src_p, dst_p, bool(listener))
                if listener is not None:
                    sock = VirtualTcpSocket(self, dst_p, src_p)
                    with self._sock_lock:
                        self._sockets[key] = sock
                    sock.accept_syn(seq)
                    return
            if not (flags & TCP_RST):
                rst_seq = ack if (flags & TCP_ACK) else 0
                rst_ack = (seq + len(payload) + (1 if (flags & (TCP_SYN | TCP_FIN)) else 0)) & 0xFFFFFFFF
                self.send_tcp_segment(dst_p, src_p, rst_seq, rst_ack, TCP_RST | (0 if (flags & TCP_ACK) else TCP_ACK), 0)
            return

        if sock.on_segment(seq, ack, flags, wnd, payload) and listener is not None:
            threading.Thread(target=listener, args=(sock,), daemon=True).start()

    def _rx_loop(self) -> None:
        last_tick = time.monotonic()
        while self._running:
            try:
                raw = bytes(self.dev.read(NCM_EP_IN, self.in_max, timeout=50))
                for eth in self._unpack_ntb16(raw):
                    if len(eth) >= 54 and struct.unpack_from("!H", eth, 12)[0] == 0x86DD:
                        ip = eth[14:]
                        if (ip[0] >> 4) == 6:
                            plen, nh, _ = struct.unpack_from("!HBB", ip, 4)
                            upper = ip[40 : 40 + plen]
                            dst_str = socket.inet_ntop(socket.AF_INET6, ip[24:40])
                            if nh in (6, 17) and len(upper) >= 4:
                                sp, dp = struct.unpack_from("!HH", upper, 0)
                                if sp != BKREMOTED_PORT and dp != BKREMOTED_PORT:
                                    logging.info("RX IPv6 nh=%d dst=%s %d->%d (%dB)", nh, dst_str, sp, dp, plen)
                            elif nh == 58 and len(upper) >= 1:
                                logging.info("RX ICMPv6 type=%d dst=%s (%dB)", upper[0], dst_str, plen)

                            if nh == 58:
                                self._handle_icmpv6(eth[6:12], ip[8:24], upper)
                            elif nh == 6 and ip[24:40] == HOST_IPV6:
                                self._handle_tcp(ip[8:24], upper)
            except usb.core.USBTimeoutError:
                pass
            except usb.core.USBError as exc:
                if getattr(exc, "errno", None) not in (110, 10060) and self._running:
                    logging.warning("Bulk IN error: %s", exc)
                    time.sleep(0.05)

            now = time.monotonic()
            if now - last_tick >= 0.05:
                last_tick = now
                with self._sock_lock:
                    socks = list(self._sockets.values())
                for s in socks:
                    s.retransmit_tick(now)


def bxpc_recv(sock: VirtualTcpSocket, timeout: float = 5.0) -> tuple[int, bytes]:
    hdr = sock.recv_exact(16, timeout=timeout)
    magic, ver, mtype, blen = BRIDGEXPC_HDR.unpack(hdr)
    if magic != BRIDGEXPC_MAGIC or ver != BRIDGEXPC_VERSION:
        raise ValueError(f"Bad BridgeXPC header: magic={magic:#x} ver={ver}")
    body = sock.recv_exact(blen, timeout=timeout) if blen else b""
    return mtype, body


def bxpc_send(sock: VirtualTcpSocket, mtype: int, body: bytes) -> None:
    sock.send_all(BRIDGEXPC_HDR.pack(BRIDGEXPC_MAGIC, BRIDGEXPC_VERSION, mtype, len(body)) + body)


def decode_xart_u64(val: Any) -> Optional[int]:
    if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
        return val
    if isinstance(val, dict) and len(val) == 1 and XART_UINT64_KEY in val:
        inner = val[XART_UINT64_KEY]
        if isinstance(inner, int) and not isinstance(inner, bool) and inner >= 0:
            return inner
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description="Read-only xART (:61500) + IS_XART_AVAILABLE probe")
    ap.add_argument("--wait", type=float, default=15.0)
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
    stack = CdcNcmIpv6Stack()
    bk_sock: Optional[VirtualTcpSocket] = None
    volume_uuid = uuid.uuid4().bytes
    xart_fetches = 0

    def encode_hello(proc_name: str) -> bytes:
        d = {
            "OSBuild": "Linux",
            "BridgeXPCVersion": 1.35,
            "ProcessName": proc_name,
            "MaxSupportedProtocolVersion": 1,
        }
        return json.dumps(d, separators=(",", ":")).encode("utf-8")

    def on_xart_client(sock: VirtualTcpSocket) -> None:
        nonlocal xart_fetches
        try:
            bxpc_send(sock, BRIDGEXPC_TYPE_HELLO, encode_hello("xartstorageremoted"))
            mtype, body = bxpc_recv(sock, timeout=5.0)
            peer = json.loads(body.decode("utf-8"))
            logging.info("xART peer HELLO (type=%d): %s", mtype, peer)

            while True:
                mtype, body = bxpc_recv(sock, timeout=30.0)
                if mtype != BRIDGEXPC_TYPE_BPLIST:
                    continue
                req = plistlib.loads(body)
                cmd = decode_xart_u64(req.get("xart-msg.command")) if isinstance(req, dict) else None
                ver = decode_xart_u64(req.get("xart-msg.version")) if isinstance(req, dict) else None
                logging.info("xART request: version=%s command=%s", ver, cmd)

                if ver == XART_PROTOCOL_VERSION and cmd == XART_CMD_FETCH:
                    xart_fetches += 1
                    rsp = {
                        "xart-msg.version": {XART_UINT64_KEY: XART_PROTOCOL_VERSION},
                        "xart-msg.success": True,
                        "xart-msg.xart": b"\x00\x00\x00\x00",
                        "xart-msg.volume-uuid": {XART_UUID_KEY: volume_uuid},
                        "xart-msg.volume-external?": False,
                    }
                    bxpc_send(sock, BRIDGEXPC_TYPE_BPLIST, plistlib.dumps(rsp, fmt=plistlib.FMT_BINARY))
                    logging.info("xART FETCH (100) replied with 0-length bootstrap record")
                elif ver == XART_PROTOCOL_VERSION and cmd == XART_CMD_SAVE:
                    logging.warning("xART SAVE (150) blocked in read-only probe")
                    rsp = {
                        "xart-msg.version": {XART_UINT64_KEY: XART_PROTOCOL_VERSION},
                        "xart-msg.success": False,
                        "xart-msg.error": "read-only probe",
                    }
                    bxpc_send(sock, BRIDGEXPC_TYPE_BPLIST, plistlib.dumps(rsp, fmt=plistlib.FMT_BINARY))
                else:
                    rsp = {
                        "xart-msg.version": {XART_UINT64_KEY: XART_PROTOCOL_VERSION},
                        "xart-msg.success": False,
                        "xart-msg.error": "unsupported command",
                    }
                    bxpc_send(sock, BRIDGEXPC_TYPE_BPLIST, plistlib.dumps(rsp, fmt=plistlib.FMT_BINARY))
        except (EOFError, TimeoutError, ConnectionError) as exc:
            logging.info("xART session ended: %s", exc)
        except Exception as exc:
            logging.exception("xART handler error: %s", exc)
        finally:
            sock.close()

    def bk_rpc(sock: VirtualTcpSocket, payload: list[Any]) -> Any:
        req_id = str(uuid.uuid4()).upper()
        bxpc_send(sock, BRIDGEXPC_TYPE_BPLIST, plistlib.dumps([1, False, req_id, payload], fmt=plistlib.FMT_BINARY))
        while True:
            mtype, body = bxpc_recv(sock, timeout=5.0)
            if mtype != BRIDGEXPC_TYPE_BPLIST:
                continue
            msg = plistlib.loads(body)
            if isinstance(msg, list) and len(msg) >= 4 and msg[1] is True and msg[2] == req_id:
                return msg[3]
            logging.info("bkremoted async message: %s", msg)

    try:
        stack.listen(XART_PORT, on_xart_client)
        stack.open()
        stack.announce_link_local()
        time.sleep(0.5)

        bk_sock = stack.connect(BKREMOTED_PORT, timeout=5.0)
        mtype, hbody = bxpc_recv(bk_sock, timeout=5.0)
        logging.info("bkremoted HELLO: %s", json.loads(hbody.decode("utf-8")))
        bxpc_send(bk_sock, BRIDGEXPC_TYPE_HELLO, encode_hello("t1-touchid"))

        logging.info("SET_CLIENT_VERSION(2) -> %s", bk_rpc(bk_sock, [1, 2]))
        cmd_xart = struct.pack("<HHHH", 0x4D42, 0x004C, 1, 0)

        deadline = time.monotonic() + args.wait
        while time.monotonic() < deadline:
            res = bk_rpc(bk_sock, [3, 0, cmd_xart, 1])
            logging.info("IS_XART_AVAILABLE -> %r (fetches=%d)", res, xart_fetches)
            if isinstance(res, list) and len(res) >= 2 and res[0] == 0 and res[1] == b"\x01":
                logging.info("SUCCESS: T1 reports IS_XART_AVAILABLE = True!")
                return 0
            time.sleep(1.0)

        logging.warning("Timed out waiting for IS_XART_AVAILABLE=True (fetches=%d)", xart_fetches)
        return 1
    finally:
        if bk_sock is not None:
            bk_sock.close()
        stack.close()


if __name__ == "__main__":
    sys.exit(main())
