"""A USB microphone for QEMU's `usb-redir`, which lets a program on the other end
of a socket be the device. QEMU's own sound card has no microphone.

It has one channel. Every frame says its number, so the guest can tell whether
something is missing."""

from __future__ import annotations

import socket
import struct
import threading
import time
from pathlib import Path

RATE = 48000
FRAMES_IN_PACKET = RATE // 1000
ENDPOINT = 0x82
PACKET_BYTES = 100
# So many frames have numbers of their own, a multiple of a packet. Then they repeat.
NUMBERS = 65520

DEVICE = struct.pack("<BBHBBBBHHHBBBB", 18, 1, 0x110, 0, 0, 0, 8, 0x1234, 0x5678, 0x100, 0, 0, 0, 1)


def _configuration() -> bytes:
    parts = [
        bytes([9, 4, 0, 0, 0, 1, 1, 0, 0]),
        # What it has: a microphone that leads to the computer.
        bytes([9, 0x24, 1, 0, 1, 30, 0, 1, 1]),
        bytes([12, 0x24, 2, 1, 1, 2, 0, 1, 0, 0, 0, 0]),
        bytes([9, 0x24, 3, 2, 1, 1, 0, 1, 0]),
        bytes([9, 4, 1, 0, 0, 1, 2, 0, 0]),
        bytes([9, 4, 1, 1, 1, 1, 2, 0, 0]),
        bytes([7, 0x24, 1, 2, 1, 1, 0]),
        bytes([11, 0x24, 2, 1, 1, 2, 16, 1]) + RATE.to_bytes(3, "little"),
        struct.pack("<BBBBHBBB", 9, 5, ENDPOINT, 5, PACKET_BYTES, 1, 0, 0),
        bytes([7, 0x25, 1, 1, 0, 0, 0]),
    ]
    rest = b"".join(parts)
    return struct.pack("<BBHBBBBB", 9, 2, 9 + len(rest), 2, 1, 0, 0x80, 50) + rest


CONFIGURATION = _configuration()

# Messages of the protocol "usbredir".
HELLO, CONNECT, INTERFACES, ENDPOINTS = 0, 1, 4, 5
SET_CONFIGURATION, CONFIGURATION_STATUS = 6, 8
SET_SETTING, SETTING_STATUS = 9, 11
START_SOUND, STOP_SOUND, SOUND_STATUS = 12, 13, 14
CONTROL, SOUND = 100, 102
# QEMU wants all three: this program tells packet sizes, numbers messages with 64
# bits after HELLO, and could move large blocks.
FEATURES = 1 << 4 | 1 << 5 | 1 << 6
STALLED = 4


def frames(first: int) -> bytes:
    """The sound of one packet."""
    first %= NUMBERS
    numbers = (number * 25717 & 0xFFFF for number in range(first, first + FRAMES_IN_PACKET))
    return struct.pack(f"<{FRAMES_IN_PACKET}H", *numbers)


class Microphone:
    """Be the device behind this socket of QEMU until QEMU ends."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._writing = threading.Lock()
        self._speaks = threading.Event()
        self._ended = threading.Event()
        self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._threads = [threading.Thread(target=self._guard, args=(work,), daemon=True)
                         for work in (self._answer, self._speak)]

    @staticmethod
    def arguments(path: Path) -> list[str]:
        return ["-chardev", f"socket,id=microphone,path={path},server=on,wait=off",
                "-device", "usb-redir,bus=usb.0,chardev=microphone"]

    def __enter__(self) -> "Microphone":
        for thread in self._threads:
            thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._ended.set()
        self._speaks.set()
        try:
            self._socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        for thread in self._threads:
            thread.join()
        self._socket.close()

    def _guard(self, work) -> None:
        try:
            work()
        except (OSError, EOFError):
            pass  # QEMU has ended.

    def _send(self, kind: int, body: bytes, number: int = 0) -> None:
        head = struct.pack("<III" if kind == HELLO else "<IIQ", kind, len(body), number)
        with self._writing:
            self._socket.sendall(head + body)

    def _read(self, length: int) -> bytes:
        data = b""
        while len(data) < length:
            part = self._socket.recv(length - len(data))
            if not part:
                raise EOFError
            data += part
        return data

    def _connect(self) -> None:
        while not self._ended.is_set():
            try:
                return self._socket.connect(str(self._path))
            except OSError:
                time.sleep(0.05)
        raise EOFError

    def _tell_endpoints(self, with_sound: bool) -> None:
        kinds, intervals, interfaces, sizes = [255] * 32, [0] * 32, [0] * 32, [0] * 32
        kinds[0] = kinds[16] = 0
        if with_sound:
            place = 16 | ENDPOINT & 15
            kinds[place], intervals[place], interfaces[place], sizes[place] = 1, 1, 1, PACKET_BYTES
        self._send(ENDPOINTS, struct.pack("<32B32B32B32H", *kinds, *intervals, *interfaces, *sizes))

    def _answer(self) -> None:
        self._connect()
        self._send(HELLO, struct.pack("<64sI", b"Project Rust test", FEATURES))
        self._tell_endpoints(False)
        nothing = bytes(30)
        self._send(INTERFACES, struct.pack("<I", 2) + bytes([0, 1]) + nothing + bytes([1, 1]) + nothing
                   + bytes([1, 2]) + nothing + bytes(32))
        full_speed = 1
        self._send(CONNECT, struct.pack("<BBBBHH", full_speed, 0, 0, 0, 0x1234, 0x5678))
        _, length, _ = struct.unpack("<III", self._read(12))
        self._read(length)
        while True:
            kind, length, number = struct.unpack("<IIQ", self._read(16))
            body = self._read(length)
            if kind == SET_CONFIGURATION:
                self._send(CONFIGURATION_STATUS, bytes([0, body[0]]), number)
            elif kind == SET_SETTING:
                self._tell_endpoints(body[1] == 1)
                self._send(SETTING_STATUS, bytes([0, *body[:2]]), number)
            elif kind == START_SOUND:
                self._send(SOUND_STATUS, bytes([0, body[0]]), number)
                self._speaks.set()
            elif kind == STOP_SOUND:
                self._speaks.clear()
                self._send(SOUND_STATUS, bytes([0, body[0]]), number)
            elif kind == CONTROL:
                self._control(number, body)

    def _control(self, number: int, body: bytes) -> None:
        endpoint, request, target, _, value, index, length = struct.unpack("<BBBBHHH", body[:10])
        answer, status = b"", 0
        if (target, request) == (0x80, 6):
            answer = {1: DEVICE, 2: CONFIGURATION}.get(value >> 8, b"")[:length]
            status = 0 if answer else STALLED
        elif target & 0x80:
            status = STALLED
        elif body[10:] != RATE.to_bytes(3, "little") or index != ENDPOINT:
            status = STALLED  # The only thing to set is its rate.
        # When it takes data, the length says how much of it.
        size = len(answer) if target & 0x80 else length
        self._send(CONTROL, struct.pack("<BBBBHHH", endpoint, request, target, status, value, index, size) + answer,
                   number)

    def _speak(self) -> None:
        packet = 0
        while not self._ended.is_set():
            self._speaks.wait()
            start, sent = time.monotonic(), 0
            while self._speaks.is_set() and not self._ended.is_set():
                due = int((time.monotonic() - start) * 1000)
                # After a long pause of this program the rest is lost, as with a real one.
                while sent <= due:
                    if due - sent < 20:
                        self._send(SOUND, struct.pack("<BBH", ENDPOINT, 0, FRAMES_IN_PACKET * 2)
                                   + frames(packet * FRAMES_IN_PACKET), packet)
                    packet += 1
                    sent += 1
                time.sleep(0.0005)
