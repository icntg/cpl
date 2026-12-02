"""identity.py - base32x encoding and the 12-byte ObjectId generator.

It is the Python counterpart of the C++ header ccl/cpp/utility/identity.hpp (namespace
cpl::identity) and of the Go module cgl/identity: the three give the same bytes for the same
input, and the ids that they generate on one machine carry the same host fingerprint.

base32x
    The alphabet is 0-9 and A-Z without the four easily confused characters I, L, O and V
    (exactly 32 symbols). The four removed characters act as padding markers: they are not in
    the alphabet, so decoding is unambiguous.
        I = pad 1 bit, L = pad 2 bit, O = pad 3 bit, V = pad 4 bit
    - base32x_encode encodes from left to right (high bits aligned). A tail shorter than
      5 bits ends with a padding marker, and base32x_decode restores the input completely.
    - base32x_encode_for_id encodes from right to left (low bits aligned). The gap falls on
      the padding at the left. This gives a stable encoding for fixed-length ids: a 12-byte
      ObjectId becomes 20 characters. base32x_decode does not read this output, because it
      recognizes padding on the right only.

ObjectId
    12 bytes: | TIMESTAMP (4) | MACHINE (3) | PID (2) | COUNTER (3) |
    - TIMESTAMP: Unix seconds, big endian.
    - MACHINE: the first 3 bytes of the SHA256 of the sorted MAC list (comma-joined). Without
      a MAC it is SHA256(host name)[:3], and it is random when there is no host name either.
    - PID: big endian. The value 1 (the init process of a container) is replaced by a random
      value.
    - COUNTER: a process-wide counter that starts from system randomness, big endian.

A codec function raises Base32xError, which is a ValueError as well, when its input is at fault.
"""

from __future__ import annotations

import hashlib
import os
import socket
import struct
import sys
import threading
import time

BASE32X_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTUWXYZ"
# Index + 1 is the number of padding bits that the marker stands for.
BASE32X_PADDING = "ILOV"
OBJECTID_SIZE = 12


# ===========================================================================
# Exception hierarchy
# ===========================================================================


class IdentityError(Exception):
    """Base class for the errors of this module."""


class Base32xError(IdentityError, ValueError):
    """A base32x function received input that it cannot work on."""


class Base32xNoDataError(Base32xError):
    """The input is empty."""


class Base32xInvalidCharacterError(Base32xError):
    """Decoding met a character that is neither in the alphabet nor a padding marker at the end."""


class Base32xPaddingMismatchError(Base32xError):
    """The input holds padding only, or the bits that are left after the padding do not make
    whole bytes."""


# ===========================================================================
# base32x
# ===========================================================================

# _decode_table maps the code of a character to its value in the alphabet, or to -1.
_decode_table = [-1] * 128
for _index, _char in enumerate(BASE32X_ALPHABET):
    _decode_table[ord(_char)] = _index
del _index, _char


def _as_bytes(data, name):
    """Returns data as bytes. A str is not accepted: the codec functions encode bytes, not text."""
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise TypeError("%s must be a bytes-like object, not %s" % (name, type(data).__name__))


def base32x_encode(data, with_padding=True) -> str:
    """Encodes bytes from left to right (high bits aligned).

    with_padding: when the bit length of data is not a multiple of 5, the output ends with one
    padding marker. The marker tells how many bits of the last character are padding.
    base32x_decode reads the output completely.
    Raises Base32xNoDataError when data is empty.
    """
    raw = _as_bytes(data, "data")
    if not raw:
        raise Base32xNoDataError("base32x_encode: data is empty")
    out = []
    acc = 0    # the bits that are not encoded yet; the lowest bit is the newest
    nbits = 0  # the number of those bits
    for byte in raw:
        acc = (acc << 8) | byte
        nbits += 8
        while nbits >= 5:
            nbits -= 5
            out.append(BASE32X_ALPHABET[(acc >> nbits) & 0x1F])
            acc &= (1 << nbits) - 1
    if nbits != 0:
        # A tail shorter than 5 bits: zero bits fill the rest of the character.
        out.append(BASE32X_ALPHABET[(acc << (5 - nbits)) & 0x1F])
        if with_padding:
            out.append(BASE32X_PADDING[4 - nbits])
    return "".join(out)


def base32x_encode_for_id(data, with_padding=False) -> str:
    """Encodes bytes from right to left (low bits aligned), for ids of a fixed length.

    The low-bit alignment makes the output of a fixed-length id equally long, and it puts the
    low bytes at the end of the encoding: when zero bytes are added at the high end of the id,
    the output keeps its common suffix.
    with_padding: when the bit length of data is not a multiple of 5, one padding marker stands
    at the head of the output. A 12-byte ObjectId (96 bits) needs no marker.
    base32x_decode does not read this output, because it recognizes padding on the right only.
    Raises Base32xNoDataError when data is empty.
    """
    raw = _as_bytes(data, "data")
    if not raw:
        raise Base32xNoDataError("base32x_encode_for_id: data is empty")
    out = []  # built from the right to the left; reversed at the end
    acc = 0
    nbits = 0
    for byte in reversed(raw):
        acc |= byte << nbits
        nbits += 8
        while nbits >= 5:
            out.append(BASE32X_ALPHABET[acc & 0x1F])
            acc >>= 5
            nbits -= 5
    if nbits != 0:
        # A head shorter than 5 bits: zero bits fill the rest of the character, on the left.
        out.append(BASE32X_ALPHABET[acc & 0x1F])
        if with_padding:
            out.append(BASE32X_PADDING[4 - nbits])
    out.reverse()
    return "".join(out)


def base32x_decode(text) -> bytes:
    """Decodes the output of base32x_encode, with or without its padding marker.

    text can be str, bytes or bytearray.
    Raises Base32xNoDataError when text is empty, Base32xInvalidCharacterError when a character
    is neither in the alphabet nor a padding marker at the end, and
    Base32xPaddingMismatchError when the padding bits do not complete whole bytes.
    """
    values = text if isinstance(text, str) else _as_bytes(text, "text")
    if not values:
        raise Base32xNoDataError("base32x_decode: text is empty")
    # The last character is a padding marker when it is one of I L O V: they are not in the
    # alphabet, so this is unambiguous.
    padding_bits = 0
    data = values
    last = values[-1]
    if isinstance(last, str):
        last = ord(last)
    if last < 128 and chr(last) in BASE32X_PADDING:
        padding_bits = BASE32X_PADDING.index(chr(last)) + 1
        data = values[:-1]
        if not data:
            raise Base32xPaddingMismatchError("base32x_decode: padding only")
    data_bits = len(data) * 5 - padding_bits
    if data_bits % 8 != 0:
        raise Base32xPaddingMismatchError(
            "base32x_decode: %d data bits are not whole bytes" % data_bits)
    out = bytearray()
    acc = 0
    nbits = 0
    for index, item in enumerate(data):
        code = ord(item) if isinstance(item, str) else item
        value = _decode_table[code] if code < 128 else -1
        if value < 0:
            raise Base32xInvalidCharacterError(
                "base32x_decode: invalid character %r at index %d" % (item, index))
        acc = (acc << 5) | value
        nbits += 5
        if nbits >= 8:
            nbits -= 8
            out.append((acc >> nbits) & 0xFF)
            acc &= (1 << nbits) - 1
    # The bits that are left are the padding bits. They are not checked, as in the C++ layer.
    return bytes(out)


# ===========================================================================
# ObjectId
# ===========================================================================


def _hash3(data: bytes) -> bytes:
    """Returns the first 3 bytes of the SHA256 of data (the host fingerprint)."""
    return hashlib.sha256(data).digest()[:3]


def _object_id_pid() -> int:
    """Returns the 2 bytes of the process id, or a random value for process 1.

    Process 1 is the init process of a container. A random value keeps the ids of the containers
    of one host apart.
    """
    pid = os.getpid()
    if pid > 1:
        return pid & 0xFFFF
    return struct.unpack(">H", os.urandom(2))[0]


def _machine_fingerprint() -> bytes:
    """Returns the 3 bytes that tell one machine from another.

    1. The first 3 bytes of the SHA256 of the sorted MAC list (comma-joined).
    2. The same of the host name, when no MAC can be read.
    3. Random bytes, when there is no host name either.
    The C++ layer and the Go module derive the fingerprint in the same way.
    """
    macs = _collect_macs()
    if macs:
        macs.sort()
        return _hash3(",".join(macs).encode("ascii"))
    try:
        host = os.fsencode(socket.gethostname())
    except (OSError, UnicodeError):
        host = b""
    if host:
        return _hash3(host)
    return os.urandom(3)


def _collect_macs():
    """Returns the hardware addresses of the network interfaces, or [] where they cannot be read.

    The addresses come from the same system data that the C++ layer reads: getifaddrs on Linux,
    GetAdaptersInfo on Windows. On the other systems the C++ layer reads no MAC, so the host
    name is used there.
    """
    if sys.platform == "linux":
        return _macs_linux()
    if sys.platform == "win32":
        return _macs_windows()
    return []


def _macs_linux():
    """Returns the hardware addresses of the interfaces through getifaddrs (AF_PACKET).

    An interface without a link-layer address has the length 0. sll_addr holds 8 bytes at most.
    """
    try:
        import ctypes
    except ImportError:
        return []

    class SockaddrLl(ctypes.Structure):
        _fields_ = [
            ("sll_family", ctypes.c_uint16),
            ("sll_protocol", ctypes.c_uint16),
            ("sll_ifindex", ctypes.c_int32),
            ("sll_hatype", ctypes.c_uint16),
            ("sll_pkttype", ctypes.c_uint8),
            ("sll_halen", ctypes.c_uint8),
            ("sll_addr", ctypes.c_uint8 * 8),
        ]

    class Ifaddrs(ctypes.Structure):
        pass

    Ifaddrs._fields_ = [
        ("ifa_next", ctypes.POINTER(Ifaddrs)),
        ("ifa_name", ctypes.c_char_p),
        ("ifa_flags", ctypes.c_uint),
        ("ifa_addr", ctypes.POINTER(SockaddrLl)),
        ("ifa_netmask", ctypes.c_void_p),
        ("ifa_dstaddr", ctypes.c_void_p),
        ("ifa_data", ctypes.c_void_p),
    ]

    af_packet = 17  # sys/socket.h of Linux
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        getifaddrs = libc.getifaddrs
        freeifaddrs = libc.freeifaddrs
    except (OSError, AttributeError):
        return []
    getifaddrs.argtypes = [ctypes.POINTER(ctypes.POINTER(Ifaddrs))]
    getifaddrs.restype = ctypes.c_int
    freeifaddrs.argtypes = [ctypes.POINTER(Ifaddrs)]
    freeifaddrs.restype = None

    head = ctypes.POINTER(Ifaddrs)()
    if getifaddrs(ctypes.byref(head)) != 0:
        return []
    try:
        macs = []
        entry = head
        while entry:
            address = entry.contents.ifa_addr
            if address:
                ll = address.contents
                if ll.sll_family == af_packet and ll.sll_halen != 0:
                    length = min(ll.sll_halen, 8)
                    macs.append(bytes(ll.sll_addr[:length]).hex(":"))
            entry = entry.contents.ifa_next
        return macs
    finally:
        freeifaddrs(head)


def _macs_windows():
    """Returns the hardware addresses of the adapters through GetAdaptersInfo (iphlpapi)."""
    try:
        import ctypes
    except ImportError:
        return []

    class IpAdapterInfo(ctypes.Structure):
        pass

    # The fields of IP_ADAPTER_INFO up to Address; the rest of the structure is not read.
    # iptypes.h sizes the two text fields with 4 bytes more than their maximum lengths.
    IpAdapterInfo._fields_ = [
        ("Next", ctypes.POINTER(IpAdapterInfo)),
        ("ComboIndex", ctypes.c_uint32),
        ("AdapterName", ctypes.c_char * (256 + 4)),    # MAX_ADAPTER_NAME_LENGTH + 4
        ("Description", ctypes.c_char * (128 + 4)),    # MAX_ADAPTER_DESCRIPTION_LENGTH + 4
        ("AddressLength", ctypes.c_uint32),
        ("Address", ctypes.c_uint8 * 8),               # MAX_ADAPTER_ADDRESS_LENGTH
    ]

    error_buffer_overflow = 111
    error_no_data = 232
    try:
        get_adapters_info = ctypes.WinDLL("iphlpapi", use_last_error=True).GetAdaptersInfo
    except (OSError, AttributeError):
        return []
    get_adapters_info.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
    get_adapters_info.restype = ctypes.c_ulong

    # The call with an empty buffer returns ERROR_BUFFER_OVERFLOW and the size that is needed.
    size = ctypes.c_ulong(0)
    code = get_adapters_info(None, ctypes.byref(size))
    if code == 0 or code == error_no_data:
        return []
    # The list can grow between the two calls; a new ERROR_BUFFER_OVERFLOW brings a new size.
    for _ in range(3):
        if code != error_buffer_overflow or size.value == 0:
            return []
        buffer = ctypes.create_string_buffer(size.value)
        code = get_adapters_info(buffer, ctypes.byref(size))
        if code == 0:
            macs = []
            entry = ctypes.cast(buffer, ctypes.POINTER(IpAdapterInfo))
            while entry:
                info = entry.contents
                if info.AddressLength != 0:
                    length = min(info.AddressLength, 8)
                    macs.append(bytes(info.Address[:length]).hex(":"))
                entry = info.Next
            return macs
    return []


class _ObjectIDState:
    """The process-wide state of the ObjectId generator: the counter and the host fingerprint."""

    __slots__ = ("lock", "counter", "machine")

    def __init__(self):
        # The counter starts from system randomness, big endian. The first id gets (seed + 1) & 0xffffff.
        self.counter = struct.unpack(">I", os.urandom(4))[0]
        self.machine = _machine_fingerprint()
        self.lock = threading.Lock()


_state = None
_state_lock = threading.Lock()


def _object_id_state() -> _ObjectIDState:
    """Returns the process-wide state. It is created on the first call."""
    global _state
    if _state is None:
        with _state_lock:
            if _state is None:
                _state = _ObjectIDState()
    return _state


def new_object_id() -> bytes:
    """Generates a 12-byte ObjectId (see the module docstring for the layout). Thread safe."""
    state = _object_id_state()
    with state.lock:
        state.counter = (state.counter + 1) & 0xFFFFFF
        counter = state.counter
    # The process id is read on every call: a child that a fork created must not go on using the
    # process id of its parent.
    pid = _object_id_pid()
    return (struct.pack(">I", int(time.time()) & 0xFFFFFFFF) + state.machine
            + struct.pack(">H", pid) + counter.to_bytes(3, "big"))


def new_encoded_object_id() -> str:
    """Generates an ObjectId and returns it as 20 base32x characters, without padding."""
    return base32x_encode_for_id(new_object_id())
