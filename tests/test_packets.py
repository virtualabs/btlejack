"""Hardware-free tests for btlejack.packets (Packet framing + registry)."""
from struct import pack

import pytest

from btlejack.packets import (
    ConnectionRequestNotification,
    CrcNotification,
    NordicTapPacketNotification,
    Packet,
    PacketRegistry,
)

# --- Packet.toBytes / fromBytes round-trip + crc -----------------------------

def test_tobytes_frombytes_roundtrip():
    pkt = Packet(Packet.OP_VERSION, bytes([0x02, 0x01]), Packet.F_CMD)
    raw = pkt.toBytes()
    out = Packet.fromBytes(raw)
    assert out is not None
    assert out.operation == pkt.operation
    assert out.flags == pkt.flags
    assert bytes(out.data) == bytes(pkt.data)


def test_tobytes_structure_and_crc():
    pkt = Packet(0x0A, bytes([0xAA, 0xBB]), 0x01)
    raw = pkt.toBytes()
    assert raw[0] == 0xBC                      # magic
    assert raw[1] == (0x0A | (0x01 << 4))      # op | flags
    # crc is xor of everything but the trailing crc byte
    assert raw[-1] == Packet.crc(raw[:-1])


def test_empty_payload_roundtrip():
    raw = Packet(Packet.OP_RESET, bytes([]), Packet.F_CMD).toBytes()
    out = Packet.fromBytes(raw)
    assert out is not None
    assert bytes(out.data) == b''


# --- fromBytes guards (no crashes, return None) ------------------------------

@pytest.mark.parametrize("buf", [None, b'', b'\xbc', b'\xbc\x01\x00\x00'])
def test_frombytes_short_or_none_returns_none(buf):
    assert Packet.fromBytes(buf) is None


def test_frombytes_bad_magic_returns_none():
    raw = bytearray(Packet(Packet.OP_RESET, bytes([]), Packet.F_CMD).toBytes())
    raw[0] = 0x00  # clobber magic
    assert Packet.fromBytes(bytes(raw)) is None


def test_frombytes_bad_crc_returns_none():
    raw = bytearray(Packet(Packet.OP_RESET, bytes([1, 2, 3]), Packet.F_CMD).toBytes())
    raw[-1] ^= 0xFF  # corrupt crc
    assert Packet.fromBytes(bytes(raw)) is None


def test_frombytes_size_mismatch_returns_none():
    # Claim a 5-byte payload but supply only the header + crc; recompute crc so
    # the size check (not the crc check) is what rejects it.
    buf = bytearray([0xBC, 0x01, 0x05, 0x00])
    buf.append(Packet.crc(bytes(buf)))
    assert Packet.fromBytes(bytes(buf)) is None


# --- PacketRegistry.decode ---------------------------------------------------

def test_decode_maps_registered_subclass():
    raw = CrcNotification(0x12345678, 0xAABBCC).toBytes()
    pkt = Packet.fromBytes(raw)
    decoded = PacketRegistry.decode(pkt)
    assert isinstance(decoded, CrcNotification)
    assert decoded.access_address == 0x12345678
    assert decoded.crc == 0xAABBCC


def test_decode_leaves_unregistered_unchanged():
    # op 0x0D (OP_DEBUG) with F_CMD flag is not a registered (op,flags) combo.
    pkt = Packet(0x0D, bytes([1, 2, 3]), Packet.F_CMD)
    decoded = PacketRegistry.decode(pkt)
    assert decoded is pkt


# --- ConnectionRequestNotification.from_raw ----------------------------------

def _craft_conn_req():
    """36-byte CONNECT_IND-style payload the from_raw parser expects."""
    data = bytearray(36)
    data[0] = 0xC0            # header flags (high nibble kept)
    data[1] = 0x22            # mandatory length marker
    data[2:8] = bytes(range(0x10, 0x16))   # InitA
    data[8:14] = bytes(range(0x20, 0x26))  # AdvA
    data[14:18] = pack('<I', 0x8E89BED6)   # access address
    data[18:21] = bytes([0x55, 0x66, 0x77])  # crc init (LE 3 bytes)
    data[21] = 0x03          # win size
    data[22:24] = pack('<H', 0x0004)        # win offset
    data[24:26] = pack('<H', 0x0027)        # hop interval
    data[26:28] = pack('<H', 0x0000)        # latency
    data[28:30] = pack('<H', 0x0048)        # timeout
    data[30:35] = bytes([0xFF, 0xFF, 0xFF, 0xFF, 0x1F])  # channel map
    data[35] = 0x0D | 0xE0   # hop increment in low 5 bits, junk in high bits
    return bytes(data)


def test_conn_req_field_extraction():
    pkt = Packet(Packet.N_CONN_REQ, _craft_conn_req(), Packet.F_NOTIFICATION)
    cr = ConnectionRequestNotification.from_raw(pkt)
    assert cr is not None
    assert cr.hdr_flags == 0xC0
    assert cr.inita == bytes(range(0x10, 0x16))
    assert cr.adva == bytes(range(0x20, 0x26))
    assert cr.access_address == 0x8E89BED6
    assert cr.crc_init == (0x55 | (0x66 << 8) | (0x77 << 16))
    assert cr.win_size == 0x03
    assert cr.win_offset == 0x0004
    assert cr.hop_interval == 0x0027
    assert cr.latency == 0x0000
    assert cr.timeout == 0x0048
    assert cr.channel_map == bytes([0xFF, 0xFF, 0xFF, 0xFF, 0x1F])
    assert cr.hop_increment == 0x0D  # masked to low 5 bits


@pytest.mark.parametrize("data", [
    b'',
    b'\x00' * 35,                       # too short
    bytes([0x00, 0x21]) + b'\x00' * 34,  # right length, wrong marker byte
])
def test_conn_req_short_or_bad_returns_none(data):
    pkt = Packet(Packet.N_CONN_REQ, data, Packet.F_NOTIFICATION)
    assert ConnectionRequestNotification.from_raw(pkt) is None


# --- NordicTapPacketNotification.from_raw ------------------------------------

def test_nordic_tap_header_and_payload():
    header = pack('<BBB', 10, 0x01, 37)       # header_len, flags, channel
    meta = pack('<BHI', 0x2A, 0x1234, 0x89ABCDEF)  # rssi, event_counter, delta
    payload = b'\xde\xad\xbe\xef'
    raw = header + meta + payload
    pkt = Packet(Packet.N_PACKET_NORDIC, raw, Packet.F_NOTIFICATION)
    ntp = NordicTapPacketNotification.from_raw(pkt)
    assert ntp.header_len == 10
    # NOTE: the nordic header 'flags' byte is parsed but then overwritten by the
    # base Packet.__init__ to F_NOTIFICATION, so ntp.flags is the packet flags.
    assert ntp.flags == Packet.F_NOTIFICATION
    assert ntp.channel == 37
    assert ntp.rssi == 0x2A
    assert ntp.event_counter == 0x1234
    assert ntp.delta == 0x89ABCDEF
    assert ntp.payload == payload
