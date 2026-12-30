"""Hardware-free tests for btlejack.dissect (ATT / L2CAP / UUID)."""
import pytest

from btlejack.dissect.att import (
    ATT,
    UUID,
    ErrorResponse,
    ExchangeMtuRequest,
    ExchangeMtuResponse,
    FindInformationRequest,
    FindInformationResponse,
    HandleValueIndication,
    HandleValueNotification,
    ReadBlobRequest,
    ReadBlobResponse,
    ReadByGroupTypeResponse,
    ReadByTypeResponse,
    ReadRequest,
    ReadResponse,
    UnknownAttribute,
    WriteCommand,
    WriteRequest,
)
from btlejack.dissect.l2cap import L2CAP, L2CAPException

# --- ATT opcode round-trips --------------------------------------------------

@pytest.mark.parametrize("attr", [
    WriteRequest(0x0021, b'\x01\x02'),
    WriteCommand(0x0021, b'\x01\x02'),
    ReadRequest(0x0021),
    ReadResponse(b'hello'),
    ExchangeMtuRequest(185),
    ExchangeMtuResponse(185),
    ErrorResponse(0x08, 0x0010, 0x0a),
    FindInformationRequest(1, 0xFFFF),
    FindInformationResponse(1, b'\x01\x00\x00\x28'),
    HandleValueNotification(0x0021, b'\xaa\xbb'),
    HandleValueIndication(0x0021, b'\xaa\xbb'),
    ReadBlobRequest(0x0021, 4),
    ReadBlobResponse(b'blobdata'),
])
def test_att_roundtrip(attr):
    raw = attr.to_bytes()
    decoded = ATT.from_bytes(raw)
    assert decoded.payload.to_bytes() == raw
    assert type(decoded.payload) is type(attr)


def test_att_opcode_preserved():
    assert ATT.from_bytes(WriteCommand(1, b'\x00').to_bytes()).payload.opcode == 0x52
    assert ATT.from_bytes(ReadRequest(1).to_bytes()).payload.opcode == 0x0A


def test_att_flagged_opcode_resolves_via_masking():
    # 0x4A = ReadRequest (0x0A) with the command bit (0x40) set: not registered
    # as a full opcode, so it must resolve via the `opcode & 0x3F` fallback
    # rather than degrading to UnknownAttribute.
    decoded = ATT.from_bytes(bytes([0x4A, 0x21, 0x00]))
    assert type(decoded.payload) is ReadRequest
    assert not isinstance(decoded.payload, UnknownAttribute)
    assert decoded.payload.handle == 0x0021


# --- ReadByType / ReadByGroupType element counting ---------------------------

def test_read_by_type_response_element_count():
    # length byte = 7, three 7-byte element records
    recs = [bytes(range(i, i + 7)) for i in range(3)]
    raw = bytes([0x09, 7]) + b''.join(recs)
    resp = ReadByTypeResponse.from_bytes(raw)
    assert resp.length == 7
    assert len(resp.attr_datas) == 3
    assert resp.attr_datas[0] == recs[0]
    # round-trip
    assert resp.to_bytes() == raw


def test_read_by_group_type_response_element_count():
    recs = [bytes(range(i, i + 6)) for i in range(2)]
    raw = bytes([0x11, 6]) + b''.join(recs)
    resp = ReadByGroupTypeResponse.from_bytes(raw)
    assert resp.length == 6
    assert len(resp.attr_datas) == 2
    assert resp.to_bytes() == raw


@pytest.mark.parametrize("cls,opcode", [
    (ReadByTypeResponse, 0x09),
    (ReadByGroupTypeResponse, 0x11),
])
def test_read_by_type_length_zero_safe(cls, opcode):
    # length==0 must not divide-by-zero / crash
    resp = cls.from_bytes(bytes([opcode, 0]))
    assert resp.attr_datas == []
    assert resp.length == 0


# --- L2CAP -------------------------------------------------------------------

def test_l2cap_att_roundtrip():
    att = ATT(WriteRequest(0x0021, b'\x01'))
    l2 = L2CAP(att)
    raw = l2.to_bytes()
    out = L2CAP.from_bytes(raw)
    # nesting contract: L2CAP.payload is ATT whose payload is the Attribute
    assert isinstance(out.payload, ATT)
    assert isinstance(out.payload.payload, WriteRequest)
    assert out.payload.payload.handle == 0x0021
    assert out.to_bytes() == raw


def test_l2cap_non_att_raises():
    # proto field != ATT_PROTO (0x4)
    from struct import pack
    raw = pack('<HH', 2, 0x0006) + b'\x00\x00'
    with pytest.raises(L2CAPException):
        L2CAP.from_bytes(raw)


# --- UUID --------------------------------------------------------------------

def test_uuid_2byte_stringify_and_name():
    u = UUID(bytes([0x00, 0x18]))
    assert u.size == 2
    assert u._hex() == '1800'
    assert u.name == 'Generic Access'
    assert str(u) == 'Generic Access (1800)'


def test_uuid_2byte_unknown_name():
    u = UUID(bytes([0x34, 0x12]))
    assert u.name is None
    assert str(u) == '1234'


def test_uuid_16byte_stringify():
    raw = bytes(range(16))
    u = UUID(raw)
    assert u.size == 16
    assert u.name is None  # only 16-bit UUIDs resolve
    assert u._hex() == ''.join('%02x' % c for c in raw[::-1])


def test_uuid_from_bytes_guard():
    assert UUID.from_bytes(bytes([0x00, 0x18])) is not None
    assert UUID.from_bytes(bytes(range(16))) is not None
    assert UUID.from_bytes(b'\x00\x01\x02') is None  # bad length


# --- crash-safe decode -------------------------------------------------------

def test_decode_unknown_opcode_is_unknownattribute():
    raw = b'\xff\x01\x02\x03'
    decoded = ATT.from_bytes(raw)
    assert isinstance(decoded.payload, UnknownAttribute)
    assert decoded.payload.to_bytes() == raw  # lossless


def test_decode_empty_is_unknownattribute():
    decoded = ATT.from_bytes(b'')
    assert isinstance(decoded.payload, UnknownAttribute)
    assert decoded.payload is not None


def test_decode_truncated_is_safe():
    # truncated WriteRequest (opcode only, no handle) must not raise
    decoded = ATT.from_bytes(b'\x12')
    assert decoded.payload is not None
    assert isinstance(decoded.payload, UnknownAttribute)


def test_decode_garbage_never_raises():
    for raw in (b'\x08\x01', b'\x09', b'\x11\x05\x00', b'\x04\x00'):
        decoded = ATT.from_bytes(raw)
        assert decoded.payload is not None
