"""
Hardware-free tests for btlejack.pcap writers.

Writers put their bytes in an internal BytesIO/StringIO when constructed with
output=None (the current source opens a real file for any non-None output),
so we construct with output=None and read writer.output.
"""
import json
from io import StringIO
from struct import pack, unpack

import pytest

from btlejack.dissect.att import WriteRequest
from btlejack.dissect.l2cap import L2CAP
from btlejack.pcap import (
    JsonLinesWriter,
    PcapBlePHDRWriter,
    PcapBleWriter,
    PcapNordicTapWriter,
)

# 10-byte capture metadata header (channel/rssi/etc.); opaque at this layer.
_META = bytes(10)


# A BLE LL data PDU: 2-byte LL header + L2CAP(ATT WriteRequest handle 0x21 value 0x01).
def _ll_pdu_with_att():
    att = WriteRequest(0x0021, b'\x01').to_bytes()          # \x12\x21\x00\x01
    frame = pack('<HH', len(att), L2CAP.ATT_PROTO) + att    # L2CAP frame
    return b'\x02\x08' + frame                              # 2-byte LL header + L2CAP


# The full captured frame as on_ll_packet delivers it to a writer (metadata + LL PDU).
def _ble_packet_with_att():
    return _META + _ll_pdu_with_att()


AA = 0x12345678


def test_pcap_ble_header_exact():
    w = PcapBleWriter(output=None)
    hdr = w.output.getvalue()
    magic, vmaj, vmin, tz, sig, snap, dlt = unpack('<IHHIIII', hdr[:24])
    assert magic == 0xa1b2c3d4
    assert (vmaj, vmin) == (2, 4)
    assert (tz, sig) == (0, 0)
    assert snap == 65535
    assert dlt == 251  # DLT_BLUETOOTH_LE_LL


def test_pcap_ble_payload_bytes():
    w = PcapBleWriter(output=None)
    pkt = bytes(range(20))
    payload = w.payload(AA, pkt)
    # aa (LE) + packet[10:] + 3 fake CRC bytes
    assert payload == AA.to_bytes(4, 'little') + pkt[10:] + b'\x00\x00\x00'


def test_pcap_ble_write_packet_appends_record():
    w = PcapBleWriter(output=None)
    base = len(w.output.getvalue())
    pkt = bytes(range(20))
    w.write_packet(1, 2, AA, pkt)
    rec = w.output.getvalue()[base:]
    ts_sec, ts_usec, caplen, origlen = unpack('<IIII', rec[:16])
    payload = w.payload(AA, pkt)
    assert (ts_sec, ts_usec) == (1, 2)
    assert caplen == origlen == len(payload)
    assert rec[16:] == payload


def test_pcap_phdr_dlt_and_payload():
    w = PcapBlePHDRWriter(output=None)
    dlt = unpack('<IHHIIII', w.output.getvalue()[:24])[6]
    assert dlt == 256  # DLT_BLUETOOTH_LE_LL_WITH_PHDR

    pkt = bytes(range(20))
    payload = w.payload(AA, pkt)
    # 10-byte PHDR header then the LL-LL payload.
    chan, rssi1, rssi2, flags0, aa_field, flags = unpack('<BbbBIH', payload[:10])
    assert chan == pkt[2]
    assert rssi1 == -pkt[3]  # real capture RSSI, not a fixed -40 (#68)
    assert rssi2 == -100
    assert aa_field == AA
    assert flags == 0x813
    assert payload[10:] == AA.to_bytes(4, 'little') + pkt[10:] + b'\x00\x00\x00'


def test_nordic_dlt_and_small_payload():
    w = PcapNordicTapWriter(output=None)
    dlt = unpack('<IHHIIII', w.output.getvalue()[:24])[6]
    assert dlt == 272  # DLT_NORDIC_BLE

    pkt = bytes(range(20))
    payload = w.payload(AA, pkt)
    btlejack_id, board, pkt_size, prot, counter, event = unpack('<BBBBHB', payload[:7])
    payload_data = pkt[:10] + AA.to_bytes(4, 'little') + pkt[10:] + b'\x00\x00\x00'
    assert btlejack_id == 0xDC
    assert pkt_size == len(payload_data)  # not clamped for a small packet
    assert event == 0x06
    assert payload[7:] == payload_data


def test_nordic_large_packet_clamped_to_255():
    """A large packet's Nordic payload must be clamped to 255 bytes (pkt_size is
    packed as a single byte) and written without raising."""
    w = PcapNordicTapWriter(output=None)
    payload = w.payload(AA, bytes(300))
    _id, _board, pkt_size, _prot, _counter, _event = unpack('<BBBBHB', payload[:7])
    assert pkt_size == 255
    assert len(payload) == 7 + 255


# ---- JsonLinesWriter ----

def test_jsonl_keys_and_values_att():
    w = JsonLinesWriter(output=None)
    pkt = _ble_packet_with_att()
    w.write_packet(5, 500000, AA, pkt)
    lines = w.output.getvalue().splitlines()
    assert len(lines) == 1
    obj = json.loads(lines[0])
    assert set(obj) == {'ts', 'aa', 'channel', 'rssi', 'hex', 'att'}
    assert obj['ts'] == 5.5
    assert obj['aa'] == '0x12345678'
    assert obj['channel'] == 0   # metadata byte 2 (zeroed in the fixture)
    assert obj['rssi'] == 0      # -metadata byte 3
    assert obj['hex'] == _ll_pdu_with_att().hex()   # metadata stripped
    assert isinstance(obj['att'], dict)
    assert obj['att']['type'] == 'WriteRequest'


def test_jsonl_one_object_per_packet():
    w = JsonLinesWriter(output=None)
    pkt = _ble_packet_with_att()
    for i in range(3):
        w.write_packet(i, 0, AA + i, pkt)
    lines = w.output.getvalue().splitlines()
    assert len(lines) == 3
    for i, line in enumerate(lines):
        obj = json.loads(line)  # each line is a valid standalone JSON object
        assert obj['ts'] == float(i)


def test_jsonl_att_null_for_non_att():
    w = JsonLinesWriter(output=None)
    pdu = b'\xde\xad\xbe\xef\x00'          # LL PDU that is not L2CAP/ATT
    pkt = _META + pdu                      # full captured frame
    w.write_packet(0, 0, AA, pkt)
    obj = json.loads(w.output.getvalue().splitlines()[0])
    assert obj['att'] is None
    assert obj['hex'] == pdu.hex()         # metadata stripped


def test_jsonl_output_is_stringio_by_default():
    w = JsonLinesWriter(output=None)
    assert isinstance(w.output, StringIO)
    w.close()  # must not close/raise on the in-memory stream


# ---- jobs.split_channels (extracted channel-range helper) ----

@pytest.mark.parametrize('nb', [1, 2, 3, 5])
def test_split_channels_contiguous_non_overlapping_ends_at_37(nb):
    from btlejack.jobs import split_channels
    ranges = split_channels(nb)
    assert len(ranges) == nb
    assert ranges[0][0] == 0
    assert ranges[-1][1] == 37          # covers the full data-channel range
    for (_, stop), (nxt_start, _) in zip(ranges, ranges[1:]):
        assert stop == nxt_start        # contiguous, no gaps / overlaps
    for start, stop in ranges:
        assert start < stop             # every range is non-empty


def test_jsonl_channel_rssi_from_metadata():
    # channel = metadata byte 2, rssi = -(metadata byte 3) (#68).
    meta = bytes([0, 0, 17, 62]) + bytes(6)   # channel 17, rssi magnitude 62
    w = JsonLinesWriter(output=None)
    w.write_packet(1, 0, AA, meta + _ll_pdu_with_att())
    obj = json.loads(w.output.getvalue())
    assert obj['channel'] == 17
    assert obj['rssi'] == -62


def test_connection_sniffer_pcap_not_double_stripped():
    # Regression for #83: the -c path must hand the writer the FULL frame so
    # PcapBleWriter strips the 10-byte header exactly once, not twice.
    from btlejack.ui import CLIConnectionSniffer
    sniffer = object.__new__(CLIConnectionSniffer)   # bypass device init
    sniffer.output = PcapBleWriter(output=None)
    sniffer.access_address = AA
    pdu = _ll_pdu_with_att()
    pkt = type('P', (), {'data': _META + pdu})()
    sniffer.on_ll_packet(pkt)
    out = sniffer.output.output.getvalue()
    assert pdu in out            # LL PDU survives intact
    assert (_META + pdu) not in out   # metadata header was stripped
