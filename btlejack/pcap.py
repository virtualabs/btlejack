"""
Quick'n'dirty Pcap module

This module only provides a specific class able to write
PCAP files with Bluetooth Low Energy Link Layer.
"""
import json
import os
from io import BytesIO, StringIO
from struct import pack

from btlejack.dissect.l2cap import L2CAP


class FifoError(Exception):
    def __init__(self, message="FIFO error"):
        super().__init__(message)


class PcapBleWriter(object):
    """
    PCAP BLE Link-layer writer.
    """

    DLT =  251  # DLT_BLUETOOTH_LE_LL

    def __init__(self, output=None, fifo=None):
        # open stream
        if output is None:
            self.output = BytesIO()
        else:
            self.output = open(output,'wb')

        # open fifo if required
        if fifo is None:
            self.fifo = None
        else:
            # os.mkfifo does not exist on Windows.
            if not hasattr(os, 'mkfifo'):
                raise FifoError('FIFO unsupported on this platform')
            try:
                # check if fifo already exists
                if not os.path.exists(fifo):
                    os.mkfifo(fifo)
                print('[i] Waiting for wireshark ...')
                self.fifo = open(fifo, 'wb')
            except (OSError, AttributeError) as e:
                raise FifoError() from e

        # write headers
        self.write_header()

    def write_fifo(self, data):
        """
        Write data to fifo, if a fifo has been specified.
        """
        if self.fifo is not None:
            self.fifo.write(data)

    def flush_fifo(self):
        """
        Flush fifo if a fifo has been specified.
        """
        if self.fifo is not None:
            self.fifo.flush()

    def write_header(self):
        """
        Write PCAP header.
        """
        header = pack(
            '<IHHIIII',
            0xa1b2c3d4,
            2,
            4,
            0,
            0,
            65535,
            self.DLT
        )
        self.output.write(header)
        self.write_fifo(header)

    def write_packet_header(self, ts_sec, ts_usec, packet_size):
        """
        Write packet header
        """
        pkt_header = pack(
            '<IIII',
            ts_sec,
            ts_usec,
            packet_size,
            packet_size
        )
        self.output.write(pkt_header)
        self.write_fifo(pkt_header)

    def payload(self, aa: int, packet: bytes) -> bytes:
        """
        Generates Bluetooth LE LL packet format.
        You must override this method for every inherited
        writer classes.
        """
        return pack('<I', aa) + packet[10:]+ pack('<BBB',0,0,0) # fake CRC for now

    def write_packet(self, ts_sec: int, ts_usec: int, aa: int, packet: bytes) -> None:
        """
        Add packet to PCAP output.

        Basically, generates payload and encapsulates in a header.
        """
        payload = self.payload(aa, packet)
        self.write_packet_header(ts_sec, ts_usec, len(payload))
        self.output.write(payload)
        self.write_fifo(payload)
        self.flush_fifo()

    def close(self):
        """
        Close PCAP.
        """
        if not isinstance(self.output, BytesIO):
            self.output.close()
        if self.fifo is not None:
            self.fifo.close()

class PcapBlePHDRWriter(PcapBleWriter):
    """
    PCAP BLE Link-layer with PHDR.
    """
    DLT = 256 # DLT_BLUETOOTH_LE_LL_WITH_PHDR

    def __init__(self, output=None, fifo=None):
        super().__init__(output=output, fifo=fifo)

    def payload(self, aa, packet):
        """
        Generate payload with specific header.
        """
        # packet[3] is the capture RSSI magnitude; report it as negative dBm
        # instead of a fixed -40 (issue #68). Clamp to the signed-byte floor.
        rssi = -packet[3] if len(packet) > 3 else -40
        if rssi < -128:
            rssi = -128
        payload_header = pack(
            '<BbbBIH',
            packet[2],
            rssi,
            -100,
            0,
            aa,
            0x813
        )
        payload_data = pack('<I', aa) + packet[10:] + pack('<BBB', 0, 0, 0)
        return payload_header + payload_data


class PcapNordicTapWriter(PcapBleWriter):
    """
    PCAP BLE Link-layer writer.
    """

    DLT = 272 # DLT_NORDIC_BLE
    BTLEJACK_ID = 0xDC

    def __init__(self, output=None, fifo=None):
        super().__init__(output=output, fifo=fifo)
        self.pkt_counter = 0

    def payload(self, aa, packet):
        """
        Create payload with Nordic Tap header.
        """
        payload_data = packet[:10] + pack('<I', aa) + packet[10:]
        payload_data += pack('<BBB', 0, 0, 0)
        pkt_size = len(payload_data)
        if pkt_size > 255:
            # pkt_size is packed as a single byte below; cap at 255 and
            # truncate the payload to match (payload_data[:pkt_size]).
            pkt_size = 255

        payload_header = pack(
            '<BBBBHB',
            self.BTLEJACK_ID,
            6,
            pkt_size,
            1,
            self.pkt_counter,
            0x06 # EVENT_PACKET
        )

        return payload_header + payload_data[:pkt_size]


def _att_to_dict(attr) -> dict:
    """
    Convert a dissected ATT Attribute into a JSON-serializable dict.
    """
    out = {'type': type(attr).__name__, 'opcode': getattr(attr, 'opcode', None)}
    for key, value in vars(attr).items():
        if key == 'opcode':
            continue
        if isinstance(value, (bytes, bytearray)):
            out[key] = value.hex()
        elif isinstance(value, (int, str)) or value is None:
            out[key] = value
        else:
            out[key] = str(value)
    return out


def _dissect_att(packet: bytes):
    """
    Best-effort ATT dissection of a BLE LL data PDU payload.

    The LL PDU is `packet`; its 2-byte LL header precedes the L2CAP frame,
    so L2CAP starts at offset 2. Returns a dict or None (never raises).
    """
    try:
        att = L2CAP.from_bytes(packet[2:]).payload
        if att is None or att.payload is None:
            return None
        return _att_to_dict(att.payload)
    except Exception:
        # Arbitrary/encrypted bytes must never crash the writer.
        return None


class JsonLinesWriter(object):
    """
    JSON Lines writer: one JSON object per captured packet, per line.

    Implements the writer interface (write_packet/payload/close). Unlike the
    PCAP writers it is not tied to a DLT; it emits structured JSON instead.
    """

    def __init__(self, output=None):
        if output is None:
            self.output = StringIO()
        else:
            self.output = open(output, 'w', encoding='utf-8')

    def payload(self, aa: int, packet: bytes) -> dict:
        """
        Build the per-packet JSON object (without the timestamp).

        `packet` is the full captured frame (10-byte metadata header + LL PDU),
        matching the convention the PCAP writers use. We strip the metadata and
        emit the LL PDU, plus the channel (metadata byte 2) and RSSI (negative
        dBm from byte 3), the same fields the ll_phdr PCAP writer carries.
        """
        raw = bytes(packet)
        pdu = raw[10:]
        return {
            'aa': '0x%08x' % (aa & 0xffffffff),
            'channel': raw[2] if len(raw) > 2 else None,
            'rssi': -raw[3] if len(raw) > 3 else None,
            'hex': pdu.hex(),
            'att': _dissect_att(pdu),
        }

    def write_packet(self, ts_sec: int, ts_usec: int, aa: int, packet: bytes) -> None:
        """
        Emit one JSON line for the packet and flush.
        """
        obj = {'ts': ts_sec + ts_usec / 1000000.0}
        obj.update(self.payload(aa, packet))
        self.output.write(json.dumps(obj) + '\n')
        self.output.flush()

    def close(self) -> None:
        """
        Flush and close the output stream.
        """
        self.output.flush()
        if not isinstance(self.output, StringIO):
            self.output.close()
