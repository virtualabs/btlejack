"""
ATT Dissector/Assembler
"""
from struct import pack, unpack

UUIDS_ALIAS = {
    # Services
    '1800': 'Generic Access',
    '1801': 'Generic Attribute',
    '1802': 'Immediate Alert',
    '1803': 'Link Loss',
    '1805': 'Current Time Service',
    '1809': 'Health Thermometer',
    '180a': 'Device Information',
    '180d': 'Heart Rate',
    '180f': 'Battery Service',
    '1810': 'Blood Pressure',
    '1811': 'Alert Notification Service',
    '1812': 'Human Interface Device',
    '181a': 'Environmental Sensing',
    '1827': 'Mesh Provisionning Service',
    '1828': 'Mesh Proxy Service',
    # GATT declarations / descriptors
    '2800': 'Primary Service',
    '2801': 'Secondary Service',
    '2802': 'Include',
    '2803': 'Characteristic',
    '2900': 'Characteristic Extended Properties',
    '2901': 'Characteristic User Description',
    '2902': 'Client Characteristic Configuration',
    '2903': 'Server Characteristic Configuration',
    '2904': 'Characteristic Presentation Format',
    # Characteristics
    '2a00': 'Device Name',
    '2a01': 'Appearance',
    '2a02': 'Peripheral Privacy Flag',
    '2a03': 'Reconnection Address',
    '2a04': 'Peripheral Preferred Connection Parameters',
    '2a05': 'Service Changed',
    '2a19': 'Battery Level',
    '2a23': 'System ID',
    '2a24': 'Model Number String',
    '2a25': 'Serial Number String',
    '2a26': 'Firmware Revision String',
    '2a27': 'Hardware Revision String',
    '2a28': 'Software Revision String',
    '2a29': 'Manufacturer Name String',
    '2a37': 'Heart Rate Measurement',
}

class UUID(object):
    def __init__(self, uuid):
        self.uuid = uuid
        self.size = len(uuid)

    def to_bytes(self):
        return bytes(self.uuid)

    def _hex(self):
        return ''.join('%02x' % c for c in self.to_bytes()[::-1])

    @property
    def name(self):
        """
        Resolve a 16-bit UUID against the GATT assigned-numbers table.
        Returns the human name, or None when unknown / not 16-bit.
        """
        if self.size == 2:
            return UUIDS_ALIAS.get(self._hex())
        return None

    def __str__(self):
        uuid_hex = self._hex()
        name = self.name
        return f'{name} ({uuid_hex})' if name else uuid_hex

    @staticmethod
    def from_bytes(raw):
        if len(raw) in (2, 16):
            return UUID(raw)
        else:
            return None

class PrimaryServicesUUID(UUID):
    def __init__(self):
        super().__init__([0x00, 0x28])

class GATTCharacteristicDeclaration(UUID):
    def __init__(self):
        super().__init__([0x03, 0x28])

class Attribute(object):
    def __init__(self, opcode=0x00, authsig=None, command=False):
        self.opcode = opcode
        self.authsig = authsig
        self.command = command
        self.parameters = None

    def is_command(self):
        return self.command

    def get_method(self):
        return self.opcode

class UnknownAttribute(Attribute):
    """
    Safe wrapper for ATT opcodes we do not dissect (or that fail to parse).
    Holds the raw bytes so it round-trips and never crashes callers.
    """
    def __init__(self, opcode=0x00, raw=b''):
        super().__init__(opcode=opcode)
        self.raw = bytes(raw)

    def to_bytes(self):
        return self.raw

    def __str__(self):
        return f'<UnknownAttribute opcode=0x{self.opcode:02x} len={len(self.raw)}>'

class ErrorResponse(Attribute):
    """
    Error response Attribute
    """
    def __init__(self, req_op_code=0, attr_handle=0, code=0):
        super().__init__(opcode=0x01)
        self.req_op_code = req_op_code
        self.attr_handle = attr_handle
        self.code = code

    def to_bytes(self):
        raw = bytes([self.opcode]) + pack(
            '<BHB',
            self.req_op_code,
            self.attr_handle,
            self.code
        )
        return raw

    def __str__(self):
        return (f'<ErrorResponse req_op=0x{self.req_op_code:02x} '
                f'handle=0x{self.attr_handle:04x} code=0x{self.code:02x}>')

    @staticmethod
    def from_bytes(raw):
        req_op_code, attr_handle, code = unpack('<BHB', raw[1:])
        return ErrorResponse(
            req_op_code,
            attr_handle,
            code
        )

class ExchangeMtuRequest(Attribute):
    def __init__(self, mtu=23):
        super().__init__(opcode=0x2)
        self.mtu = mtu

    def to_bytes(self):
        return bytes([self.opcode]) + pack('<H', self.mtu)

    def __str__(self):
        return f'<ExchangeMtuRequest mtu={self.mtu}>'

    @staticmethod
    def from_bytes(raw):
        mtu = unpack('<H', raw[1:])[0]
        return ExchangeMtuRequest(mtu)

class ExchangeMtuResponse(Attribute):
    def __init__(self, mtu=23):
        super().__init__(opcode=0x3)
        self.mtu = mtu

    def to_bytes(self):
        return bytes([self.opcode]) + pack('<H', self.mtu)

    def __str__(self):
        return f'<ExchangeMtuResponse mtu={self.mtu}>'

    @staticmethod
    def from_bytes(raw):
        mtu = unpack('<H', raw[1:])[0]
        return ExchangeMtuResponse(mtu)

class FindInformationRequest(Attribute):
    def __init__(self, start=0, end=0):
        super().__init__(opcode=0x04)
        self.start = start
        self.end = end

    def to_bytes(self):
        return bytes([self.opcode]) + pack('<HH', self.start, self.end)

    def __str__(self):
        return f'<FindInformationRequest start=0x{self.start:04x} end=0x{self.end:04x}>'

    @staticmethod
    def from_bytes(raw):
        start, end = unpack('<HH', raw[1:5])
        return FindInformationRequest(start, end)

class FindInformationResponse(Attribute):
    def __init__(self, format=1, data=b''):
        super().__init__(opcode=0x05)
        self.format = format
        self.data = bytes(data)

    def to_bytes(self):
        return bytes([self.opcode, self.format]) + self.data

    def __str__(self):
        return f'<FindInformationResponse format={self.format} len={len(self.data)}>'

    @staticmethod
    def from_bytes(raw):
        return FindInformationResponse(raw[1], raw[2:])

class ReadByTypeRequest(Attribute):
    def __init__(self, start=0, end=0, type_uuid=None):
        super().__init__(opcode=0x08)
        self.start = start
        self.end = end
        self.type = type_uuid

    def to_bytes(self):
        raw = bytes([self.opcode]) + pack('<HH', self.start, self.end)
        raw += self.type.to_bytes()
        return raw

    def __str__(self):
        return f'<ReadByTypeRequest start=0x{self.start:04x} end=0x{self.end:04x} type={self.type}>'

    @staticmethod
    def from_bytes(raw):
        start, end = unpack('<HH', raw[1:5])
        attr_type = UUID(raw[5:])
        return ReadByTypeRequest(start, end, attr_type)

class ReadByTypeResponse(Attribute):
    def __init__(self, datas, length):
        super().__init__(opcode=0x09)
        self.attr_datas = datas
        self.length = length

    def to_bytes(self):
        raw = bytes([self.opcode, self.length])
        for i in self.attr_datas:
            raw += bytes(i)
        return raw

    def __str__(self):
        return f'<ReadByTypeResponse length={self.length} count={len(self.attr_datas)}>'

    @staticmethod
    def from_bytes(raw):
        length = raw[1]
        datas = []
        if length > 0:
            for i in range((len(raw) - 2) // length):
                datas.append(raw[2 + i * length:2 + (i + 1) * length])
        return ReadByTypeResponse(datas, length)


class ReadByGroupTypeRequest(Attribute):
    def __init__(self, start=0, end=0, type_uuid=None):
        super().__init__(opcode=0x10)
        self.start = start
        self.end = end
        self.type = type_uuid

    def to_bytes(self):
        raw = bytes([self.opcode]) + pack('<HH', self.start, self.end)
        raw += self.type.to_bytes()
        return raw

    def __str__(self):
        return (f'<ReadByGroupTypeRequest start=0x{self.start:04x} '
                f'end=0x{self.end:04x} type={self.type}>')

    @staticmethod
    def from_bytes(raw):
        start, end = unpack('<HH', raw[1:5])
        attr_type = UUID(raw[5:])
        return ReadByGroupTypeRequest(start, end, attr_type)

class ReadByGroupTypeResponse(Attribute):
    def __init__(self, datas, length):
        super().__init__(opcode=0x11)
        self.attr_datas = datas
        self.length = length

    def to_bytes(self):
        raw = bytes([self.opcode, self.length])
        for i in self.attr_datas:
            raw += bytes(i)
        return raw

    def __str__(self):
        return f'<ReadByGroupTypeResponse length={self.length} count={len(self.attr_datas)}>'

    @staticmethod
    def from_bytes(raw):
        length = raw[1]
        datas = []
        if length > 0:
            for i in range((len(raw) - 2) // length):
                datas.append(raw[2 + i * length:2 + (i + 1) * length])
        return ReadByGroupTypeResponse(datas, length)

class ReadBlobRequest(Attribute):
    def __init__(self, handle=0, offset=0):
        super().__init__(opcode=0x0C)
        self.handle = handle
        self.offset = offset

    def to_bytes(self):
        return bytes([self.opcode]) + pack('<HH', self.handle, self.offset)

    def __str__(self):
        return f'<ReadBlobRequest handle=0x{self.handle:04x} offset={self.offset}>'

    @staticmethod
    def from_bytes(raw):
        handle, offset = unpack('<HH', raw[1:5])
        return ReadBlobRequest(handle, offset)

class ReadBlobResponse(Attribute):
    def __init__(self, value=b''):
        super().__init__(opcode=0x0D)
        self.value = bytes(value)

    def to_bytes(self):
        return bytes([self.opcode]) + self.value

    def __str__(self):
        return f'<ReadBlobResponse len={len(self.value)}>'

    @staticmethod
    def from_bytes(raw):
        return ReadBlobResponse(raw[1:])

class ReadMultipleRequest(Attribute):
    def __init__(self, handles=b''):
        super().__init__(opcode=0x0E)
        self.handles = bytes(handles)

    def to_bytes(self):
        return bytes([self.opcode]) + self.handles

    def __str__(self):
        return f'<ReadMultipleRequest len={len(self.handles)}>'

    @staticmethod
    def from_bytes(raw):
        return ReadMultipleRequest(raw[1:])

class ReadMultipleResponse(Attribute):
    def __init__(self, value=b''):
        super().__init__(opcode=0x0F)
        self.value = bytes(value)

    def to_bytes(self):
        return bytes([self.opcode]) + self.value

    def __str__(self):
        return f'<ReadMultipleResponse len={len(self.value)}>'

    @staticmethod
    def from_bytes(raw):
        return ReadMultipleResponse(raw[1:])

class WriteRequest(Attribute):
    def __init__(self, handle, value):
        super().__init__(opcode=0x12)
        self.handle = handle
        self.value = value

    def to_bytes(self):
        raw = bytes([self.opcode]) + pack('<H', self.handle) + self.value
        return raw

    def __str__(self):
        return f'<WriteRequest handle=0x{self.handle:04x} len={len(self.value)}>'

    @staticmethod
    def from_bytes(raw):
        handle = unpack('<H', raw[1:3])[0]
        value = raw[3:]
        return WriteRequest(handle, value)

class WriteCommand(Attribute):
    def __init__(self, handle, value):
        super().__init__(opcode=0x52, command=True)
        self.handle = handle
        self.value = value

    def to_bytes(self):
        raw = bytes([self.opcode]) + pack('<H', self.handle) + self.value
        return raw

    def __str__(self):
        return f'<WriteCommand handle=0x{self.handle:04x} len={len(self.value)}>'

    @staticmethod
    def from_bytes(raw):
        handle = unpack('<H', raw[1:3])[0]
        value = raw[3:]
        return WriteCommand(handle, value)

class SignedWriteCommand(Attribute):
    """
    Signed Write Command (0xD2): handle + value + 12-byte signature.
    We keep the signature inside `value` for a lossless round-trip.
    """
    def __init__(self, handle, value):
        super().__init__(opcode=0xD2, command=True)
        self.handle = handle
        self.value = value

    def to_bytes(self):
        return bytes([self.opcode]) + pack('<H', self.handle) + self.value

    def __str__(self):
        return f'<SignedWriteCommand handle=0x{self.handle:04x} len={len(self.value)}>'

    @staticmethod
    def from_bytes(raw):
        handle = unpack('<H', raw[1:3])[0]
        value = raw[3:]
        return SignedWriteCommand(handle, value)


class WriteResponse(Attribute):
    def __init__(self):
        super().__init__(opcode=0x13)

    def to_bytes(self):
        return bytes([self.opcode])

    def __str__(self):
        return '<WriteResponse>'

    @staticmethod
    def from_bytes(raw):
        return WriteResponse()

class PrepareWriteRequest(Attribute):
    def __init__(self, handle=0, offset=0, value=b''):
        super().__init__(opcode=0x16)
        self.handle = handle
        self.offset = offset
        self.value = bytes(value)

    def to_bytes(self):
        return bytes([self.opcode]) + pack('<HH', self.handle, self.offset) + self.value

    def __str__(self):
        return (f'<PrepareWriteRequest handle=0x{self.handle:04x} '
                f'offset={self.offset} len={len(self.value)}>')

    @staticmethod
    def from_bytes(raw):
        handle, offset = unpack('<HH', raw[1:5])
        return PrepareWriteRequest(handle, offset, raw[5:])

class PrepareWriteResponse(Attribute):
    def __init__(self, handle=0, offset=0, value=b''):
        super().__init__(opcode=0x17)
        self.handle = handle
        self.offset = offset
        self.value = bytes(value)

    def to_bytes(self):
        return bytes([self.opcode]) + pack('<HH', self.handle, self.offset) + self.value

    def __str__(self):
        return (f'<PrepareWriteResponse handle=0x{self.handle:04x} '
                f'offset={self.offset} len={len(self.value)}>')

    @staticmethod
    def from_bytes(raw):
        handle, offset = unpack('<HH', raw[1:5])
        return PrepareWriteResponse(handle, offset, raw[5:])

class ExecuteWriteRequest(Attribute):
    def __init__(self, flags=0):
        super().__init__(opcode=0x18)
        self.flags = flags

    def to_bytes(self):
        return bytes([self.opcode, self.flags & 0xFF])

    def __str__(self):
        return f'<ExecuteWriteRequest flags=0x{self.flags:02x}>'

    @staticmethod
    def from_bytes(raw):
        return ExecuteWriteRequest(raw[1])

class ExecuteWriteResponse(Attribute):
    def __init__(self):
        super().__init__(opcode=0x19)

    def to_bytes(self):
        return bytes([self.opcode])

    def __str__(self):
        return '<ExecuteWriteResponse>'

    @staticmethod
    def from_bytes(raw):
        return ExecuteWriteResponse()

class HandleValueNotification(Attribute):
    def __init__(self, handle=0, value=b''):
        super().__init__(opcode=0x1B)
        self.handle = handle
        self.value = bytes(value)

    def to_bytes(self):
        return bytes([self.opcode]) + pack('<H', self.handle) + self.value

    def __str__(self):
        return f'<HandleValueNotification handle=0x{self.handle:04x} len={len(self.value)}>'

    @staticmethod
    def from_bytes(raw):
        handle = unpack('<H', raw[1:3])[0]
        return HandleValueNotification(handle, raw[3:])

class HandleValueIndication(Attribute):
    def __init__(self, handle=0, value=b''):
        super().__init__(opcode=0x1D)
        self.handle = handle
        self.value = bytes(value)

    def to_bytes(self):
        return bytes([self.opcode]) + pack('<H', self.handle) + self.value

    def __str__(self):
        return f'<HandleValueIndication handle=0x{self.handle:04x} len={len(self.value)}>'

    @staticmethod
    def from_bytes(raw):
        handle = unpack('<H', raw[1:3])[0]
        return HandleValueIndication(handle, raw[3:])

class HandleValueConfirmation(Attribute):
    def __init__(self):
        super().__init__(opcode=0x1E)

    def to_bytes(self):
        return bytes([self.opcode])

    def __str__(self):
        return '<HandleValueConfirmation>'

    @staticmethod
    def from_bytes(raw):
        return HandleValueConfirmation()

class ReadRequest(Attribute):
    def __init__(self, handle):
        super().__init__(opcode=0x0a)
        self.handle = handle

    def to_bytes(self):
        return bytes([self.opcode]) + pack('<H', self.handle)

    def __str__(self):
        return f'<ReadRequest handle=0x{self.handle:04x}>'

    @staticmethod
    def from_bytes(raw):
        handle = unpack('<H', raw[1:3])[0]
        return ReadRequest(handle)

class ReadResponse(Attribute):
    def __init__(self, value):
        super().__init__(opcode=0x0b)
        self.value = value

    def to_bytes(self):
        return bytes([self.opcode]) + self.value

    def __str__(self):
        return f'<ReadResponse len={len(self.value)}>'

    @staticmethod
    def from_bytes(raw):
        return ReadResponse(raw[1:])

class ATT(object):
    """
    ATT protocol class
    """

    ATTRIBUTES = {
        0x01: ErrorResponse,
        0x02: ExchangeMtuRequest,
        0x03: ExchangeMtuResponse,
        0x04: FindInformationRequest,
        0x05: FindInformationResponse,
        0x08: ReadByTypeRequest,
        0x09: ReadByTypeResponse,
        0x0A: ReadRequest,
        0x0B: ReadResponse,
        0x0C: ReadBlobRequest,
        0x0D: ReadBlobResponse,
        0x0E: ReadMultipleRequest,
        0x0F: ReadMultipleResponse,
        0x10: ReadByGroupTypeRequest,
        0x11: ReadByGroupTypeResponse,
        0x12: WriteRequest,
        0x13: WriteResponse,
        0x16: PrepareWriteRequest,
        0x17: PrepareWriteResponse,
        0x18: ExecuteWriteRequest,
        0x19: ExecuteWriteResponse,
        0x1B: HandleValueNotification,
        0x1D: HandleValueIndication,
        0x1E: HandleValueConfirmation,
        0x52: WriteCommand,
        0xD2: SignedWriteCommand,
        # Not yet dissected: 0x06 FindByTypeValueRequest,
        # 0x07 FindByTypeValueResponse, 0x1A Multiple HandleValueNotification.
    }

    def __init__(self, attribute):
        """
        Assembler.
        """
        self.method = attribute.get_method()
        self.command = attribute.is_command()
        self.authsig = attribute.authsig
        self.payload = attribute

    def to_bytes(self):
        """
        Serialize
        """
        if self.authsig is not None:
            return self.payload.to_bytes() + self.authsig
        else:
            return self.payload.to_bytes()

    @staticmethod
    def from_bytes(raw):
        """
        Decode an ATT PDU. Crash-safe: unknown opcodes and malformed/truncated
        input yield an UnknownAttribute wrapper rather than None or an exception.
        """
        if not raw:
            return ATT(UnknownAttribute(0x00, b''))
        opcode = raw[0]
        # Try the full opcode (keeps WriteCommand 0x52 / SignedWriteCommand 0xD2),
        # then fall back to the method with the auth-signature (bit7) and
        # command (bit6) flags masked off.
        clazz = ATT.ATTRIBUTES.get(opcode) or ATT.ATTRIBUTES.get(opcode & 0x3F)
        if clazz is None:
            return ATT(UnknownAttribute(opcode, raw))
        try:
            return ATT(clazz.from_bytes(raw))
        except Exception:
            return ATT(UnknownAttribute(opcode, raw))


if __name__ == '__main__':
    # Round-trip + crash-safety self-check.
    for attr in (
        ErrorResponse(0x08, 0x0010, 0x0a),
        ExchangeMtuRequest(185),
        FindInformationRequest(1, 0xffff),
        ReadRequest(0x0021),
        ReadResponse(b'hello'),
        WriteRequest(0x0021, b'\x01'),
        WriteCommand(0x0021, b'\x01'),
        SignedWriteCommand(0x0021, b'\x01' + b'\x00' * 12),
        ReadBlobRequest(0x0021, 4),
        HandleValueNotification(0x0021, b'\xaa\xbb'),
        HandleValueConfirmation(),
        PrepareWriteRequest(0x0021, 0, b'xy'),
        ExecuteWriteRequest(1),
    ):
        raw = attr.to_bytes()
        assert ATT.from_bytes(raw).payload.to_bytes() == raw, attr
    # Unknown opcode and truncated input must not raise / not be None.
    assert ATT.from_bytes(b'\xff\x01\x02').payload.to_bytes() == b'\xff\x01\x02'
    assert ATT.from_bytes(b'').payload is not None
    assert ATT.from_bytes(b'\x12').payload is not None  # truncated WriteRequest
    # UUID name resolution.
    assert UUID(bytes([0x00, 0x18])).name == 'Generic Access'
    assert str(UUID(bytes([0x00, 0x18]))) == 'Generic Access (1800)'
    assert UUID(bytes([0x34, 0x12])).name is None
    print('att.py self-check OK')
