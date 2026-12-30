"""Hardware-free tests for address helpers, property decoding and the prompt dispatcher."""
import pytest

from btlejack import bd_address_to_int
from btlejack.helpers import bytes_to_bd_addr
from btlejack.ui import PromptThread, decode_char_properties

# --- bd_address_to_int -------------------------------------------------------

def test_bd_address_to_int_big_endian():
    assert bd_address_to_int('aa:bb:cc:dd:ee:ff') == 0xAABBCCDDEEFF


def test_bd_address_to_int_case_insensitive():
    assert bd_address_to_int('AA:BB:CC:DD:EE:FF') == bd_address_to_int('aa:bb:cc:dd:ee:ff')


def test_bd_address_to_int_wildcard():
    assert bd_address_to_int('ff:ff:ff:ff:ff:ff') == 0xFFFFFFFFFFFF


def test_bd_address_to_int_wrong_segment_count():
    assert bd_address_to_int('aa:bb:cc') is None
    assert bd_address_to_int('aa:bb:cc:dd:ee:ff:00') is None


# --- bytes_to_bd_addr --------------------------------------------------------

def test_bytes_to_bd_addr_reversed_and_padded():
    assert bytes_to_bd_addr(bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06])) == '06:05:04:03:02:01'


def test_bytes_to_bd_addr_zero_pads_each_octet():
    assert bytes_to_bd_addr(bytes([0x00, 0x0a, 0x00, 0x00, 0x00, 0x00])) == '00:00:00:00:0a:00'


def test_roundtrip_bytes_to_int():
    raw = bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66])
    addr = bytes_to_bd_addr(raw)
    # bytes_to_bd_addr reverses, so the int is the big-endian value of reversed(raw)
    assert bd_address_to_int(addr) == int.from_bytes(raw[::-1], 'big')


# --- decode_char_properties --------------------------------------------------

@pytest.mark.parametrize("bit,substr", [
    (1 << 0, 'broadcast'),
    (1 << 1, 'read'),
    (1 << 2, 'write_without_resp'),
    (1 << 3, 'write'),
    (1 << 4, 'notify'),
    (1 << 5, 'indicate'),
    (1 << 6, 'authenticated'),
    (1 << 7, 'extended'),
])
def test_decode_char_properties_single_bit(bit, substr):
    assert substr in decode_char_properties(bit)


def test_decode_char_properties_empty():
    assert decode_char_properties(0) == ''


def test_decode_char_properties_combined():
    # read | notify
    out = decode_char_properties((1 << 1) | (1 << 4))
    assert 'read' in out
    assert 'notify' in out
    assert 'broadcast' not in out


def test_decode_char_properties_all_bits():
    out = decode_char_properties(0xFF)
    for substr in ('broadcast', 'read', 'write_without_resp', 'write',
                   'notify', 'indicate', 'authenticated', 'extended'):
        assert substr in out


# --- PromptThread.dispatch_command / do_help ---------------------------------

class StubSupervisor:
    """Minimal stand-in; records packets sent instead of touching hardware."""
    def __init__(self):
        self.sent = []

    def send_packet(self, data):
        self.sent.append(data)


@pytest.fixture
def prompt():
    return PromptThread(StubSupervisor())


def test_dispatch_unknown_verb_reports_not_found(prompt, capsys):
    prompt.dispatch_command('bogus')
    assert 'not found' in capsys.readouterr().out.lower()


def test_dispatch_known_verb_routes_to_do(prompt, capsys):
    prompt.dispatch_command('read 0010')
    # routed to do_read -> built and sent a packet, no error text
    assert len(prompt.supervisor.sent) == 1
    out = capsys.readouterr().out.lower()
    assert 'not found' not in out
    assert 'invalid' not in out


def test_dispatch_bad_hex_arg_prints_usage_not_raises(prompt, capsys):
    # 'zz' is not valid hex for int(x, 16); handler must catch, not raise
    prompt.dispatch_command('read zz')
    assert 'invalid argument' in capsys.readouterr().out.lower()
    assert prompt.supervisor.sent == []


def test_dispatch_bad_int_arg_prints_usage_not_raises(prompt, capsys):
    # do_mtu does int(x); 'notanint' -> ValueError caught by dispatcher
    prompt.dispatch_command('mtu notanint')
    assert 'invalid argument' in capsys.readouterr().out.lower()


def test_dispatch_empty_command_is_noop(prompt, capsys):
    prompt.dispatch_command('')
    assert capsys.readouterr().out == ''
    assert prompt.supervisor.sent == []


def test_do_help_lists_commands(prompt, capsys):
    prompt.dispatch_command('help')
    out = capsys.readouterr().out
    assert 'Available commands' in out
    # a few known verbs should appear, without the do_ prefix
    for verb in ('read', 'write', 'discover', 'help'):
        assert verb in out
    assert 'do_' not in out


# --- link.list_devices -------------------------------------------------------

class _FakePort:
    def __init__(self, device, description='', name='', vid=None):
        self.device = device
        self.description = description
        self.name = name
        self.vid = vid


def test_list_devices_matches_vid_and_name(monkeypatch):
    import btlejack.link as link
    ports = [
        _FakePort('COM3', description='mbed Serial Port', vid=0x0D28),      # vid match
        _FakePort('COM4', description='DAPLink', name='MICROBIT', vid=0x1234),  # name match
        _FakePort('COM5', description='Some other device', name='ttyS0', vid=0x9999),  # no match
    ]
    monkeypatch.setattr(link, 'comports', lambda: ports)
    assert link.list_devices() == [('COM3', 'mbed Serial Port'), ('COM4', 'DAPLink')]


def test_list_devices_empty(monkeypatch):
    import btlejack.link as link
    monkeypatch.setattr(link, 'comports', lambda: [])
    assert link.list_devices() == []
