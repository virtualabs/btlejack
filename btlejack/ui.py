import sys
from struct import pack, unpack
from threading import Lock, Thread
from time import time

from .dissect.att import (
    ATT,
    UUID,
    ErrorResponse,
    ExchangeMtuRequest,
    GATTCharacteristicDeclaration,
    PrimaryServicesUUID,
    ReadByGroupTypeRequest,
    ReadByGroupTypeResponse,
    ReadByTypeRequest,
    ReadByTypeResponse,
    ReadRequest,
    ReadResponse,
    WriteCommand,
    WriteRequest,
)
from .dissect.l2cap import L2CAP, L2CAPException
from .helpers import bytes_to_bd_addr
from .pcap import JsonLinesWriter, PcapBlePHDRWriter, PcapNordicTapWriter
from .spinner import Spinner
from .supervisors import AccessAddressSniffer, ConnectionRecovery, ConnectionSniffer
from .version import VERSION


def hexdump(data):
    """Space-separated lowercase hex dump of a bytes-like object."""
    return bytes(data).hex(' ')


def decode_char_properties(prop):
    """Decode a GATT characteristic properties bitfield into a string."""
    names = [
        (1 << 0, 'broadcast '),
        (1 << 1, 'read '),
        (1 << 2, 'write_without_resp '),
        (1 << 3, 'write '),
        (1 << 4, 'notify '),
        (1 << 5, 'indicate '),
        (1 << 6, 'authenticated '),
        (1 << 7, 'extended '),
    ]
    return ''.join(label for bit, label in names if prop & bit)

class ForcedTermination(Exception):
    def __init__(self):
        super().__init__()

class SnifferUpgradeRequired(Exception):
    def __init__(self):
        super().__init__()

class PromptThread(Thread):
    """
    Interactive Prompt class
    """

    def __init__(self, supervisor):
        super().__init__()
        self.supervisor = supervisor

        self.services = []
        self.discovering_services = False
        self.service = 0
        self.discovering_characs = False

        self.reading = False
        self.writing = False

        self.lock = Lock()
        self.canceled = False


    def prompt(self):
        self.lock.acquire()
        sys.stdout.write('btlejack> ')
        sys.stdout.flush()
        self.lock.release()
        command = input()
        self.dispatch_command(command)

    def do_disconnect(self, parameters):
        """
        Disconnect from target.
        """
        self.supervisor.send_packet(
            bytes([0x03, 0x02, 0x02, 0x13])
        )
        # kill prompt
        self.canceled = True

    def do_ll(self, parameters):
        """
        Send BLE LL packets
        """
        if len(parameters) >= 1:
            try:
                payload = bytes(bytearray.fromhex(parameters[0]))
                self.supervisor.send_packet(
                    payload
                )
            except ValueError:
                sys.stdout.write('\nInvalid hex data\n')

    def do_write_cmd(self, parameters):
        """
        Write command
        """
        if len(parameters) >= 3:
            handle = int(parameters[0], 16)
            write_type = parameters[1].lower().strip()
            if write_type == 'int':
                value = pack('<I', int(parameters[2]))
            elif write_type == 'str':
                value = bytes(parameters[2], 'utf-8')
            elif write_type == 'hex':
                value = bytes(bytearray.fromhex(parameters[2]))
            else:
                sys.stdout.write('\nYou must specify a valid data type (int, str, hex)\n')
                return
            payload = L2CAP(ATT(WriteCommand(
                handle,
                value
            ))).to_bytes()
            self.supervisor.send_packet(
                bytes([0x02, len(payload)]) + payload
            )
        else:
            sys.stdout.write('\nYou must specify a valid data type (int, str)\n')

    def do_write(self, parameters):
        if len(parameters) >= 3:
            handle = int(parameters[0], 16)
            write_type = parameters[1].lower().strip()
            if write_type == 'int':
                value = pack('<I', int(parameters[2]))
            elif write_type == 'str':
                value = bytes(parameters[2], 'utf-8')
            elif write_type == 'hex':
                value = bytes(bytearray.fromhex(parameters[2]))
            else:
                sys.stdout.write('\nYou must specify a valid data type (int, str, hex)\n')
                return
            payload = L2CAP(ATT(WriteRequest(
                handle,
                value
            ))).to_bytes()
            self.supervisor.send_packet(
                bytes([0x02, len(payload)]) + payload
            )

        else:
            sys.stdout.write('\nYou must specify a valid data type (int, str)\n')

    def do_read(self, parameters):
        """
        Perform read on a value handle
        """
        if len(parameters) >= 1:
            handle = int(parameters[0], 16)
            payload = L2CAP(ATT(ReadRequest(handle))).to_bytes()
            self.reading = True
            self.supervisor.send_packet(
                bytes([0x02, len(payload)]) + payload
            )
        else:
            sys.stdout.write('\nhelp: read <handle>\n')

    def do_mtu(self, parameters):
        if len(parameters) >= 1:
            size = int(parameters[0])
            payload = L2CAP(ATT(ExchangeMtuRequest(size))).to_bytes()
            self.supervisor.send_packet(
                bytes([0x02, len(payload)]) + payload
            )
        else:
            sys.stdout.write('\nYou must specify an mtu size\n')

    def do_discover(self, parameters):
        """
        Discover services
        """
        self.discovering_services = True
        self.services = []
        payload = L2CAP(ATT(ReadByGroupTypeRequest(1, 0xffff, PrimaryServicesUUID()))).to_bytes()
        self.supervisor.send_packet(
            bytes([0x02, len(payload)]) + payload
        )

    def _services_discover_next(self, response):
        """
        Parse service discovery response
        """
        last_end = None
        for service in response.attr_datas:
            start, end = unpack('<HH', service[:4])
            last_end = end
            print('start: %04x end: %04x' % (start, end))
            uuid = UUID(service[4:])
            self.services.append(
                {
                    'start_handle': start,
                    'end_handle': end,
                    'uuid': uuid,
                    'characteristics':{}
                }
            )
        if last_end is None or last_end == 0xffff:
            self._services_discovered()
        else:
            payload = L2CAP(ATT(ReadByGroupTypeRequest(last_end+1, 0xffff, PrimaryServicesUUID()))).to_bytes()
            self.supervisor.send_packet(
                bytes([0x02, len(payload)]) + payload
            )

    def _services_discovered(self):
        """
        Display discovered services
        """
        self.discovering_services = False

        # Start discovering characteristics
        self.discovering_characs = True
        self.service = 0
        self.start_handle = self.services[self.service]['start_handle']
        self.end_handle = self.services[self.service]['end_handle']

        # send characteristic discovery for first service
        payload = L2CAP(ATT(ReadByTypeRequest(self.start_handle, self.end_handle, GATTCharacteristicDeclaration()))).to_bytes()
        self.supervisor.send_packet(
            bytes([0x02, len(payload)]) + payload
        )

    def _services_charac_discovered(self, response):
        """
        Parse and add discovered characteristic(s) to current service
        """
        for charac in response.attr_datas:
            handle, properties, value_handle = unpack('<HBH', charac[:5])
            uuid = UUID(charac[5:])
            self.services[self.service]['characteristics'][handle] = {
                'handle': handle,
                'properties': properties,
                'value': value_handle,
                'uuid': uuid
            }
            self.start_handle = handle

        # Ask for more
        payload = L2CAP(ATT(ReadByTypeRequest(self.start_handle+1, self.end_handle, GATTCharacteristicDeclaration()))).to_bytes()
        self.supervisor.send_packet(
            bytes([0x02, len(payload)]) + payload
        )


    def _services_charac_next(self, response):
        """
        Next service to discover
        """
        self.service += 1
        if self.service >= len(self.services):
            # we are done !
            self.discovering_characs = False
            sys.stdout.write('\r Discovered services:\n')
            # print our results
            for service in self.services:
                print(f"Service UUID: {service['uuid']}")
                for charac in service['characteristics']:
                    c = service['characteristics'][charac]
                    prop = c['properties']
                    prop_s = decode_char_properties(prop)
                    print(f" Characteristic UUID: {c['uuid']}")
                    print(f"   | handle: {c['handle']:04x}")
                    print(f"   | properties: {prop_s} ({prop:02x})")
                    print(f"   \\ value handle: {c['value']:04x}")
                    print('')
        else:
            self.start_handle = self.services[self.service]['start_handle']
            self.end_handle = self.services[self.service]['end_handle']
            payload = L2CAP(ATT(ReadByTypeRequest(self.start_handle, self.end_handle, GATTCharacteristicDeclaration()))).to_bytes()
            self.supervisor.send_packet(
                bytes([0x02, len(payload)]) + payload
            )


    def on_ll_packet(self, packet):
        """
        Display packet.
        """
        try:
            if self.discovering_services:
                # Parse primary services tuples
                response = L2CAP.from_bytes(packet.data[12:]).payload.payload
                if isinstance(response, ErrorResponse):
                    self._services_discovered()
                elif isinstance(response, ReadByGroupTypeResponse):
                    self._services_discover_next(response)
                else:
                    # Unexpected/undissectable response: end discovery gracefully
                    # instead of crashing the prompt thread.
                    print(f'[!] Unexpected service-discovery response: {response}')
                    self._services_discovered()
            elif self.discovering_characs:
                # Parse answer
                response = L2CAP.from_bytes(packet.data[12:]).payload.payload
                if isinstance(response, ErrorResponse):
                    self._services_charac_next(response)
                elif isinstance(response, ReadByTypeResponse):
                    self._services_charac_discovered(response)
                else:
                    # Unexpected/undissectable response during characteristic
                    # discovery: show it rather than crash on a missing attr.
                    print(f'[!] Unexpected characteristic response: {response}')
            elif self.reading:
                response = L2CAP.from_bytes(packet.data[12:]).payload.payload
                if isinstance(response, ErrorResponse):
                    self.reading = False
                    sys.stdout.write('\r>> Error while reading\nbtlejack> ')
                elif isinstance(response, ReadResponse):
                    self.reading = False
                    value_hex = hexdump(response.value)
                    sys.stdout.write(f'\rread>> {value_hex}\nbtlejack> ')
            else:
                pkt_hex = hexdump(packet.data[10:])
                sys.stdout.write(f'\r>> {pkt_hex}\nbtlejack> ')
        except L2CAPException:
            # We got here because we caught something that is not L2CAP, that means
            # the connection is encrypted, so we have to notice the user in consequence
            sys.stdout.write('\r[!] Bad L2CAP packet received, connection must be encrypted.')

    def do_help(self, parameters):
        """
        List available commands.
        """
        sys.stdout.write('\nAvailable commands:\n')
        for name in sorted(dir(self)):
            if name.startswith('do_'):
                method = getattr(self, name)
                doc = (method.__doc__ or '').strip().splitlines()
                summary = doc[0].strip() if doc else ''
                sys.stdout.write(f'  {name[3:]:<12} {summary}\n')

    def dispatch_command(self, command):
        words = command.split(' ')
        while '' in words:
            words.remove('')
        if len(words) > 0:
            command = words[0].lower()
            method = getattr(self, 'do_%s' % command, None)
            if callable(method):
                try:
                    method(words[1:])
                except ValueError:
                    sys.stdout.write('\nInvalid argument\n')
            else:
                sys.stdout.write('\nCommand not found\n')

    def cancel(self):
        self.canceled = True

    def run(self):
        while not self.canceled:
            self.prompt()
        self.supervisor.hijack_done()

class CLIAccessAddressSniffer(AccessAddressSniffer):

    def __init__(self, devices=None, output=None, verbose=None):
        super().__init__(devices=devices)
        self.output = output
        self.verbose = verbose

        # Display sniffer version
        major,minor = [int(v) for v in VERSION.split('.')]
        version = self.interface.get_version()
        if (major == version[0] and (minor > version[1])) or (major > version[0]):
            print(' -!!!- You must update the firmware of this sniffer -!!!-')
            raise SnifferUpgradeRequired()

        print('[i] Enumerating existing connections ...')

    def on_ll_packet(self, packet):
        """
        Called when a BLE LL packet is captured.
        """
        pass

    def on_verbose(self, packet):
        """
        Called when a verbose packet is received from the sniffer.
        """
        if self.verbose:
            print('> '+ str(packet))

    def on_debug(self, packet):
        """
        Called when a debug packet is received from the sniffer.
        """
        print('D:'+str(packet))

class CLIConnectionSniffer(ConnectionSniffer):
    """
    New connection sniffer.
    """
    def __init__(self, bd_address='ff:ff:ff:ff:ff:ff', devices=None, output=None, verbose=False, timeout=0):
        super().__init__(bd_address, devices=devices)
        self.verbose = verbose
        self.output = output

        major,minor = [int(v) for v in VERSION.split('.')]
        versions = self.interface.get_version()
        print('[i] Detected sniffers:')
        for i, version in enumerate(versions):
            print(f' > Sniffer #{i}: version {version[0]}.{version[1]}')
            if (major == version[0] and (minor > version[1])) or (major > version[0]):
                print(' -!!!- You must update the firmware of this sniffer -!!!-')
                raise SnifferUpgradeRequired()

    def on_connection(self, inita, adva, crc_init, interval, increment, channel_map, timeout):
        print(f'[i] Got CONNECT_REQ packet from {bytes_to_bd_addr(inita)} to {bytes_to_bd_addr(adva)}')
        print(f' |-- Access Address: 0x{self.access_address:08x}')
        print(f' |-- CRC Init value: 0x{crc_init:06x}')
        print(f' |-- Hop interval: {interval}')
        print(f' |-- Hop increment: {increment}')
        print(f' |-- Channel Map: {channel_map[4]:02x}{channel_map[3]:02x}'
              f'{channel_map[2]:02x}{channel_map[1]:02x}{channel_map[0]:02x}')
        print(f' |-- Timeout: {timeout * 10} ms')
        print('')

    def on_ll_packet(self, packet):
        """
        A BLE LL packet has been captured.
        """
        timestamp = time()
        ts_sec = int(timestamp)
        ts_usec = int((timestamp - ts_sec)*1000000)
        if self.output is not None:

            # Writers that consume the full captured frame (metadata + LL PDU)
            # and strip the 10-byte header themselves.
            if isinstance(self.output, (PcapNordicTapWriter, PcapBlePHDRWriter, JsonLinesWriter)):
                self.output.write_packet(ts_sec, ts_usec, self.access_address, packet.data)
            else:
                self.output.write_packet(ts_sec, ts_usec, self.access_address, packet.data[10:])

        pkt_hex = hexdump(packet.data[10:])
        print('LL Data: ' + pkt_hex)


    def on_hijacking_success(self):
        """
        Hijacking was successful, hijacker now owns this connection.
        """
        pass

    def on_hijacking_failed(self):
        """
        Could not hijack this connection.
        """
        pass

    def on_verbose(self, packet):
        """
        Called when a verbose packet is received from the sniffer.
        """
        if self.verbose:
            print('> '+ str(packet.message))

    def on_connection_lost(self):
        """
        Connection lost.
        """
        print('[!] Connection lost, sniffing again...')
        self.sniff()


class CLIConnectionRecovery(ConnectionRecovery):
    """
    CLI Connection recovery class.
    """

    def __init__(self, access_address, channel_map=None, crc=None, hop_interval=None, devices=None, baudrate=115200, hijack=False, jamming=False, output=None, debug=False, verbose=False, timeout=0, v5=False):
        super().__init__(
            access_address,
            channel_map=channel_map,
            crc=crc,
            hop_interval=hop_interval,
            devices=devices,
            baudrate=baudrate,
            timeout=timeout,
            v5=v5
        )
        self.output = output
        self.debug = debug
        self.verbose = verbose

        self._jamming = jamming
        self._hijack = hijack
        self._pt = None
        self.v5 = v5

        # Display sniffers version
        major,minor = [int(v) for v in VERSION.split('.')]
        versions = self.interface.get_version()
        print('[i] Detected sniffers:')
        for i, version in enumerate(versions):
            print(f' > Sniffer #{i}: fw version {version[0]}.{version[1]}')
            if (major == version[0] and (minor > version[1])) or (major > version[0]):
                print(' -!!!- You must update the firmware of this sniffer -!!!-')
                raise SnifferUpgradeRequired()

        print('')
        print(f'[i] Synchronizing with connection 0x{access_address:08x} ...')
        if crc is None:
            self.spinner = Spinner(text='Computing CRCInit value', spinner='line')
        elif channel_map is not None:
            print(f'✓ CRCInit: 0x{crc:06x}')
            print(f'✓ Channel map is provided: 0x{self.chm:010x}')
            if self.v5 and hop_interval:
                # if csa2 is selected and chm and hop_interval provided, then solve prng
                print(f'✓ Hop interval is provided: {self.hop_interval}')
                self.spinner = Spinner('Recovering PRNG internal counter', spinner='line')
            else:
                self.spinner = Spinner(text='Computing hop interval', spinner='line')
        else:
            print(f'✓ CRCInit: 0x{crc:06x}')
            self.spinner = Spinner(text='Determining channel map', spinner='line')
        self.spinner.start()
        self.access_address = access_address

    def on_verbose(self, packet):
        """
        Called when a verbose packet is received from the sniffer.
        """
        if self.verbose:
            print('@> '+ str(packet.message))

    def on_debug(self, packet):
        """
        Called when a debug packet is received from the sniffer.
        """
        print('D:'+str(packet))

    def on_crc(self, crc):
        """
        Connection CRC has been recovered.
        """
        self.crc = crc
        self.spinner.stop_and_persist(
            symbol='✓',
            text=f'CRCInit = 0x{crc:06x}'
        )
        if self.chm_provided:
            print(f'✓ Channel map is provided: 0x{self.chm:010x}')
            #print(self.v5)
            if self.v5:
                # Skip hop cchm ...
                self.on_chm(self.chm)
            else:
                self.spinner.text = 'Computing hop interval'
                self.spinner.start()
                self.interface.recover_hop(self.access_address, self.crc, self.chm)
        else:
            self.spinner.text = 'Determining channel map'
            self.spinner.start()

    def on_chm(self, chm):
        """
        Channel map has been recovered.
        """
        self.chm = chm
        self.spinner.stop_and_persist(
            symbol='✓',
            text=f'Channel Map = 0x{chm:010x}'
        )
        if self.hop_provided:
            print(f'✓ Hop interval is provided: {self.hop_interval}')
            self.spinner.text = 'Computing hop increment'
            self.spinner.start()
        else:
            # If version 5 is required, we don't need to ask the firmware
            # to recover the hop interval.
            #print(self.v5)
            if not self.v5:
                self.spinner.text = 'Computing hop interval'
                self.spinner.start()
                self.interface.recover_hop(self.access_address, self.crc, self.chm)
            else:
                self.spinner.text = 'Computing hop interval'
                self.spinner.start()

                #self.spinner.text = 'Recovering CSA2 PRNG state'
                #self.spinner.start()
                #self.interface.recover_prng(self.access_address, self.crc, self.chm, 160)

    def on_hopinterval(self, interval):
        """
        Hop interval has been recovered.
        """
        self.spinner.stop_and_persist(
            symbol='✓',
            text=f'Hop interval = {interval}'
        )
        if self.v5:
            self.spinner.text = 'Recovering PRNG internal counter'
            self.spinner.start()
            self.interface.recover_prng(self.access_address, self.crc, self.chm, interval)
        else:
            self.spinner.text = 'Computing hop increment'
            self.spinner.start()

    def on_hopincrement(self, increment):
        """
        Hop increment has been recovered.
        """
        self.spinner.stop_and_persist(
            symbol='✓',
            text=f'Hop increment = {increment}'
        )
        if self._hijack:
            print('[i] Synchronized, hijacking in progress ...')
            self.hijack()
        elif self._jamming:
            print('[i] Synchronized, jamming in progress ...')
            self.jam()
        else:
            print('[i] Synchronized, packet capture in progress ...')

    def on_prng_state(self, state):
        """
        CSA2 PRNG State has been recovered
        """
        self.spinner.stop_and_persist(
            symbol='✓',
            text=f'CSA2 PRNG counter = {state}'
        )
        if self._hijack:
            print('[i] Synchronized, hijacking in progress ...')
            self.hijack()
        elif self._jamming:
            print('[i] Synchronized, jamming in progress ...')
            self.jam()
        else:
            print('[i] Synchronized, packet capture in progress ...')



    def on_ll_packet(self, packet):
        """
        A BLE LL packet has been captured.
        """
        if self._pt is not None:
            self._pt.on_ll_packet(packet)
        else:
            timestamp = time()
            ts_sec = int(timestamp)
            ts_usec = int((timestamp - ts_sec)*1000000)
            if self.output is not None:
                self.output.write_packet(ts_sec, ts_usec, self.access_address, packet.data)
            pkt_hex = hexdump(packet.data[10:])
            print('LL Data: ' + pkt_hex)

    def on_hijacking_success(self):
        """
        Hijacking was successful, hijacker now owns this connection.
        """
        print(r'[i] Connection successfully hijacked, it is all yours \o/')
        self._pt = PromptThread(self)
        self._pt.start()

    def on_hijacking_failed(self):
        """
        Could not hijack this connection.
        """
        print('[!] Hijack failed.')

    def hijack_done(self):
        """
        Hijack terminated callback
        """
        #raise ForcedTermination()

    def on_packet_received(self, packet):
        if self._pt is not None and self._pt.canceled:
            self._pt.join()
            raise ForcedTermination()
        else:
            super().on_packet_received(packet)


    def on_connection_lost(self):
        """
        Connection lost.
        """
        # if we were hijacking, close PromptThread
        if self._pt is not None:
            # Kill prompt thread and wait for its termination.
            self._pt.cancel()
            self._pt.join()

        # Okay, we exit here.
        print('[!] Connection lost.')
        raise ForcedTermination()
