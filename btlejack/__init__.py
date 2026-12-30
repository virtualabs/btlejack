#!/usr/bin/python3
"""
Btlejack, a Bluetooth Low Energy Swiss-army knife

Btlejack is able to sniff newly created and already existing Bluetooth Low
Energy connections, as well as jamming or hijacking them.

It works with a compatible hardware (usually a BBC Micro:Bit) preprogrammed
with the correct firmware.
"""

import datetime
import os
import re
import shutil
import signal
import sys
from argparse import ArgumentParser
from subprocess import check_output

from btlejack.helpers import bytes_to_bd_addr  # noqa: F401  (re-exported for callers/tests)
from btlejack.link import DeviceError, list_devices
from btlejack.pcap import (
    FifoError,
    JsonLinesWriter,
    PcapBlePHDRWriter,
    PcapBleWriter,
    PcapNordicTapWriter,
)
from btlejack.session import BtlejackSession, BtlejackSessionError
from btlejack.ui import (
    CLIAccessAddressSniffer,
    CLIConnectionRecovery,
    CLIConnectionSniffer,
    ForcedTermination,
    SnifferUpgradeRequired,
)
from btlejack.version import VERSION


def bd_address_to_int(bd_address):
    """
    Helper function converting a BD address to the corresponding integer value.
    """
    addr_bytes = [int(v, 16) for v in bd_address.lower().split(':')]
    if len(addr_bytes) != 6:
        return None
    else:
        addr_value =  addr_bytes[0] << (8 * 5)
        addr_value |= addr_bytes[1] << (8 * 4)
        addr_value |= addr_bytes[2] << (8 * 3)
        addr_value |= addr_bytes[3] << (8 * 2)
        addr_value |= addr_bytes[4] << (8 * 1)
        addr_value |= addr_bytes[5] << (8 * 0)
        return addr_value


def main():
    """
    Btlejack main routine for CLI
    """
    parser = ArgumentParser('btlejack')
    parser.add_argument(
        '-d',
        '--device',
        dest='devices',
        action='append',
        type=str,
        help='Micro:Bit device serial port'
    )

    parser.add_argument(
        '-5',
        '--ble5',
        dest='v5',
        action='store_true',
        default=False,
        help='Force BLE v5 mode'
    )

    parser.add_argument(
        '-s',
        '--scan-connections',
        dest='scan_aa',
        action='store_true',
        default=False,
        help='Scan for active BLE connections'
    )

    parser.add_argument(
        '-f',
        '--follow',
        dest='follow',
        type=str,
        help='Follow an active connection'
    )

    parser.add_argument(
        '-c',
        '--connreq',
        dest='connreq',
        type=str,
        help='Sniff new BTLE connections on multiple channels if possible'
    )

    parser.add_argument(
        '-m',
        '--channel-map',
        dest='chm',
        type=str,
        default=None,
        help='Set channel map'
    )

    parser.add_argument(
        '-p',
        '--hop-interval',
        dest='hop',
        type=int,
        default=None,
        help='Set hop interval'
    )

    parser.add_argument(
        '-v',
        '--verbose',
        dest='verbose',
        action='store_true',
        default=False,
        help='Enable verbose mode'
    )

    parser.add_argument(
        '-o',
        '--output',
        dest='output',
        default=None,
        help='Output file'
    )

    parser.add_argument(
        '-w',
        '--wireshark-fifo',
        dest='output_fifo',
        default=None,
        help='Fifo path (for wireshark)'
    )

    parser.add_argument(
        '-x',
        '--output-format',
        dest='output_format',
        type=str.lower,
        choices=['ll_phdr', 'nordic', 'pcap', 'jsonl'],
        default=None,
        help='Output format: `ll_phdr`, `nordic`, `pcap` (default) or `jsonl`'
    )

    parser.add_argument(
        '-j',
        '--jamming',
        dest='jamming',
        default=False,
        action='store_true',
        help='Jam an active connection (only performed in conjunction with -f option)'
    )

    parser.add_argument(
        '-t',
        '--hijack',
        dest='hijack',
        default=False,
        action='store_true',
        help='Hijack an active connection (only performed in conjunction with -f option)'
    )

    parser.add_argument(
        '-k',
        '--crc',
        dest='crc',
        help='CRCInit value'
    )

    parser.add_argument(
        '-z',
        '--clear',
        action='store_true',
        dest='flush',
        default=False,
        help='Clear stored connections parameters'
    )

    parser.add_argument(
        '-i',
        '--install',
        action='store_true',
        dest='install',
        help='Install latest version of firmware on every sniffer'
    )

    parser.add_argument(
        '-n',
        '--timeout',
        dest='timeout',
        default=0,
        type=int,
        help='Channel map recovery timeout'
    )

    parser.add_argument(
        '--list-devices',
        action='store_true',
        dest='list_devices',
        default=False,
        help='List connected Micro:Bit devices and exit'
    )

    parser.add_argument(
        '--list-sessions',
        action='store_true',
        dest='list_sessions',
        default=False,
        help='List cached connections and exit'
    )

    args = parser.parse_args()
    supervisor = None

    print(f'BtleJack version {VERSION}')
    print('')

    if args.list_devices:
        devices = list_devices()
        if devices:
            for port, description in devices:
                print(f'{port} — {description}')
        else:
            print('[i] No compatible Micro:Bit device found')
        sys.exit(0)

    if args.list_sessions:
        session = BtlejackSession.get_instance()
        session.load()
        if session.connections:
            for aa, params in session.connections.items():
                crcinit = params.get('crcinit')
                chm = params.get('chm', params.get('channel_map'))
                start = params.get('start')
                start_str = (
                    datetime.datetime.fromtimestamp(start).strftime('%Y-%m-%d %H:%M:%S')
                    if start else 'unknown'
                )
                print(f'AA: {aa}  crcinit: {crcinit}  channel map: {chm}  started: {start_str}')
        else:
            print('[i] No cached connections')
        sys.exit(0)

    # upgrade sniffers
    if args.install:
        # retrieve the embedded firmware version
        _dir, _filename = os.path.split(__file__)

        fw_v1_path = os.path.join(_dir, "data", "btlejack-fw-v1.hex")
        fw_v2_path = os.path.join(_dir, "data", "btlejack-fw-v2.hex")

        supported_fw_versions = {
            234: fw_v1_path,
            241: fw_v1_path,
            249: fw_v1_path,
            253: fw_v1_path,
            255: fw_v2_path,
            256: fw_v2_path,
            257: fw_v2_path,
            258: fw_v2_path
        }

        if os.name == 'posix':
            flashed = 0
            for line in check_output(['mount']).splitlines():
                line = line.decode('ascii', errors='replace')
                # Capture the mount point of a MICROBIT volume, tolerating
                # spaces and a trailing index (e.g. macOS "MICROBIT 1"). The
                # old split()[2] + MICROBIT[0-9]*$ match dropped those (#41).
                match = re.match(r'^\S+ on (.*MICROBIT(?:\s?[0-9]+)?)', line)
                if match:
                    vol = match.group(1)
                    # Determine Micro:Bit version, as specified in
                    # https://microbit.org/get-started/user-guide/firmware/
                    try:
                        # Retrieve firmware version
                        firmware_version = 0
                        details_path = os.path.join(vol, 'DETAILS.TXT')
                        if os.path.exists(details_path) and os.path.isfile(details_path):
                            # Read DETAILS.TXT
                            with open(details_path, 'r') as details_file:
                                details = details_file.read()
                            version = re.findall('Interface Version: ([0-9]+)', details)
                            if len(version) > 0:
                                firmware_version = int(version[0])

                        # Pick the correct Btlejack firmware and deploy
                        if firmware_version > 0 and firmware_version in supported_fw_versions:
                            fw_path = supported_fw_versions[firmware_version]
                            print(f'[i] Flashing {vol} with {os.path.basename(fw_path)} ...')
                            path = os.path.join(vol, 'fw.hex')
                            # copy our firmware on it
                            shutil.copyfile(fw_path, path)
                            flashed += 1
                        else:
                            print(f'[!] Micro:Bit version could not be determined for {vol}')

                    except IOError:
                        print(f'[!] Could not access DETAILS.TXT for {vol}')

            if flashed > 0:
                print(f'[i] Flashed {flashed} devices')
            else:
                print('[i] No sniffer found, make sure all your devices are mounted as mass storage devices before flashing.')
            sys.exit(0)
        else:
            print('[!] This feature does not support your operating system, sorry.')

    if args.flush:
        try:
            BtlejackSession.get_instance().clear()
            print('[i] Stored connections cleared')
        except BtlejackSessionError:
            pass
    else:
        try:
            BtlejackSession.get_instance().load()
        except BtlejackSessionError:
            print('[!] Cannot load connections cache')

    # Create output if required
    if args.output is not None or args.output_fifo is not None:
        fmt = (args.output_format or 'pcap').lower().strip()
        if fmt == 'nordic':
            output = PcapNordicTapWriter(args.output, args.output_fifo)
        elif fmt == 'll_phdr':
            output = PcapBlePHDRWriter(args.output, args.output_fifo)
        elif fmt == 'jsonl':
            if args.output is None:
                print('[!] jsonl output does not support --output-fifo; use -o FILE')
                sys.exit(-1)
            output = JsonLinesWriter(output=args.output)
        else:
            if args.output_format is None:
                print('[i] No output format supplied, pcap format will be used')
            output = PcapBleWriter(args.output, args.output_fifo)
    else:
        output = None


    if args.scan_aa:
        try:
            supervisor = CLIAccessAddressSniffer(verbose=args.verbose, devices=args.devices)
        except DeviceError:
            print('[!] Please connect a compatible Micro:Bit in order to use BtleJack')
            sys.exit(-1)

    elif args.follow is not None:
        try:
            aa = int(args.follow, 16)
        except ValueError:
            print('[!] Invalid access address')
            sys.exit(-1)
        if args.chm is not None:
            chm = int(args.chm, 16)
        else:
            chm = None
        if args.crc is not None:
            crc = int(args.crc, 16)
        else:
            crc = None

        if args.hop is not None:
            hop = args.hop
        else:
            hop = None
        try:
            cached_parameters = BtlejackSession.get_instance().find_connection(aa)
            if cached_parameters is not None:
                # override parameters with those stored in cache
                for param in cached_parameters:
                    if param == 'crcinit':
                        crc = cached_parameters[param]
                creation_date = datetime.datetime.fromtimestamp(
                    cached_parameters['start']
                ).strftime('%Y-%m-%d %H:%M:%S')
                print(f'[i] Using cached parameters (created on {creation_date})')

            try:
                supervisor = CLIConnectionRecovery(
                    aa,
                    channel_map=chm,
                    hijack=args.hijack,
                    jamming=args.jamming,
                    hop_interval=hop,
                    crc=crc,
                    output=output,
                    verbose=args.verbose,
                    devices=args.devices,
                    timeout=args.timeout,
                    v5=args.v5
                )
            except SnifferUpgradeRequired:
                print("[i] Quitting, please upgrade your sniffer firmware (-i option if you are using a Micro:Bit)")

        except DeviceError:
            print('[!] Please connect a compatible Micro:Bit in order to use BtleJack')
            sys.exit(-1)

    elif args.connreq is not None:
        # Support magic word "any" and "*" as wildcards
        if args.connreq.lower() == 'any':
            args.connreq = 'ff:ff:ff:ff:ff:ff'
        bd_addr_int = bd_address_to_int(args.connreq)
        if bd_addr_int is not None:
            # address is okay, feed our sniffer
            try:
                supervisor = CLIConnectionSniffer(
                    bd_addr_int,
                    output=output,
                    verbose=args.verbose,
                    devices=args.devices
                )
            except SnifferUpgradeRequired:
                print("[i] Quitting, please upgrade your sniffer firmware (-i option if you are using a Micro:Bit)")
            except DeviceError:
                print('[!] Please connect a compatible Micro:Bit in order to use BtleJack')
                sys.exit(-1)
        else:
            print(f'[!] Wrong Bluetooth Address format: {args.connreq}')
    elif not args.flush and not args.install:
        parser.print_help()
        sys.exit(-2)


    try:
        # install a handler in case CTRL-C is pressed
        def ctrlc_handler(signum, frame):
            if output is not None:
                print('[i] Stopping capture process ...')
                output.close()
            raise ForcedTermination()

        signal.signal(signal.SIGINT, ctrlc_handler)

        if supervisor is not None:
            while True:
                supervisor.process_packets()
    except ForcedTermination:
        print('[i] Quitting')
    except IOError:
        print('[!] File access/write error occured, quitting.')
    except FifoError:
        print('[!] An error occured while accessing fifo.')
