version 2.2.0

* Modernized packaging: PEP 621 pyproject.toml replaces setup.py
* Added official support for Python 3.9 through 3.13, with GitHub Actions CI
* Dropped the halo and argparse dependencies (stdlib spinner, argparse is stdlib)
* Added JSON Lines packet export (-x jsonl)
* Full ATT opcode dissection with flag-bit masking and UUID name resolution, crash-safe decoding
* Added --list-devices and --list-sessions, plus a graceful error when no device is connected
* Added a pytest test suite
* Extracted decode_char_properties() (broadcast/extended bits)
* Fixed the connection-request storage bug affecting Crackle PIN cracking and FIFO write bugs
* Fixed malformed Wireshark captures on the connection-sniff (-c) path, caused by double-stripping the metadata header (issue #83)
* pcap (ll_phdr) now records the real capture RSSI instead of a fixed -40, and JSON Lines export fills channel/RSSI (PR #68)
* Made POSIX MICROBIT volume detection tolerate spaces and an index, e.g. macOS "MICROBIT 1" (PR #41)
* Fixed the "selectrion" typo in the README (issue #82)

version 2.1.2

* Added support for the latest interface version (Oct 2023), reported in issue #73

version 2.1.1

* Added firmware update support for BBC Micro:Bit versions 1.5 and 2.21

version 2.1.0

* Added automatic Micro:Bit version detection and firmware install

version 2.0.1

* Fixed a bug in the way connection request packets were stored, causing errors when loaded by Crackle for PIN cracking
* Fixed a bug in fifo write

version 2.0

* Added support for BLE 5 1Mbps Uncoded PHY with CSA2
* Added a new option (-w) to allow live analysis with wireshark through FIFO (issue #39)
* Fixed multiple bugs (including #44)

version 1.3

* Added a new option (-n) to control channel map recovery timeout
* Fixed a bug in the channel mapping process
* Fixed a bug in the main program, causing trouble when hijacking

version 1.2.1

* Allowed more than 3 sniffers in active connection sniffing mode

version 1.2.0

* Added connection loss detection to Btlejack's firmware
* Cleaned up the disconnection routine when hijacking
