"""Detection modules for Network Watchdog.

Each detector is a small object with an `inspect(packet)` method that Scapy
calls for every captured packet. Detectors never print and never touch the
network themselves — they only read packets and write findings through
`storage`. This keeps them independent and easy to test.
"""
