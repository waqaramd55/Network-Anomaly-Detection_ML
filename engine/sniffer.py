"""
Packet sources: live capture from a network card, or packets read from a PCAP file.

Live capture uses Npcap (Windows) / libpcap (Linux, macOS) through Scapy. The network card
hands every frame it sees to the capture driver; a BPF (Berkeley Packet Filter) expression,
compiled into the kernel driver, drops unwanted packets before they reach Python.

Who may capture: on Windows it depends on how Npcap was installed. By default every user may;
with the option "Restrict Npcap driver's access to Administrators only" a normal program may not.
Linux and macOS need root, because capturing gives raw access to all traffic on the interface.
"""
from __future__ import annotations

import ctypes
import os
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

from .packet import PacketInfo, parse_packet

DEFAULT_BPF = "tcp or udp"       # only what the flow engine uses; ARP, ICMP etc. are dropped in the driver


def is_admin() -> bool:
    try:
        if os.name == "nt":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except (AttributeError, OSError):
        return False


def capture_problem() -> str | None:
    """Why this program cannot capture live traffic, or None if it can."""
    if os.name != "nt":
        return None if is_admin() else "Live capture needs root rights: start the server with sudo."
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\npcap\Parameters") as key:
            try:
                restricted = bool(winreg.QueryValueEx(key, "AdminOnly")[0])
            except FileNotFoundError:
                restricted = False
    except OSError:
        return "Live capture needs the Npcap driver, which is not installed (it comes with Wireshark, or from npcap.com)."
    if restricted and not is_admin():
        return "Npcap was installed for administrators only: start the server from a 'Run as administrator' terminal."
    return None


def loopback_interface() -> str | None:
    """The network inside this computer (127.0.0.0/8)."""
    return next((i["name"] for i in list_interfaces() if i["ip"].startswith("127.")), None)


def list_interfaces() -> list[dict]:
    """Network interfaces that can be captured on, with their IPv4 address."""
    from scapy.all import get_working_ifaces
    out = []
    for i in get_working_ifaces():
        out.append({"name": i.name, "description": getattr(i, "description", "") or "",
                    "ip": i.ip or "", "mac": i.mac or ""})
    return sorted(out, key=lambda d: (d["ip"] == "" or d["ip"].startswith("169.254"), d["name"]))


def read_pcap(path: str | Path, progress: Callable[[int], None] | None = None,
              every: int = 2000) -> Iterator[PacketInfo]:
    """Stream packets from a .pcap / .pcapng file one at a time (works for files bigger than RAM).

    progress: optional callback, called every `every` packets with the number of bytes read so far
    (the dashboard turns it into a progress bar)."""
    # scapy.all (not just scapy.utils) registers the link-layer decoders: without them a capture's
    # link type 1 (Ethernet) is unknown and every frame would be read as raw bytes.
    from scapy.all import PcapReader
    with PcapReader(str(path)) as reader:
        for i, pkt in enumerate(reader, 1):
            if progress is not None and i % every == 0:
                progress(reader.f.tell())
            info = parse_packet(pkt)
            if info is not None:
                yield info


class LiveCapture:
    """Captures packets in a background thread and passes each parsed packet to `on_packet`."""

    def __init__(self, iface: str, on_packet: Callable[[PacketInfo], None], bpf: str = DEFAULT_BPF):
        self.iface, self.on_packet, self.bpf = iface, on_packet, bpf
        self.captured = 0
        self.ignored = 0
        self._sniffer = None

    def _handle(self, pkt) -> None:
        info = parse_packet(pkt)
        if info is None:
            self.ignored += 1
            return
        self.captured += 1
        self.on_packet(info)

    def start(self) -> None:
        from scapy.all import AsyncSniffer
        # store=False: do not keep packets in memory (the flow table keeps only statistics)
        # promisc=False: only traffic to and from this computer, not other people's on the same network
        ready = threading.Event()
        self._sniffer = AsyncSniffer(iface=self.iface, filter=self.bpf, prn=self._handle, store=False,
                                     promisc=False, started_callback=ready.set)
        self._sniffer.start()
        # The capture opens in its own thread, so an error there would pass unnoticed: wait for the result.
        for _ in range(100):
            if ready.wait(0.1):
                return
            if not self._sniffer.thread.is_alive():
                raise RuntimeError(str(getattr(self._sniffer, "exception", None) or "the capture driver did not open"))
        raise RuntimeError("the capture driver did not answer within 10 seconds")

    def stop(self) -> None:
        if self._sniffer is not None and self._sniffer.running:
            self._sniffer.stop()

    @property
    def running(self) -> bool:
        return self._sniffer is not None and self._sniffer.running
