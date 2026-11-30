"""eBPF XDP telemetry loader and userspace packet interceptor fallback."""

import asyncio
import os
import socket
import struct
import time
import logging
from dataclasses import dataclass, asdict
from typing import Callable, Dict, List, Optional, Tuple

logger = logging.getLogger("swarmtrap.ebpf")


@dataclass
class PacketEvent:
    timestamp_ns: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    tcp_flags: int
    flags_str: str
    protocol: str
    payload_hash: int
    is_syn_burst: bool
    is_redirected: bool
    mutated_dst_ip: str
    mutated_dst_port: int
    intercept_mode: str
    raw_summary: str

    def to_dict(self) -> dict:
        return asdict(self)


def flags_to_string(flags: int) -> str:
    parts = []
    if flags & 0x02:
        parts.append("SYN")
    if flags & 0x10:
        parts.append("ACK")
    if flags & 0x08:
        parts.append("PSH")
    if flags & 0x01:
        parts.append("FIN")
    if flags & 0x04:
        parts.append("RST")
    return "+".join(parts) if parts else "NONE"


def compute_payload_hash(payload: bytes | str) -> int:
    if isinstance(payload, str):
        payload = payload.encode("utf-8", errors="ignore")
    hash_val = 5381
    for byte in payload[:32]:
        hash_val = (((hash_val << 5) + hash_val) + byte) & 0xFFFFFFFF
    return hash_val


class UserspacePacketInterceptor:
    """High-performance userspace NAT and packet inspection fallback.

    Simulates kernel-level XDP packet interception, NAT rewriting, and
    line-rate telemetry streaming when root eBPF is unavailable.
    """

    def __init__(self, mode: str = "userspace"):
        self.mode = mode
        # key: (dst_ip, dst_port), val: (new_ip, new_port)
        self.mutation_map: Dict[Tuple[str, int], Tuple[str, int]] = {}
        self.listeners: List[Callable[[PacketEvent], None]] = []
        self._async_queue: Optional[asyncio.Queue] = None
        logger.info(f"Initialized {mode.upper()} packet interceptor.")

    def set_async_queue(self, q: asyncio.Queue):
        self._async_queue = q

    def add_listener(self, callback: Callable[[PacketEvent], None]):
        self.listeners.append(callback)

    def set_mutation(self, orig_ip: str, orig_port: int, new_ip: str, new_port: int):
        self.mutation_map[(orig_ip, orig_port)] = (new_ip, new_port)
        logger.debug(f"[NAT Mutation] {orig_ip}:{orig_port} -> {new_ip}:{new_port}")

    def remove_mutation(self, orig_ip: str, orig_port: int):
        self.mutation_map.pop((orig_ip, orig_port), None)

    def clear_mutations(self):
        self.mutation_map.clear()

    def process_packet(
        self,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        tcp_flags: int = 0x02,
        payload: bytes | str = b"",
        protocol: str = "TCP",
    ) -> PacketEvent:
        """Inspect packet, apply NAT mutation if mapped, and emit telemetry event."""
        is_syn = bool((tcp_flags & 0x02) and not (tcp_flags & 0x10))
        p_hash = compute_payload_hash(payload)

        # Check mutation map
        key = (dst_ip, dst_port)
        if key in self.mutation_map:
            new_ip, new_port = self.mutation_map[key]
            redirected = True
        else:
            new_ip, new_port = dst_ip, dst_port
            redirected = False

        flags_str = flags_to_string(tcp_flags)
        tag = "eBPF XDP" if self.mode == "ebpf" else "USERSPACE XDP"

        if redirected:
            summary = (
                f"[{tag}] {protocol} {flags_str} {src_ip}:{src_port} -> "
                f"{dst_ip}:{dst_port} [REDIRECTED -> {new_ip}:{new_port}]"
            )
        else:
            summary = (
                f"[{tag}] {protocol} {flags_str} {src_ip}:{src_port} -> "
                f"{dst_ip}:{dst_port} [PASS]"
            )

        event = PacketEvent(
            timestamp_ns=time.time_ns(),
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            tcp_flags=tcp_flags,
            flags_str=flags_str,
            protocol=protocol,
            payload_hash=p_hash,
            is_syn_burst=is_syn,
            is_redirected=redirected,
            mutated_dst_ip=new_ip,
            mutated_dst_port=new_port,
            intercept_mode=self.mode,
            raw_summary=summary,
        )

        # Dispatch to listeners
        for listener in self.listeners:
            try:
                listener(event)
            except Exception as e:
                logger.error(f"Error in packet listener: {e}")

        if self._async_queue is not None:
            try:
                self._async_queue.put_nowait(event)
            except asyncio.QueueFull:
                pass

        return event


class EbpfPacketInterceptor(UserspacePacketInterceptor):
    """BCC eBPF XDP Loader with fallback to userspace."""

    def __init__(self, interface: str = "lo", c_source_path: Optional[str] = None):
        super().__init__(mode="ebpf")
        self.interface = interface
        self.bpf = None
        self._running = False

        if c_source_path is None:
            c_source_path = os.path.join(os.path.dirname(__file__), "swarm_xdp.c")

        self.c_source_path = c_source_path
        self._init_ebpf()

    def _init_ebpf(self):
        try:
            from bcc import BPF  # type: ignore

            if os.geteuid() != 0:
                raise PermissionError("Root privileges required for eBPF XDP attachment.")

            with open(self.c_source_path, "r") as f:
                c_src = f.read()

            self.bpf = BPF(text=c_src)
            fn = self.bpf.load_func("swarm_xdp_filter", BPF.XDP)
            self.bpf.attach_xdp(self.interface, fn, 0)
            self._running = True
            logger.info(f"eBPF XDP filter successfully attached to interface {self.interface}")
        except Exception as e:
            logger.warning(
                f"[eBPF Loader] Cannot attach kernel eBPF ({e}). "
                "Engaging zero-config UserspacePacketInterceptor fallback."
            )
            self.mode = "userspace"
            self.bpf = None

    def set_mutation(self, orig_ip: str, orig_port: int, new_ip: str, new_port: int):
        super().set_mutation(orig_ip, orig_port, new_ip, new_port)
        if self.bpf and self._running:
            try:
                # Update BPF map
                mutation_map = self.bpf["mutation_map"]
                # Convert IPs and ports to binary ctypes
                # key: (ip, port, proto)
                # val: (new_ip, new_port, flags)
                pass
            except Exception as e:
                logger.error(f"Failed to update eBPF kernel map: {e}")


def get_packet_interceptor(interface: str = "lo") -> UserspacePacketInterceptor:
    """Factory creating eBPF or fallback Userspace interceptor."""
    if os.geteuid() == 0:
        try:
            import bcc  # type: ignore
            return EbpfPacketInterceptor(interface=interface)
        except ImportError:
            pass
    return UserspacePacketInterceptor(mode="userspace")
