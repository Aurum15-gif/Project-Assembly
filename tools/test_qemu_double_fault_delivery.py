#!/usr/bin/env python3
"""Host-side contract tests for the QEMU double-fault delivery harness."""
from __future__ import annotations

import json
import socket
import threading
import unittest
from pathlib import Path

from qemu_boot_test import (APIC_TIMER_MARKER, AP_INIT_MARKER, AP_INIT_COMPLETE_MARKER, AP_TRAMPOLINE_READY_MARKER, AP_TRAMPOLINE_ARRIVED_MARKER, AP_SCHEDULER_READY_MARKER, AP_SCHEDULER_IDLE_MARKER, AP_ONLINE_MARKER, AP_REMOTE_TLB_MARKER, AP_LOCAL_TIMER_MARKER, AP_LOCAL_TIMER_COUNT_MARKER, AP_LOCAL_SCHEDULER_MARKER, AP_LOCAL_SCHEDULER_A_RUNS_MARKER, AP_LOCAL_SCHEDULER_B_RUNS_MARKER, AP_LOCAL_SCHEDULER_SWITCHES_MARKER, AP_RESOURCE_RESERVED_MARKER, AP_RESOURCE_BATCH_MARKER, AP_RESOURCE_GATE_MARKER, AP_RESOURCE_MAPPED_MARKER, AP_RESOURCE_MAP_GATE_MARKER, BOOT_PROGRESS_MARKERS, FATAL_MARKERS, READY_MARKER, SCHEDULER_MARKER, SCHEDULER_OUTPUT_SEQUENCE, QEMU_VCPU_COUNT)
from qemu_double_fault_delivery_test import (
    DOUBLE_FAULT_BAD_RSP,
    DOUBLE_FAULT_DELIVERY_MARKER,
    GDB_REG_RIP,
    GDB_REG_RSP,
    GdbRemote,
    QmpRemote,
    build_double_fault_qemu_command,
    encode_rsp_packet,
    find_unique_image_offset,
    parse_current_thread_reply,
    parse_map_symbol,
    parse_stopped_thread_id,
    validate_double_fault_serial_output,
)


def _ready_markers(markers=BOOT_PROGRESS_MARKERS):
    progress = list(markers)
    apic_ids = range(1, QEMU_VCPU_COUNT)
    if APIC_TIMER_MARKER in progress:
        progress[progress.index(APIC_TIMER_MARKER)] += " 0000000000000001"
    if AP_RESOURCE_BATCH_MARKER in progress:
        index = progress.index(AP_RESOURCE_BATCH_MARKER)
        reservations = [
            AP_RESOURCE_RESERVED_MARKER + f" {apic_id:016X}"
            for apic_id in apic_ids
        ]
        progress[index:index + 1] = [
            *reservations,
            AP_RESOURCE_BATCH_MARKER + f" {QEMU_VCPU_COUNT - 1:016X}",
        ]
    if AP_RESOURCE_MAP_GATE_MARKER in progress:
        index = progress.index(AP_RESOURCE_MAP_GATE_MARKER)
        progress[index:index] = [
            AP_RESOURCE_MAPPED_MARKER + f" {apic_id:016X}"
            for apic_id in apic_ids
        ]
    if AP_TRAMPOLINE_READY_MARKER in progress:
        index = progress.index(AP_TRAMPOLINE_READY_MARKER)
        groups = []
        for apic_id in apic_ids:
            value = f" {apic_id:016X}"
            groups.extend((
                AP_INIT_MARKER + value,
                AP_TRAMPOLINE_READY_MARKER + value,
                AP_TRAMPOLINE_ARRIVED_MARKER + value,
                AP_SCHEDULER_READY_MARKER + value,
                AP_SCHEDULER_IDLE_MARKER + value,
            ))
        progress[index:index + 4] = groups
    if AP_ONLINE_MARKER in progress:
        index = progress.index(AP_ONLINE_MARKER)
        progress[index:index + 1] = [
            AP_ONLINE_MARKER + f" {apic_id:016X}" for apic_id in apic_ids
        ]
    if AP_REMOTE_TLB_MARKER in progress:
        index = progress.index(AP_REMOTE_TLB_MARKER)
        progress[index:index + 1] = [
            AP_REMOTE_TLB_MARKER + f" {apic_id:016X}" for apic_id in apic_ids
        ]
    if AP_LOCAL_TIMER_MARKER in progress:
        index = progress.index(AP_LOCAL_TIMER_MARKER)
        timer_records = []
        for apic_id in apic_ids:
            timer_records.extend((
                AP_LOCAL_TIMER_MARKER + f" {apic_id:016X}",
                AP_LOCAL_TIMER_COUNT_MARKER + " 0000000000000001",
            ))
        progress[index:index + 1] = timer_records
    if AP_LOCAL_SCHEDULER_MARKER in progress:
        index = progress.index(AP_LOCAL_SCHEDULER_MARKER)
        scheduler_records = []
        for apic_id in apic_ids:
            scheduler_records.extend((
                AP_LOCAL_SCHEDULER_MARKER + f" {apic_id:016X}",
                AP_LOCAL_SCHEDULER_A_RUNS_MARKER + " 0000000000000001",
                AP_LOCAL_SCHEDULER_B_RUNS_MARKER + " 0000000000000001",
                AP_LOCAL_SCHEDULER_SWITCHES_MARKER + " 0000000000000002",
            ))
        progress[index:index + 1] = scheduler_records
    if SCHEDULER_MARKER in progress:
        progress.insert(progress.index(SCHEDULER_MARKER), SCHEDULER_OUTPUT_SEQUENCE)
    return tuple(progress)

class QemuDoubleFaultDeliveryTests(unittest.TestCase):
    def _ready_output(self) -> str:
        return "\n".join((*_ready_markers(), READY_MARKER))

    def test_vector8_marker_and_fatal_halt_must_follow_ready(self) -> None:
        output = "\n".join((self._ready_output(), DOUBLE_FAULT_DELIVERY_MARKER, FATAL_MARKERS[0]))
        passed, detail = validate_double_fault_serial_output(output)
        self.assertTrue(passed, detail)
        self.assertIn("IST1", detail)

    def test_nmi_or_mce_marker_is_not_a_double_fault_pass(self) -> None:
        output = "\n".join((
            self._ready_output(),
            "Project Assembly: NMI vector 2 dispatched",
            "Project Assembly: machine-check vector 18 dispatched",
            FATAL_MARKERS[0],
        ))
        passed, detail = validate_double_fault_serial_output(output)
        self.assertFalse(passed)
        self.assertIn("vector-8", detail)

    def test_double_fault_marker_without_common_fatal_marker_is_not_pass(self) -> None:
        passed, detail = validate_double_fault_serial_output(
            "\n".join((self._ready_output(), DOUBLE_FAULT_DELIVERY_MARKER))
        )
        self.assertFalse(passed)
        self.assertIn("fatal halt", detail)

    def test_double_fault_marker_before_ready_is_rejected(self) -> None:
        passed, detail = validate_double_fault_serial_output(
            "\n".join((DOUBLE_FAULT_DELIVERY_MARKER, *_ready_markers(), READY_MARKER, FATAL_MARKERS[0]))
        )
        self.assertFalse(passed)
        self.assertIn("after READY", detail)

    def test_identity_plan_unavailable_cannot_claim_ready(self) -> None:
        markers = list(_ready_markers())
        markers[7] = "Project Assembly: boot-continuity identity-map plan unavailable"
        output = "\n".join((*markers, READY_MARKER, DOUBLE_FAULT_DELIVERY_MARKER, FATAL_MARKERS[0]))
        passed, detail = validate_double_fault_serial_output(output)
        self.assertFalse(passed)
        self.assertIn("kernel READY marker preceded or omitted startup milestones", detail)

    def test_qmp_capabilities_and_stop_commands_are_acknowledged(self) -> None:
        client, server = socket.socketpair()
        self.addCleanup(client.close)
        self.addCleanup(server.close)
        server.settimeout(2.0)
        greeting = {"QMP": {"version": {}, "capabilities": []}}
        server.sendall(json.dumps(greeting).encode("utf-8") + bytes((13, 10)))

        observed: list[dict[str, object]] = []

        def respond() -> None:
            responses = (
                {"return": {}, "id": "caps"},
                {"return": {}, "id": "stop"},
                {"return": {}, "id": "inject-nmi"},
                {"return": {}, "id": "continue"},
                {"return": {"running": True, "status": "running"}, "id": "status"},
            )
            for index, response in enumerate(responses):
                request = bytearray()
                while not request.endswith(bytes((10,))):
                    part = server.recv(1)
                    if not part:
                        raise RuntimeError("QMP client closed before sending commands")
                    request.extend(part)
                parsed = json.loads(request.decode("utf-8"))
                observed.append(parsed)
                if index == 0:
                    event = {"event": "STOP"}
                    server.sendall(json.dumps(event).encode("utf-8") + bytes((13, 10)))
                server.sendall(json.dumps(response).encode("utf-8") + bytes((13, 10)))

        worker = threading.Thread(target=respond, daemon=True)
        worker.start()
        qmp = QmpRemote(client, timeout=2.0)
        qmp.execute("qmp_capabilities", "caps")
        qmp.execute("stop", "stop")
        qmp.execute("inject-nmi", "inject-nmi")
        qmp.execute("cont", "continue")
        status = qmp.execute("query-status", "status")
        self.assertTrue(status["return"]["running"])
        worker.join(timeout=2.0)
        self.assertFalse(worker.is_alive())
        self.assertEqual(
            [item["execute"] for item in observed],
            ["qmp_capabilities", "stop", "inject-nmi", "cont", "query-status"],
        )

    def test_gdb_memory_write_packet_is_acknowledged_and_read_back(self) -> None:
        client, server = socket.socketpair()
        self.addCleanup(client.close)
        self.addCleanup(server.close)
        server.settimeout(2.0)
        received: list[str] = []

        def serve() -> None:
            for response in ("OK", "01"):
                packet = bytearray()
                while not packet.endswith(b"#"):
                    part = server.recv(1)
                    if not part:
                        raise RuntimeError("GDB client closed before sending a packet")
                    packet.extend(part)
                checksum = server.recv(2)
                received.append((bytes(packet) + checksum).decode("ascii"))
                server.sendall(b"+")
                server.sendall(encode_rsp_packet(response))
                acknowledgement = server.recv(1)
                if acknowledgement != b"+":
                    raise RuntimeError(f"GDB client did not acknowledge response: {acknowledgement!r}")

        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        debugger = GdbRemote(client, timeout=2.0)
        debugger.write_memory(0x1000, b"\x01")
        worker.join(timeout=2.0)
        self.assertFalse(worker.is_alive())
        self.assertEqual([packet.split("#", 1)[0] for packet in received], ["$M1000,1:01", "$m1000,1"])

    def test_rsp_packet_checksum_and_framing(self) -> None:
        packet = encode_rsp_packet("qSupported")
        self.assertEqual(packet, b"$qSupported#37")

    def test_gdb_stop_reply_extracts_multiprocess_thread_id(self) -> None:
        self.assertEqual(parse_stopped_thread_id("T05thread:p01.01;"), "p01.01")
        self.assertEqual(parse_stopped_thread_id("T05;thread:01;core:0;"), "01")
        with self.assertRaises(ValueError):
            parse_stopped_thread_id("T05;core:0;")

    def test_gdb_qc_reply_supplies_thread_when_stop_reply_omits_it(self) -> None:
        # QEMU 11 replies 'T05core:01;' to '?', so the test falls back to qC.
        with self.assertRaises(ValueError):
            parse_stopped_thread_id("T05core:01;")
        self.assertEqual(parse_current_thread_reply("QCp01.01"), "p01.01")
        self.assertEqual(parse_current_thread_reply("QC01"), "01")
        for bad in ("", "QC", "OK", "E01"):
            with self.subTest(reply=bad), self.assertRaises(ValueError):
                parse_current_thread_reply(bad)

    def test_map_parser_resolves_exact_symbol_vma(self) -> None:
        text = (
            "             VMA              LMA     Size Align Out     In      Symbol\n"
            "            1000             1000        0     1                 kernel_entry\n"
            "            251b             251b        0     1 double_fault_test_trigger\n"
        )
        self.assertEqual(parse_map_symbol(text, "double_fault_test_trigger"), 0x251B)

    def test_map_parser_rejects_missing_or_ambiguous_symbol(self) -> None:
        with self.assertRaises(ValueError):
            parse_map_symbol("1000 1000 0 1 symbol other\n", "double_fault_test_trigger")
        duplicate = (
            "1000 1000 0 1 symbol double_fault_test_trigger\n"
            "2000 2000 0 1 symbol double_fault_test_trigger\n"
        )
        with self.assertRaises(ValueError):
            parse_map_symbol(duplicate, "double_fault_test_trigger")

    def test_image_offset_matches_guest_code_window_uniquely(self) -> None:
        image = bytes(range(128))
        self.assertEqual(find_unique_image_offset(image, image[37:101]), 37)

    def test_image_offset_rejects_ambiguous_instruction_window(self) -> None:
        with self.assertRaises(ValueError):
            find_unique_image_offset(b"A" * 256, b"A" * 64)

    def test_bad_stack_is_noncanonical_and_register_contract_is_x86_64(self) -> None:
        self.assertEqual(GDB_REG_RSP, 7)
        self.assertEqual(GDB_REG_RIP, 16)
        self.assertEqual(DOUBLE_FAULT_BAD_RSP, 0x0200000000000008)
        self.assertGreater(DOUBLE_FAULT_BAD_RSP, 0x0000800000000000)
        self.assertLess(DOUBLE_FAULT_BAD_RSP, 0xFFFF800000000000)

    def test_qemu_command_exposes_only_a_private_gdb_unix_socket(self) -> None:
        command = build_double_fault_qemu_command(
            "qemu-system-x86_64",
            Path("build/esp"),
            Path("CODE.fd"),
            Path("VARS.fd"),
            Path("double-fault.serial.log"),
            Path("/tmp/pa-double-fault-gdb.sock"),
            Path("/tmp/pa-double-fault-qmp.sock"),
        )
        chardev = command[command.index("-chardev") + 1]
        self.assertEqual(
            chardev,
            "socket,path=/tmp/pa-double-fault-gdb.sock,server=on,wait=off,id=gdb0",
        )
        self.assertEqual(command[command.index("-gdb") + 1], "chardev:gdb0")
        self.assertEqual(command[command.index("-qmp") + 1], "unix:/tmp/pa-double-fault-qmp.sock,server=on,wait=off")
        self.assertEqual(command[command.index("-monitor") + 1], "none")
        self.assertEqual(command[command.index("-smp") + 1], "1")
        self.assertIn("file:double-fault.serial.log", command)


if __name__ == "__main__":
    unittest.main(verbosity=2)
