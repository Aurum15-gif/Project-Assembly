#!/usr/bin/env python3
"""Reference-model and source-contract tests for SMP paging coordination."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import unittest
import ctypes
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import rust_harness  # noqa: E402
ASM = (ROOT / "kernel/mm/paging_smp.asm").read_text()
LOCK_RUST = (ROOT / "kernel/rust/src/mm/paging_smp_lock.rs").read_text(encoding="utf-8")
ABI = (ROOT / "include/paging_smp.inc").read_text()
ENTRY = (ROOT / "kernel/entry.asm").read_text()
ALLOCATOR = (ROOT / "kernel/mm/page_allocator.asm").read_text()
BUILD = (ROOT / "build.sh").read_text()
MAKE = (ROOT / "Makefile").read_text()

OK = 0
INVALID = 1
STATE = 2
BUSY = 3
DUPLICATE = 5
ROOT_ERROR = 7
GENERATION = 8
TRANSPORT = 9
PENDING = 10
TIMEOUT = 11
OWNER = 13
UNSUPPORTED = 14

PAGE = 4096
MAX_CPUS = 64
MAX_U64 = (1 << 64) - 1
SCOPE_PAGE = 1
SCOPE_ROOT = 2
SCOPE_GLOBAL = 3


class OwnerAwareLock:
    def __init__(self) -> None:
        self.locked = False
        self.owner: int | None = None

    def acquire(self, apic_id: int, interrupts_enabled: bool = False) -> int:
        if interrupts_enabled or apic_id < 0 or apic_id >= 0xFFFFFFFF:
            return BUSY
        if self.locked:
            return BUSY
        self.locked = True
        self.owner = apic_id + 1
        return OK

    def is_owned(self, apic_id: int) -> bool:
        return self.locked and self.owner == apic_id + 1

    def is_held_by(self, apic_id: int, interrupts_enabled: bool = False) -> bool:
        return (
            not interrupts_enabled and 0 <= apic_id < 0xFFFFFFFF
            and self.locked and self.owner == apic_id + 1
        )

    def release(self, apic_id: int, interrupts_enabled: bool = False) -> int:
        if interrupts_enabled or not self.is_owned(apic_id):
            return OWNER
        self.owner = None
        self.locked = False
        return OK


@dataclass
class CPU:
    apic_id: int
    present: bool = True
    bsp: bool = False
    online: bool = False
    active_root: int = 0
    active_generation: int = 0
    request_generation: int = 0
    acknowledge_generation: int = 0
    last_error: int = 0


@dataclass
class Shootdown:
    generation: int
    root: int
    root_generation: int
    scope: int
    targets: set[int] = field(default_factory=set)
    acknowledged: set[int] = field(default_factory=set)


class SmpModel:
    def __init__(self, bsp_id: int = 0, root: int = 0x1000) -> None:
        self.lock = OwnerAwareLock()
        self.cpus = [CPU(bsp_id, bsp=True, online=True,
                         active_root=root, active_generation=1)]
        self.root_generation = 1
        self.registered_roots = {root: (1, "firmware")}
        self.firmware_root = root
        self.online_count = 1
        self.ready = True
        self.has_ipi = False
        self.global_page_roots: set[int] = set()
        self.next_generation = 0
        self.pending: Shootdown | None = None
        self.poisoned = False

    @classmethod
    def from_madt(cls, processor_ids: list[int], bsp_id: int,
                  capacity: int = MAX_CPUS) -> tuple[int, "SmpModel | None"]:
        if not processor_ids or len(processor_ids) > capacity or capacity > MAX_CPUS:
            return INVALID, None
        if len(processor_ids) != len(set(processor_ids)):
            return DUPLICATE, None
        if processor_ids.count(bsp_id) != 1:
            return STATE, None
        model = cls(bsp_id=bsp_id)
        model.cpus = [CPU(apic, bsp=(apic == bsp_id), online=(apic == bsp_id),
                          active_root=(model.firmware_root if apic == bsp_id else 0),
                          active_generation=(1 if apic == bsp_id else 0))
                      for apic in processor_ids]
        model.online_count = 1
        return OK, model

    def _owns(self, apic_id: int) -> bool:
        return self.lock.is_owned(apic_id)

    def set_ipi_ready(self, apic_id: int, callback_available: bool) -> int:
        if not self._owns(apic_id):
            return BUSY
        if (not callback_available or self.pending is not None or
                self.has_ipi or self.online_count != 1):
            return STATE
        self.has_ipi = True
        return OK

    def online_cpu(self, caller_id: int, root: int, generation: int,
                   current_cr3: int) -> int:
        if caller_id < 0 or not self.has_ipi or self.pending is not None:
            return STATE
        if current_cr3 != root:
            return ROOT_ERROR
        if self.lock.acquire(caller_id) != OK:
            return BUSY
        try:
            if self.registered_roots.get(root) not in (
                (generation, "active"), (generation, "firmware"), (generation, "kernel"), (generation, "kernel")
            ):
                return ROOT_ERROR
            cpu = self.find_cpu(caller_id)
            if cpu is None or not cpu.present or cpu.online or cpu.bsp:
                return STATE
            cpu.online = True
            cpu.active_root = root
            cpu.active_generation = generation
            self.online_count += 1
            return OK
        finally:
            self.lock.release(caller_id)

    def find_cpu(self, apic_id: int) -> CPU | None:
        return next((cpu for cpu in self.cpus if cpu.apic_id == apic_id), None)

    def bsp_root_handoff(self, caller_id: int, root: int, generation: int,
                         current_cr3: int) -> int:
        if not self._owns(caller_id):
            return BUSY
        if (self.has_ipi or self.pending is not None or self.online_count != 1 or
                current_cr3 != root):
            return STATE
        if self.registered_roots.get(root) != (generation, "kernel"):
            return ROOT_ERROR
        cpu = self.find_cpu(caller_id)
        if cpu is None or not cpu.bsp or not cpu.online:
            return STATE
        cpu.active_root = root
        cpu.active_generation = generation
        return OK

    def set_root(self, caller_id: int, root: int, generation: int,
                 current_cr3: int) -> int:
        if not self._owns(caller_id) or self.pending is not None:
            return BUSY
        if current_cr3 != root or self.registered_roots.get(root) not in (
            (generation, "active"), (generation, "firmware")
        ):
            return ROOT_ERROR
        cpu = self.find_cpu(caller_id)
        if cpu is None or not cpu.online:
            return STATE
        cpu.active_root = root
        cpu.active_generation = generation
        return OK

    def offline_cpu(self, caller_id: int, current_cr3: int) -> int:
        if not self._owns(caller_id):
            return BUSY
        cpu = self.find_cpu(caller_id)
        if cpu is None or cpu.bsp or not cpu.online:
            return STATE
        if self.pending is not None:
            return PENDING
        if current_cr3 != self.firmware_root or cpu.active_root != self.firmware_root:
            return STATE
        if cpu.request_generation != cpu.acknowledge_generation:
            return PENDING
        cpu.online = False
        cpu.active_root = 0
        cpu.active_generation = 0
        self.online_count -= 1
        return OK

    def begin_shootdown(self, caller_id: int, root: int, root_generation: int,
                        scope: int, send_ok: bool = True,
                        local_ack: bool = True, budget: int = 1) -> int:
        if not self._owns(caller_id):
            return BUSY
        if self.pending is not None:
            return PENDING
        if scope not in (SCOPE_PAGE, SCOPE_ROOT, SCOPE_GLOBAL) or budget < 1:
            return INVALID
        if scope != SCOPE_GLOBAL:
            if self.registered_roots.get(root) not in (
                (root_generation, "active"), (root_generation, "firmware"), (root_generation, "kernel")
            ):
                return ROOT_ERROR
            if root in self.global_page_roots and scope in (SCOPE_PAGE, SCOPE_ROOT):
                return INVALID
        targets = {i for i, cpu in enumerate(self.cpus) if cpu.online and
                   (scope == SCOPE_GLOBAL or (cpu.active_root == root and
                                               cpu.active_generation == root_generation))}
        if not targets:
            return STATE
        if self.next_generation == MAX_U64:
            return GENERATION
        self.next_generation += 1
        generation = self.next_generation
        self.pending = Shootdown(generation, root, root_generation, scope, targets)
        for index in targets:
            self.cpus[index].request_generation = generation
            self.cpus[index].last_error = 0
            if self.cpus[index].apic_id == caller_id and local_ack:
                self.cpus[index].acknowledge_generation = generation
                self.pending.acknowledged.add(index)
        if not send_ok and len(targets - self.pending.acknowledged) > 0:
            return TRANSPORT
        self.collect_acknowledgements()
        if self.pending and self.pending.acknowledged == self.pending.targets:
            self.pending = None
            return OK
        return TIMEOUT

    def acknowledge(self, apic_id: int, generation: int | None = None) -> int:
        cpu = self.find_cpu(apic_id)
        if cpu is None or not cpu.online or self.pending is None:
            return STATE
        generation = self.pending.generation if generation is None else generation
        if generation != self.pending.generation or cpu.request_generation != generation:
            return GENERATION
        cpu.acknowledge_generation = generation
        return OK

    def collect_acknowledgements(self) -> None:
        if self.pending is None:
            return
        for index in self.pending.targets:
            cpu = self.cpus[index]
            generation = self.pending.generation
            if cpu.request_generation == generation and cpu.acknowledge_generation == generation:
                self.pending.acknowledged.add(index)

    def poll(self, caller_id: int, budget: int = 1, send_ok: bool = True) -> int:
        if not self._owns(caller_id):
            return BUSY
        if self.pending is None or budget < 1:
            return STATE
        if not send_ok:
            return TRANSPORT
        for _ in range(budget):
            self.collect_acknowledgements()
            if self.pending.acknowledged == self.pending.targets:
                self.pending = None
                return OK
        return TIMEOUT

    def mutations_allowed(self) -> bool:
        return self.ready and not self.poisoned and self.pending is None

    def reclamation_allowed(self) -> bool:
        if not self.mutations_allowed() or not self.cpus or len(self.cpus) > MAX_CPUS:
            return False
        if self.online_count != sum(cpu.online for cpu in self.cpus):
            return False
        if self.online_count != 1 and not self.has_ipi:
            return False
        if len({cpu.apic_id for cpu in self.cpus}) != len(self.cpus):
            return False
        if sum(cpu.bsp for cpu in self.cpus) != 1:
            return False
        for cpu in self.cpus:
            if not cpu.present or cpu.apic_id < 0 or cpu.apic_id == 0xFFFFFFFF:
                return False
            if cpu.request_generation != cpu.acknowledge_generation:
                return False
            if cpu.bsp and not cpu.online:
                return False
            if cpu.online:
                if not cpu.active_root or not cpu.active_generation:
                    return False
                if self.registered_roots.get(cpu.active_root) not in (
                    (cpu.active_generation, "active"),
                    (cpu.active_generation, "firmware"),
                    (cpu.active_generation, "kernel"),
                ):
                    return False
            elif cpu.active_root or cpu.active_generation:
                return False
        return True

    def root_quiescent(self, caller_id: int, root: int) -> bool:
        if not self._owns(caller_id) or not self.reclamation_allowed():
            return False
        return all(not cpu.online or cpu.active_root != root for cpu in self.cpus)


class OwnerLockTests(unittest.TestCase):
    def test_only_owner_can_prove_lock_ownership(self):
        lock = OwnerAwareLock()
        self.assertEqual(lock.acquire(7), OK)
        self.assertTrue(lock.is_owned(7))
        self.assertFalse(lock.is_owned(8))

    def test_cross_cpu_query_confirms_named_owner_and_interrupt_state(self):
        lock = OwnerAwareLock()
        self.assertEqual(lock.acquire(7), OK)
        self.assertTrue(lock.is_held_by(7))
        self.assertFalse(lock.is_held_by(8))
        self.assertFalse(lock.is_held_by(0xFFFFFFFF))
        self.assertFalse(lock.is_held_by(7, interrupts_enabled=True))
        self.assertEqual(lock.owner, 8)
        self.assertTrue(lock.locked)

    def test_non_owner_cannot_release_lock(self):
        lock = OwnerAwareLock()
        lock.acquire(1)
        self.assertEqual(lock.release(2), OWNER)
        self.assertTrue(lock.locked)

    def test_interrupt_enabled_caller_cannot_acquire_or_release(self):
        lock = OwnerAwareLock()
        self.assertEqual(lock.acquire(1, interrupts_enabled=True), BUSY)
        lock.acquire(1)
        self.assertEqual(lock.release(1, interrupts_enabled=True), OWNER)
        self.assertTrue(lock.locked)

    def test_lock_is_nonblocking_for_contenders(self):
        lock = OwnerAwareLock()
        self.assertEqual(lock.acquire(1), OK)
        self.assertEqual(lock.acquire(2), BUSY)

    def test_release_clears_owner_before_lock_becomes_available(self):
        lock = OwnerAwareLock()
        lock.acquire(0)
        self.assertEqual(lock.release(0), OK)
        self.assertIsNone(lock.owner)
        self.assertFalse(lock.locked)

    def test_invalid_apic_sentinel_is_rejected(self):
        lock = OwnerAwareLock()
        self.assertEqual(lock.acquire(0xFFFFFFFF), BUSY)


class CpuInventoryTests(unittest.TestCase):
    def test_madt_initialization_sets_only_bsp_online(self):
        status, model = SmpModel.from_madt([3, 9, 17], bsp_id=9)
        self.assertEqual(status, OK)
        assert model is not None
        self.assertEqual(model.online_count, 1)
        self.assertEqual([cpu.online for cpu in model.cpus], [False, True, False])

    def test_duplicate_apic_ids_rejected(self):
        status, model = SmpModel.from_madt([0, 1, 1], bsp_id=0)
        self.assertEqual(status, DUPLICATE)
        self.assertIsNone(model)

    def test_missing_bsp_rejected(self):
        status, model = SmpModel.from_madt([2, 3], bsp_id=1)
        self.assertEqual(status, STATE)
        self.assertIsNone(model)

    def test_empty_or_oversized_inventory_rejected(self):
        self.assertEqual(SmpModel.from_madt([], 0)[0], INVALID)
        self.assertEqual(SmpModel.from_madt(list(range(65)), 0)[0], INVALID)

    def test_ap_cannot_online_before_ipi_transport(self):
        status, model = SmpModel.from_madt([0, 1], 0)
        self.assertEqual(status, OK)
        assert model is not None
        model.lock.acquire(0)
        self.assertEqual(model.online_cpu(1, 0x3000, 2, 0x3000), STATE)

    def test_ipi_callback_is_write_once(self):
        model = SmpModel()
        model.lock.acquire(0)
        self.assertEqual(model.set_ipi_ready(0, True), OK)
        self.assertEqual(model.set_ipi_ready(0, True), STATE)

    def test_ipi_callback_cannot_be_installed_after_an_ap_is_online(self):
        status, model = SmpModel.from_madt([0, 1], 0)
        self.assertEqual(status, OK)
        assert model is not None
        model.online_count = 2
        model.lock.acquire(0)
        self.assertEqual(model.set_ipi_ready(0, True), STATE)

    def test_ap_online_requires_current_cr3_and_registered_root(self):
        status, model = SmpModel.from_madt([0, 1], 0)
        self.assertEqual(status, OK)
        assert model is not None
        model.registered_roots[0x3000] = (2, "inactive")
        model.lock.acquire(0)
        model.set_ipi_ready(0, True)
        model.lock.release(0)
        self.assertEqual(model.online_cpu(1, 0x3000, 2, 0x4000), ROOT_ERROR)
        self.assertEqual(model.online_cpu(1, 0x3000, 2, 0x3000), ROOT_ERROR)
        # The root must be independently promoted by the address-space
        # activation lifecycle before any CPU can advertise it as active.
        model.registered_roots[0x3000] = (2, "active")
        self.assertEqual(model.online_cpu(1, 0x3000, 2, 0x3000), OK)

    def test_cpu_root_membership_cannot_be_changed_to_inactive_root(self):
        model = SmpModel()
        model.registered_roots[0x3000] = (2, "inactive")
        model.lock.acquire(0)
        self.assertEqual(model.set_root(0, 0x3000, 2, 0x3000), ROOT_ERROR)
        model.registered_roots[0x3000] = (2, "active")
        self.assertEqual(model.set_root(0, 0x3000, 2, 0x3000), OK)

    def test_cpu_offline_requires_firmware_root_and_no_pending_barrier(self):
        status, model = SmpModel.from_madt([0, 1], 0)
        self.assertEqual(status, OK)
        assert model is not None
        ap = model.cpus[1]
        ap.online = True
        ap.active_root = 0x3000
        ap.active_generation = 2
        model.registered_roots[0x3000] = (2, "active")
        model.online_count = 2
        model.lock.acquire(1)
        self.assertEqual(model.offline_cpu(1, 0x3000), STATE)
        ap.active_root = model.firmware_root
        ap.active_generation = 1
        self.assertEqual(model.offline_cpu(1, model.firmware_root), OK)
        self.assertEqual(model.online_count, 1)


class ShootdownTests(unittest.TestCase):
    def _two_cpu_model(self) -> SmpModel:
        status, model = SmpModel.from_madt([0, 4], 0)
        assert status == OK and model is not None
        model.registered_roots[0x3000] = (2, "active")
        model.cpus[1].online = True
        model.cpus[1].active_root = 0x3000
        model.cpus[1].active_generation = 2
        model.online_count = 2
        model.has_ipi = True
        model.lock.acquire(0)
        return model

    def test_page_shootdown_targets_only_cpus_running_root(self):
        model = self._two_cpu_model()
        self.assertEqual(model.begin_shootdown(0, 0x3000, 2, SCOPE_PAGE), TIMEOUT)
        assert model.pending is not None
        self.assertEqual(model.pending.targets, {1})

    def test_page_or_root_scope_refused_for_root_with_global_pages(self):
        model = self._two_cpu_model()
        model.global_page_roots.add(0x3000)
        self.assertEqual(model.begin_shootdown(0, 0x3000, 2, SCOPE_PAGE), INVALID)
        self.assertEqual(model.begin_shootdown(0, 0x3000, 2, SCOPE_ROOT), INVALID)
        self.assertEqual(model.begin_shootdown(0, 0x3000, 2, SCOPE_GLOBAL), TIMEOUT)

    def test_global_shootdown_targets_every_online_cpu(self):
        model = self._two_cpu_model()
        self.assertEqual(model.begin_shootdown(0, 0x3000, 2, SCOPE_GLOBAL,
                                               local_ack=False), TIMEOUT)
        assert model.pending is not None
        self.assertEqual(model.pending.targets, {0, 1})

    def test_local_ack_completes_single_cpu_shootdown(self):
        model = SmpModel()
        model.lock.acquire(0)
        self.assertEqual(model.begin_shootdown(0, 0x1000, 1, SCOPE_PAGE), OK)
        self.assertIsNone(model.pending)

    def test_timeout_keeps_global_mutation_and_reclamation_blocked(self):
        model = self._two_cpu_model()
        self.assertEqual(model.begin_shootdown(0, 0x3000, 2, SCOPE_ROOT,
                                               local_ack=False), TIMEOUT)
        self.assertFalse(model.mutations_allowed())
        self.assertFalse(model.reclamation_allowed())

    def test_late_ack_is_collected_by_poll_and_clears_barrier(self):
        model = self._two_cpu_model()
        self.assertEqual(model.begin_shootdown(0, 0x3000, 2, SCOPE_PAGE), TIMEOUT)
        generation = model.pending.generation  # type: ignore[union-attr]
        self.assertEqual(model.acknowledge(4, generation), OK)
        self.assertEqual(model.poll(0, budget=3), OK)
        self.assertIsNone(model.pending)
        self.assertTrue(model.mutations_allowed())

    def test_poll_refuses_non_owner(self):
        model = self._two_cpu_model()
        model.begin_shootdown(0, 0x3000, 2, SCOPE_PAGE)
        self.assertEqual(model.poll(4), BUSY)

    def test_poll_requires_exact_generation(self):
        model = self._two_cpu_model()
        model.begin_shootdown(0, 0x3000, 2, SCOPE_PAGE)
        self.assertEqual(model.poll(0, budget=1), TIMEOUT)
        model.pending.generation += 1  # type: ignore[union-attr]
        self.assertEqual(model.poll(0, budget=1), TIMEOUT)

    def test_transport_failure_retains_pending_barrier(self):
        model = self._two_cpu_model()
        self.assertEqual(model.begin_shootdown(0, 0x3000, 2, SCOPE_PAGE,
                                               send_ok=False), TRANSPORT)
        self.assertIsNotNone(model.pending)
        self.assertFalse(model.reclamation_allowed())

    def test_generation_wrap_is_refused(self):
        model = self._two_cpu_model()
        model.next_generation = MAX_U64
        self.assertEqual(model.begin_shootdown(0, 0x3000, 2, SCOPE_PAGE), GENERATION)
        self.assertIsNone(model.pending)

    def test_invalid_scope_or_budget_is_rejected(self):
        model = self._two_cpu_model()
        self.assertEqual(model.begin_shootdown(0, 0x3000, 2, 99), INVALID)
        self.assertEqual(model.begin_shootdown(0, 0x3000, 2, SCOPE_PAGE, budget=0), INVALID)

    def test_stale_root_generation_is_rejected(self):
        model = self._two_cpu_model()
        self.assertEqual(model.begin_shootdown(0, 0x3000, 99, SCOPE_PAGE), ROOT_ERROR)

    def test_pending_barrier_prevents_second_shootdown(self):
        model = self._two_cpu_model()
        self.assertEqual(model.begin_shootdown(0, 0x3000, 2, SCOPE_PAGE), TIMEOUT)
        self.assertEqual(model.begin_shootdown(0, 0x3000, 2, SCOPE_PAGE), PENDING)


class ReclamationTests(unittest.TestCase):
    def test_root_is_not_quiescent_while_any_online_cpu_uses_it(self):
        model = SmpModel()
        model.cpus.append(CPU(4, online=True, active_root=0x3000, active_generation=2))
        model.online_count = 2
        model.lock.acquire(0)
        self.assertFalse(model.root_quiescent(0, 0x3000))

    def test_root_becomes_quiescent_after_last_cpu_moves_away(self):
        model = SmpModel()
        model.cpus.append(CPU(4, online=True, active_root=0x3000, active_generation=2))
        model.online_count = 2
        model.has_ipi = True
        model.lock.acquire(0)
        model.cpus[1].active_root = model.firmware_root
        model.cpus[1].active_generation = 1
        self.assertTrue(model.root_quiescent(0, 0x3000))

    def test_root_quiescence_rejects_cpu_mailbox_generation_mismatch(self):
        model = SmpModel()
        model.has_ipi = True
        model.lock.acquire(0)
        model.cpus[0].request_generation = 3
        model.cpus[0].acknowledge_generation = 2
        self.assertFalse(model.root_quiescent(0, 0x3000))

    def test_pending_shootdown_prevents_root_reclamation(self):
        model = SmpModel()
        model.lock.acquire(0)
        model.begin_shootdown(0, 0x1000, 1, SCOPE_GLOBAL, local_ack=False)
        self.assertFalse(model.root_quiescent(0, 0x1000))

    def test_registry_not_ready_blocks_allocator_and_mapping_mutations(self):
        model = SmpModel()
        model.ready = False
        self.assertFalse(model.reclamation_allowed())
        self.assertFalse(model.mutations_allowed())

    def test_duplicate_live_apic_ids_block_mutations_and_reclamation(self):
        model = SmpModel()
        model.cpus.append(CPU(0, online=False))
        model.lock.acquire(0)
        self.assertFalse(model.reclamation_allowed())
        self.assertFalse(model.root_quiescent(0, 0x4000))

    def test_online_root_must_be_in_active_root_inventory(self):
        model = SmpModel()
        model.registered_roots[0x3000] = (2, "inactive")
        model.cpus[0].active_root = 0x3000
        model.cpus[0].active_generation = 2
        model.lock.acquire(0)
        self.assertFalse(model.reclamation_allowed())

    def test_kernel_covered_active_root_is_valid_for_reclamation(self):
        model = SmpModel()
        model.registered_roots[model.firmware_root] = (1, "kernel")
        model.lock.acquire(0)
        self.assertTrue(model.reclamation_allowed())

    def test_bsp_root_handoff_repairs_metadata_after_kernel_cr3_switch(self):
        model = SmpModel(root=0x7000)
        model.registered_roots[0x7000] = (1, "inactive")
        model.registered_roots[0x1000] = (2, "kernel")
        model.lock.acquire(0)
        self.assertFalse(model.reclamation_allowed())
        self.assertEqual(model.bsp_root_handoff(0, 0x1000, 2, 0x1000), OK)
        self.assertEqual(model.find_cpu(0).active_root, 0x1000)
        self.assertTrue(model.reclamation_allowed())
        model.lock.release(0)

    def test_unrelated_root_inventory_epoch_change_does_not_stale_cpu_membership(self):
        model = SmpModel()
        model.lock.acquire(0)
        model.root_generation += 1  # registering/removing another inactive root
        self.assertTrue(model.reclamation_allowed())
        self.assertTrue(model.root_quiescent(0, 0x3000))

    def test_reclamation_finds_active_root_after_earlier_inactive_descriptor(self):
        model = SmpModel()
        model.registered_roots = {
            0x3000: (2, "inactive"),
            model.firmware_root: (1, "firmware"),
        }
        model.lock.acquire(0)
        self.assertTrue(model.reclamation_allowed())

    def test_poisoned_barrier_blocks_allocator_and_mapping_mutations(self):
        model = SmpModel()
        model.poisoned = True
        self.assertFalse(model.reclamation_allowed())
        self.assertFalse(model.mutations_allowed())


class InvalidationModelTests(unittest.TestCase):
    @staticmethod
    def global_invalidation(pcide: bool, invpcid: bool, pge: bool) -> str:
        if pcide:
            return "invpcid-type-2" if invpcid else "unsupported"
        return "pge-toggle-plus-cr3-reload" if pge else "cr3-reload"

    def test_global_flush_uses_invpcid_when_pcid_enabled(self):
        self.assertEqual(self.global_invalidation(True, True, True), "invpcid-type-2")

    def test_global_flush_refuses_partial_flush_without_invpcid(self):
        self.assertEqual(self.global_invalidation(True, False, True), "unsupported")

    def test_global_flush_covers_globals_and_non_globals_without_pcid(self):
        self.assertEqual(self.global_invalidation(False, False, True),
                         "pge-toggle-plus-cr3-reload")
        self.assertEqual(self.global_invalidation(False, False, False), "cr3-reload")


class RustSmpLookupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import rust_harness

        cls.lib = rust_harness.load()
        if cls.lib is None:
            raise unittest.SkipTest("Rust host harness unavailable")
        cls.find = cls.lib.paging_smp_find_cpu
        cls.find.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.find.restype = ctypes.c_uint64
        cls.canonical = cls.lib.paging_smp_is_canonical
        cls.canonical.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.canonical.restype = ctypes.c_uint32

    def test_lookup_checks_the_entire_published_prefix(self):
        storage = ctypes.create_string_buffer(64 * 128 + 127)
        base = (ctypes.addressof(storage) + 127) & ~127
        header = (ctypes.c_uint64 * 15)()
        info = ctypes.addressof(header)
        header[0], header[1], header[2] = (64 << 32) | 0x1f, 64, base
        last = base + 63 * 128
        ctypes.c_uint32.from_address(last).value = 0xfffffffe
        self.assertEqual(self.find(info, 0xfffffffe), last)
        self.assertEqual(self.find(info, 0), base)
        self.assertEqual(self.find(info, 0xfe), 0)
        header[0] = (63 << 32) | 3
        self.assertEqual(self.find(info, 0xfffffffe), 0)

    def test_lookup_rejects_malformed_inventory(self):
        header = (ctypes.c_uint64 * 15)()
        info = ctypes.addressof(header)
        storage = ctypes.create_string_buffer(255)
        base = (ctypes.addressof(storage) + 127) & ~127
        for invalid in (0, info + 1, (1 << 64) - 8):
            self.assertEqual(self.find(invalid, 0), 0)
        for flags, count, capacity, pointer in (
            (1, 1, 1, base), (2, 1, 1, base), (3, 0, 1, base),
            (3, 2, 1, base), (3, 1, 65, base), (3, 65, 65, base),
            (3, 1, 1, 0), (3, 1, 1, base + 8), (3, 1, 1, (1 << 64) - 128),
        ):
            with self.subTest(flags=flags, count=count, capacity=capacity, pointer=pointer):
                header[0], header[1], header[2] = (count << 32) | flags, capacity, pointer
                self.assertEqual(self.find(info, 0), 0)

    def test_shootdown_address_boundaries(self):
        for bits in (48, 57):
            half = 1 << (bits - 1)
            upper = (1 << 64) - half
            for address in (0, half - 1, upper, (1 << 64) - 1):
                self.assertEqual(self.canonical(address, bits), 1)
            for address in (half, upper - 1):
                self.assertEqual(self.canonical(address, bits), 0)
        for bits in (0, 47, 49, 56, 58, 64, 0xffffffff):
            self.assertEqual(self.canonical(0, bits), 0)


class SourceContractTests(unittest.TestCase):
    def test_apic_bound_and_cr3_masks_use_encodable_widths(self):
        self.assertIn("MAX_VALID_APIC_ID: u64 = 0xFFFF_FFFE", LOCK_RUST)
        self.assertIn("apic_id > MAX_VALID_APIC_ID", LOCK_RUST)
        self.assertIn("and rax, -4096", ASM)
        self.assertNotIn("0x000FFFFFFFFFF000", ASM)

    def test_owner_aware_lock_is_exported_from_rust_and_imported_by_nasm(self):
        for name in ("paging_global_lock_try_acquire", "paging_global_lock_is_owned",
                     "paging_global_lock_is_held_by", "paging_global_lock_release"):
            self.assertIn(f"EXTERN {name}", ASM)
            self.assertNotIn(f"{name}:", ASM)
            self.assertIn(f'".global {name}"', LOCK_RUST)
            self.assertIn(f"fn {name}_inner(", LOCK_RUST)
        self.assertIn("paging_global_mutation_lock_owner: AtomicU64", LOCK_RUST)
        self.assertIn("compare_exchange(0, 1", LOCK_RUST)
        self.assertIn("global_asm!", LOCK_RUST)
        self.assertIn("push rax", LOCK_RUST)
        self.assertIn("paging_global_lock_release_inner", LOCK_RUST)

    def test_cross_cpu_lock_query_checks_if_state_and_expected_owner(self):
        self.assertIn("flags & INTERRUPT_FLAG", LOCK_RUST)
        self.assertIn("apic_id > MAX_VALID_APIC_ID", LOCK_RUST)
        self.assertIn("mutation_lock_word().load(Ordering::Acquire)", LOCK_RUST)
        self.assertIn("mutation_lock_owner().load(Ordering::Acquire)", LOCK_RUST)

    def test_intel_topology_apic_id_is_read_from_edx(self):
        fn = ASM.split("paging_smp_current_apic_id:", 1)[1].split(
            ".id_ready:", 1)[0]
        self.assertIn("mov eax, edx                 ; CPUID.1F.0: x2APIC ID is EDX", fn)
        self.assertIn("mov eax, edx                 ; CPUID.0B.0: x2APIC ID is EDX", fn)

    def test_cpu_root_membership_requires_active_root_descriptor(self):
        fn = ASM.split("paging_smp_find_root_info_locked:", 1)[1].split(
            "paging_smp_init:", 1)[0]
        self.assertIn("PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_FIRMWARE_COVERED", fn)
        self.assertIn("PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_KERNEL_COVERED", fn)
        self.assertNotIn("PAGING_ROOT_FLAG_INACTIVE", fn)

    def test_ipi_sender_is_write_once_before_ap_admission(self):
        fn = ASM.split("paging_smp_set_ipi_sender:", 1)[1].split(
            "paging_smp_cpu_online:", 1)[0]
        self.assertIn("PAGING_SMP_INFO.online_count], 1", fn)
        self.assertIn("PAGING_SMP_INFO.send_ipi], 0", fn)
        self.assertIn("call paging_smp_current_apic_id", fn)
        self.assertIn("PAGING_SMP_CPU_FLAG_BSP | PAGING_SMP_CPU_FLAG_ONLINE", fn)
        self.assertIn("PAGING_SMP_FLAG_HAS_IPI", fn)
        self.assertIn("test rax, 0x200", fn)

    def test_idle_registry_requires_ipi_flag_pointer_consistency(self):
        fn = ASM.split("paging_smp_reclamation_allowed:", 1)[1].split(
            "paging_smp_mutations_allowed:", 1)[0]
        self.assertIn("PAGING_SMP_FLAG_HAS_IPI", fn)
        self.assertIn("PAGING_SMP_INFO.send_ipi", fn)
        self.assertIn("PAGING_SMP_INFO.send_cookie", fn)

    def test_reclamation_checks_current_root_by_exact_inventory_membership(self):
        fn = ASM.split("paging_smp_reclamation_allowed:", 1)[1].split(
            "paging_smp_mutations_allowed:", 1)[0]
        self.assertIn("call paging_smp_find_root_info_locked", fn)
        self.assertNotIn("[r13 + PAGING_ROOT_DESCRIPTOR.paging_info]", fn)

    def test_bsp_root_handoff_is_narrow_and_does_not_reenter_reclamation_gate(self):
        fn = ASM.split("paging_smp_bsp_root_handoff:", 1)[1].split(
            "paging_smp_cpu_set_root:", 1)[0]
        for token in (
            "PAGING_SMP_INFO.online_count], 1",
            "PAGING_SMP_INFO.send_ipi], 0",
            "PAGING_SMP_INFO.pending_generation], 0",
            "call paging_smp_find_root_info_locked",
            "PAGING_SMP_CPU.active_root_physical",
        ):
            self.assertIn(token, fn)
        self.assertNotIn("call paging_smp_reclamation_allowed", fn)
        handoff = ENTRY.index("call paging_root_set_activate_kernel_root")
        rebase = ENTRY.index("call paging_smp_bsp_root_handoff")
        sender = ENTRY.index("call paging_smp_set_ipi_sender")
        self.assertLess(handoff, rebase)
        self.assertLess(rebase, sender)

    def test_root_quiescence_reuses_full_inventory_integrity_gate(self):
        fn = ASM.split("paging_smp_root_quiescent:", 1)[1].split("SECTION .bss", 1)[0]
        gate = ASM.split("paging_smp_reclamation_allowed:", 1)[1].split(
            "paging_smp_mutations_allowed:", 1)[0]
        self.assertIn("call paging_smp_reclamation_allowed", fn)
        self.assertIn("PAGING_SMP_CPU.reserved", gate)
        self.assertIn("PAGING_SMP_CPU.request_generation", gate)
        self.assertIn("cmp r11d, PAGING_SMP_MAX_CPUS", gate)
        self.assertIn("imul rcx, PAGING_SMP_CPU_size", gate)
        self.assertIn(".reclaim_unused_cpu_loop:", gate)
        self.assertIn(".reclaim_unused_cpu_words:", gate)
        self.assertIn("PAGING_SMP_CPU.acknowledge_generation", gate)
        self.assertIn("PAGING_SMP_CPU.apic_id", gate)

    def test_all_protected_modules_use_owner_aware_helpers(self):
        for rel in (
            "kernel/rust/src/mm/root_set_lifecycle.rs",
            "kernel/rust/src/mm/space_ops.rs", "kernel/rust/src/mm/alias_guard.rs",
            "kernel/rust/src/mm/mmio_registry.rs",
            "kernel/mm/page_allocator.asm",
        ):
            text = (ROOT / rel).read_text()
            self.assertTrue(
                "paging_global_lock_is_owned" in text or
                "paging_global_lock_try_acquire" in text,
                rel,
            )
        nasm_lock_writers = []
        for path in (ROOT / "kernel/mm").glob("*.asm"):
            source = path.read_text()
            for line in source.splitlines():
                if "lock cmpxchg qword [rel paging_global_mutation_lock]" in line:
                    nasm_lock_writers.append(path.name)
        self.assertEqual(nasm_lock_writers, [])
        rust_lock_writers = [
            path.relative_to(ROOT).as_posix()
            for path in (ROOT / "kernel/rust/src/mm").glob("*.rs")
            if (
                "mutation_lock_word()" in path.read_text(encoding="utf-8")
                and "compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)"
                in path.read_text(encoding="utf-8")
            )
        ]
        self.assertEqual(rust_lock_writers, ["kernel/rust/src/mm/paging_smp_lock.rs"])

    def test_poll_folds_late_acknowledgements_into_ack_mask(self):
        poll = ASM.split("paging_smp_tlb_shootdown_poll:", 1)[1].split(
            "paging_smp_handle_tlb_ipi:", 1)[0]
        self.assertIn(".poll_collect_acks:", poll)
        self.assertIn("PAGING_SMP_CPU.request_generation", poll)
        self.assertIn("PAGING_SMP_CPU.acknowledge_generation", poll)
        self.assertIn("bts qword [rbx + PAGING_SMP_INFO.pending_ack_mask]", poll)
        self.assertIn("call .poll_collect_acks", poll)

    def test_global_scope_does_not_claim_full_flush_without_support(self):
        invalidator = ASM.split("paging_smp_invalidate_local:", 1)[1].split(
            "; Initiate a bounded shootdown", 1)[0]
        self.assertIn("CR4.PCIDE", invalidator)
        self.assertIn("invpcid rcx, [rsp]", invalidator)
        self.assertIn("PAGING_SMP_STATUS_UNSUPPORTED", invalidator)
        self.assertIn("mov cr3, rax", invalidator)
        self.assertIn("mov cr4, rax", invalidator)

    def test_ipi_handler_never_acquires_global_mutation_lock(self):
        handler = ASM.split("paging_smp_handle_tlb_ipi:", 1)[1].split(
            "paging_smp_reclamation_allowed:", 1)[0]
        self.assertNotIn("paging_global_lock_try_acquire", handler)
        self.assertNotIn("paging_global_lock_release", handler)
        self.assertIn("paging_smp_current_apic_id", handler)
        self.assertIn("PAGING_SMP_CPU.acknowledge_generation", handler)

    def test_ipi_poison_publication_is_atomic_and_pending_clear_is_atomic(self):
        handler = ASM.split("paging_smp_handle_tlb_ipi:", 1)[1].split(
            "paging_smp_reclamation_allowed:", 1)[0]
        self.assertEqual(handler.count(
            "lock or dword [r13 + PAGING_SMP_INFO.flags], PAGING_SMP_FLAG_POISONED"), 4)
        self.assertEqual(ASM.count(
            "lock btr dword [rbx + PAGING_SMP_INFO.flags], 2"), 2)

    def test_pending_global_shootdown_also_validates_rootset_epoch(self):
        handler = ASM.split("paging_smp_handle_tlb_ipi:", 1)[1].split(
            "paging_smp_reclamation_allowed:", 1)[0]
        generation_check = handler.index("PAGING_ROOT_SET_INFO.generation")
        global_branch = handler.index("cmp eax, PAGING_SMP_SCOPE_GLOBAL")
        self.assertLess(generation_check, global_branch)

    def test_poll_requires_exact_success_from_ipi_transport(self):
        poll = ASM.split("paging_smp_tlb_shootdown_poll:", 1)[1].split(
            "paging_smp_handle_tlb_ipi:", 1)[0]
        self.assertIn("cmp eax, 1", poll)
        self.assertIn("jne .poll_transport", poll)

    def test_shootdown_mailboxes_are_fenced_before_ipi_transport(self):
        shoot = ASM.split("paging_smp_tlb_shootdown:", 1)[1].split(
            "paging_smp_tlb_shootdown_poll:", 1)[0]
        publish_done = shoot.split(".shoot_publish_done:", 1)[1].split(
            ".shoot_send_loop:", 1)[0]
        self.assertIn("mfence", publish_done)
        self.assertLess(publish_done.index("mfence"),
                        publish_done.index("pending_target_mask"))

    def test_cr3_root_reload_clears_noflush_bit(self):
        invalidator = ASM.split("paging_smp_invalidate_local:", 1)[1].split(
            "; Initiate a bounded shootdown", 1)[0]
        self.assertIn("btr rax, 63", invalidator)

    def test_public_mutators_require_the_published_singleton_info_record(self):
        functions = {
            "sender": ASM.split("paging_smp_set_ipi_sender:", 1)[1].split(
                "paging_smp_cpu_online:", 1)[0],
            "online": ASM.split("paging_smp_cpu_online:", 1)[1].split(
                "paging_smp_cpu_set_root:", 1)[0],
            "set_root": ASM.split("paging_smp_cpu_set_root:", 1)[1].split(
                "paging_smp_cpu_offline:", 1)[0],
            "offline": ASM.split("paging_smp_cpu_offline:", 1)[1].split(
                "paging_smp_invalidate_local:", 1)[0],
            "shootdown": ASM.split("paging_smp_tlb_shootdown:", 1)[1].split(
                "paging_smp_tlb_shootdown_poll:", 1)[0],
            "poll": ASM.split("paging_smp_tlb_shootdown_poll:", 1)[1].split(
                "paging_smp_handle_tlb_ipi:", 1)[0],
        }
        for name, fn in functions.items():
            self.assertIn("paging_smp_global_info_pointer", fn, name)

    def test_sender_success_does_not_fall_through_to_state_error(self):
        fn = ASM.split(".sender_publish:", 1)[1].split(".sender_state:", 1)[0]
        self.assertIn("jmp .sender_done", fn)

    def test_madt_preflight_allows_defined_optional_table_flags(self):
        init_fn = ASM.split("paging_smp_init:", 1)[1].split(
            "paging_smp_set_ipi_sender:", 1
        )[0]
        self.assertIn("test eax, (1 << MADT_FLAG_VALID)", init_fn)
        self.assertIn("MADT_FLAG_PCAT_COMPAT", init_fn)
        self.assertIn("MADT_FLAG_LAPIC_OVERRIDE", init_fn)
        self.assertIn("MADT_FLAG_TRUNCATED", init_fn)
        self.assertNotIn(
            "cmp dword [r12 + MADT_INFO.flags], (1 << MADT_FLAG_VALID)",
            init_fn,
        )

    def test_madt_inventory_starts_only_bsp_online(self):
        init_fn = ASM.split("paging_smp_init:", 1)[1].split("paging_smp_set_ipi_sender:", 1)[0]
        self.assertIn("MADT_INFO_PROCESSORS_OFFSET", init_fn)
        self.assertIn("PAGING_SMP_CPU_FLAG_PRESENT", init_fn)
        self.assertIn("PAGING_SMP_CPU_FLAG_BSP | PAGING_SMP_CPU_FLAG_ONLINE", init_fn)
        self.assertIn("PAGING_SMP_INFO.online_count], 1", init_fn)

    def test_smp_cpu_array_alignment_matches_128_byte_descriptor_abi(self):
        section = ENTRY.split("paging_smp_cpu_records:", 1)[0]
        self.assertTrue(section.rstrip().endswith("alignb 128"))

    def test_startup_initializes_smp_after_root_scan_and_before_mmio_registry(self):
        alias = ENTRY.index("call paging_alias_guard_callback")
        smp = ENTRY.index("call paging_smp_init")
        mmio = ENTRY.index("call mmio_registry_init")
        self.assertLess(alias, smp)
        self.assertLess(smp, mmio)
        self.assertIn(".paging_smp_unavailable:", ENTRY)

    def test_startup_installs_tlb_sender_and_self_tests_the_real_ipi(self):
        activation = ENTRY.index("call paging_root_set_activate_kernel_root")
        install = ENTRY.index("call paging_smp_set_ipi_sender")
        send = ENTRY.index("call apic_send_fixed_ipi")
        marker = ENTRY.index("lea rdi, [rel serial_tlb_ipi_ready]")
        scheduler = ENTRY.index("call kernel_scheduler_init", marker)
        self.assertLess(activation, install)
        self.assertLess(install, send)
        self.assertLess(send, marker)
        self.assertLess(marker, scheduler)
        self.assertIn("lea rsi, [rel apic_send_tlb_ipi]", ENTRY[install - 160:install + 120])
        self.assertIn("PAGING_SMP_VECTOR_TLB", ENTRY[send - 120:send + 160])
        self.assertIn("paging_smp_ipi_smoke_count", ENTRY[send:scheduler])

    def test_allocator_and_map_policy_are_gated_by_smp_barriers(self):
        self.assertIn("call paging_smp_reclamation_allowed", ALLOCATOR)
        self.assertIn("call paging_global_lock_is_owned", ALLOCATOR)

    def test_smp_module_is_in_both_kernel_link_paths(self):
        self.assertIn('"$ROOT/kernel/mm/paging_smp.asm"', BUILD)
        self.assertGreaterEqual(BUILD.count("kernel-paging-smp.o"), 3)

    def test_makefile_runs_and_compiles_smp_tests(self):
        self.assertIn("tools/test_paging_smp.py", MAKE)
        self.assertIn("tools/test_paging_smp.py", MAKE.split("py_compile", 1)[1])

    def test_interface_documents_callback_and_unavailable_ap_lifecycle(self):
        self.assertIn("PAGING_SMP_VECTOR_TLB", ABI)
        self.assertIn("send_ipi", ABI)
        self.assertIn("Other CPUs remain PRESENT but OFFLINE", ABI)
        self.assertIn("no ap startup", ASM.lower())


class RustOwnerAwareLockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.acquire = None
        if cls.library is None:
            return
        cls.acquire = cls.library.paging_global_lock_try_acquire
        cls.acquire.argtypes = []
        cls.acquire.restype = ctypes.c_uint32
        cls.is_owned = cls.library.paging_global_lock_is_owned
        cls.is_owned.argtypes = []
        cls.is_owned.restype = ctypes.c_uint32
        cls.is_held_by = cls.library.paging_global_lock_is_held_by
        cls.is_held_by.argtypes = [ctypes.c_uint64]
        cls.is_held_by.restype = ctypes.c_uint32
        cls.release = cls.library.paging_global_lock_release
        cls.release.argtypes = []
        cls.lock_word = ctypes.c_uint64.in_dll(cls.library, "paging_smp_host_mutation_lock")
        cls.owner = ctypes.c_uint64.in_dll(cls.library, "paging_global_mutation_lock_owner")
        cls.apic_id = ctypes.c_uint32.in_dll(cls.library, "paging_smp_host_apic_id")
        cls.if_enabled = ctypes.c_uint32.in_dll(
            cls.library, "paging_smp_host_interrupts_enabled"
        )

    def setUp(self):
        if self.acquire is None:
            self.skipTest("native x86-64 Linux Rust host harness is required")
        self.lock_word.value = 0
        self.owner.value = 0
        self.apic_id.value = 0
        self.if_enabled.value = 0

    def test_acquire_publishes_full_apic_owner_and_only_owner_releases(self):
        self.apic_id.value = 0x12345678
        self.assertEqual(self.acquire(), 1)
        self.assertEqual((self.lock_word.value, self.owner.value), (1, 0x12345679))
        self.assertEqual(self.is_owned(), 1)
        self.assertEqual(self.is_held_by(0x12345678), 1)

        self.apic_id.value = 0x12345679
        self.assertEqual(self.is_owned(), 0)
        self.assertEqual(self.is_held_by(0x12345679), 0)
        self.release()
        self.assertEqual((self.lock_word.value, self.owner.value), (1, 0x12345679))

        self.apic_id.value = 0x12345678
        self.release()
        self.assertEqual((self.lock_word.value, self.owner.value), (0, 0))

    def test_interrupt_enabled_calls_fail_closed_without_mutating_lock(self):
        self.apic_id.value = 0x55
        self.if_enabled.value = 1
        self.assertEqual(self.acquire(), 0)
        self.assertEqual(self.is_owned(), 0)
        self.assertEqual(self.is_held_by(0x55), 0)
        self.assertEqual((self.lock_word.value, self.owner.value), (0, 0))

        self.lock_word.value = 1
        self.owner.value = 0x56
        self.release()
        self.assertEqual((self.lock_word.value, self.owner.value), (1, 0x56))

    def test_contenders_and_invalid_current_apic_id_cannot_acquire(self):
        self.apic_id.value = 0x77
        self.lock_word.value = 1
        self.owner.value = 0x78
        self.assertEqual(self.acquire(), 0)
        self.assertEqual((self.lock_word.value, self.owner.value), (1, 0x78))

        self.lock_word.value = 0
        self.owner.value = 0
        self.apic_id.value = 0xFFFFFFFF
        self.assertEqual(self.acquire(), 0)
        self.assertEqual((self.lock_word.value, self.owner.value), (0, 0))

    def test_cross_cpu_query_checks_full_id_bounds_lock_state_and_if(self):
        self.lock_word.value = 1
        self.owner.value = 0xFFFFFFFF
        self.assertEqual(self.is_held_by(0xFFFFFFFE), 1)
        self.assertEqual(self.is_held_by(0xFFFFFFFF), 0)
        self.assertEqual(self.is_held_by(0xFFFFFFFE + 1), 0)

        self.if_enabled.value = 1
        self.assertEqual(self.is_held_by(0xFFFFFFFE), 0)
        self.if_enabled.value = 0
        self.lock_word.value = 0
        self.assertEqual(self.is_held_by(0xFFFFFFFE), 0)


class LockSourceWiringTests(unittest.TestCase):
    def test_rust_lock_module_is_linked_into_kernel_and_host_harness(self):
        module_file = ROOT / "kernel/rust/src/mm/mod.rs"
        host_file = ROOT / "kernel/rust/host-harness/src/lib.rs"
        self.assertIn("pub mod paging_smp_lock;", module_file.read_text())
        self.assertIn("pub mod paging_smp_lock;", host_file.read_text())
        self.assertIn("EXTERN paging_global_lock_try_acquire", ASM)


if __name__ == "__main__":
    unittest.main(verbosity=2)
