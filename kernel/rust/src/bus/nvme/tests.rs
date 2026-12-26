use super::*;

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Invalidate(u64, u32), Stage(u32, Command), Submit(u32, u32), Poll(u32), Pause, Consume(u32), Arrived(u64),
}
use Event::*;

#[derive(Default)]
struct Device {
    events: Vec<Event>,
    replies: std::collections::VecDeque<u32>,
}

impl Transport for Device {
    fn invalidate(&mut self, lba: u64, nlb: u32) { self.events.push(Invalidate(lba, nlb)); }
    fn stage(&mut self, index: u32, command: Command) { self.events.push(Stage(index, command)); }
    fn submit(&mut self, offset: u32, tail: u32) { self.events.push(Submit(offset, tail)); }
    fn completion(&mut self, index: u32) -> u32 {
        self.events.push(Poll(index));
        self.replies.pop_front().expect("unexpected poll")
    }
    fn pause(&mut self) { self.events.push(Pause); }
    fn consume(&mut self, head: u32) { self.events.push(Consume(head)); }
    fn arrived(&mut self, block: u64) { self.events.push(Arrived(block)); }
}

fn request(op: Operation) -> Request {
    Request { op, page: 0x1234_5678_9000, lba: 0xabcd_ef01_2345_6780, nlb: 7 }
}

fn completion(cid: u16, phase: u32, status: u32) -> u32 {
    u32::from(cid) | phase << 16 | status << 17
}

#[test]
fn formats_whole_submission_and_invalidates_before_either_kind_of_write() {
    for op in [Operation::Read, Operation::Write, Operation::WriteFua] {
        let mut queue = Queue::after_superblock();
        let mut device = Device::default();
        device.replies.push_back(completion(8, 1, 0));
        assert_eq!(queue.transfer(&mut device, request(op), 1), 0);
        let mut expected = Vec::new();
        if op != Operation::Read {
            expected.push(Invalidate(0xabcd_ef01_2345_6780, 7));
        }
        let first = if op == Operation::Read { 0x80002 } else { 0x80001 };
        let flags = if op == Operation::WriteFua { 0x4000_0007 } else { 7 };
        expected.extend([
            Stage(4, [
                first, 1, 0, 0, 0, 0, 0x5678_9000, 0x1234, 0, 0,
                0x2345_6780, 0xabcd_ef01, flags, 0, 0, 0,
            ]),
            Submit(0x1008, 5), Poll(4), Consume(5),
        ]);
        assert_eq!(device.events, expected);
        assert_eq!(queue, Queue { tail: 5, head: 5, next_cid: 9, ..Queue::after_superblock() });
    }
}

#[test]
fn wraps_indices_and_identifier_while_ignoring_old_phase() {
    let mut queue = Queue { tail: 63, head: 63, phase: 1, next_cid: u32::MAX, ..Queue::after_superblock() };
    let mut device = Device::default();
    device.replies.extend([
        completion(0xffff, 0, 0x7777), completion(0xffff, 1, 0),
        completion(0, 1, 0), completion(0, 0, 0x4567),
    ]);
    assert_eq!(queue.transfer(&mut device, request(Operation::Read), 2), 0);
    assert_eq!(queue, Queue { tail: 0, head: 0, phase: 0, next_cid: 0, ..Queue::after_superblock() });
    assert_eq!(device.events[1..], [Submit(0x1008, 0), Poll(63), Pause, Poll(63), Consume(0)]);
    device.events.clear();
    assert_eq!(queue.transfer(&mut device, request(Operation::Write), 2), 0x4567);
    assert_eq!(queue, Queue { tail: 1, head: 1, phase: 0, next_cid: 1, ..Queue::after_superblock() });
    assert_eq!(device.events[2..], [Submit(0x1008, 1), Poll(0), Pause, Poll(0), Consume(1)]);
}

#[test]
fn write_timeout_keeps_cq_and_invalidates_even_with_no_confirmation() {
    let mut queue = Queue::after_superblock();
    let mut device = Device::default();
    device.replies.extend([0, 0, 0]);
    assert_eq!(queue.transfer(&mut device, request(Operation::WriteFua), 3), 1);
    assert_eq!(device.events.first(), Some(&Invalidate(0xabcd_ef01_2345_6780, 7)));
    assert_eq!(device.events[3..], [Poll(4), Pause, Poll(4), Pause, Poll(4), Pause]);
    assert_eq!(queue, Queue { tail: 5, head: 4, phase: 1, next_cid: 9, ..Queue::after_superblock() });
}

#[test]
fn a_write_forgets_only_the_blocks_it_changes() {
    let mut tags = [8, 9, 18, 11];
    forget_written(&mut tags, 4096, 9 * 8, 7);
    assert_eq!(tags, [8, 0, 18, 11]);
    // Block 10 is not the one in its slot.
    forget_written(&mut tags, 4096, 10 * 8, 7);
    assert_eq!(tags, [8, 0, 18, 11]);
    // Small blocks, of which one write covers several.
    let mut tags = [8, 9, 10, 11];
    forget_written(&mut tags, 1024, 9 * 2, 3);
    assert_eq!(tags, [8, 0, 0, 11]);
    forget_written(&mut tags, 0, 1, 0);
    assert_eq!(tags, [0; 4]);
}

#[test]
fn wrong_identifier_consumes_one_failed_completion() {
    let mut queue = Queue::after_superblock();
    let mut device = Device::default();
    device.replies.push_back(completion(7, 1, 0));
    assert_eq!(queue.transfer(&mut device, request(Operation::Read), 1), 1);
    assert_eq!(device.events.last(), Some(&Consume(5)));
    assert_eq!(queue.head, 5);
}

#[test]
fn a_flush_ends_on_its_own_or_during_a_transfer() {
    let mut queue = Queue::after_superblock();
    let mut device = Device::default();
    assert_eq!(queue.flushed(&mut device), Some(0));
    assert_eq!(queue.start_flush(&mut device), 0);
    assert_eq!(queue.start_flush(&mut device), 1);
    let mut command = [0; 16];
    command[..2].copy_from_slice(&[0x80000, 1]);
    assert_eq!(device.events, [Stage(4, command), Submit(0x1008, 5)]);
    device.replies.extend([completion(8, 0, 0), completion(8, 1, 3)]);
    assert_eq!(queue.flushed(&mut device), None);
    assert_eq!(queue.flushed(&mut device), Some(3));

    // Here the flush is slower than one transfer and faster than another.
    assert_eq!(queue.start_flush(&mut device), 0);
    device.replies.push_back(completion(10, 1, 0));
    assert_eq!(queue.transfer(&mut device, request(Operation::Read), 1), 0);
    assert_eq!(queue.flush, Flush::Going(9));
    device.replies.extend([completion(9, 1, 0), completion(11, 1, 0)]);
    assert_eq!(queue.transfer(&mut device, request(Operation::Write), 2), 0);
    assert_eq!(queue.flushed(&mut device), Some(0));
    assert_eq!((queue.tail, queue.head), (8, 8));
    assert!(device.replies.is_empty());
}

#[test]
fn writes_go_on_together_and_end_in_any_order() {
    let mut queue = Queue::after_superblock();
    let mut device = Device::default();
    assert_eq!(queue.written(&mut device), Some(0));
    let block = |number: u64| Request { op: Operation::Write, page: 0x1000, lba: number * 8, nlb: 7 };
    for number in 0..WRITES as u64 {
        // The device is asked whether earlier ones have ended.
        device.replies.extend((number != 0).then_some(0));
        let place = queue.place(&mut device, number * 8, 7, false, 1).expect("a free place");
        assert_eq!(queue.start_write(&mut device, place, block(number)), 0);
        assert_eq!(queue.start_write(&mut device, place, block(number)), 1);
        assert_eq!(queue.write_of(number * 8, 7), Some(place));
    }
    assert_eq!(queue.write_of(WRITES as u64 * 8, 7), None);
    assert_eq!(queue.start_flush(&mut device), 1);
    // There is no room for another one until one ends.
    device.replies.extend([0, 0]);
    assert_eq!(queue.place(&mut device, 800, 7, false, 2), None);
    // A read passes them, and meanwhile the last one ends.
    device.replies.extend([completion(15, 1, 0), completion(16, 1, 0)]);
    assert_eq!(queue.transfer(&mut device, request(Operation::Read), 2), 0);
    assert_eq!(queue.write_of(7 * 8, 7), None);
    // Block 0 has to wait for its earlier write.
    device.replies.extend([completion(9, 1, 0), 0, completion(8, 1, 0), 0]);
    assert_eq!(queue.place(&mut device, 0, 7, false, 1), None);
    assert!(queue.place(&mut device, 0, 7, false, 1).is_some());
    // An ordered one waits for all. One of them fails, which stays known.
    device.replies.extend([completion(10, 1, 0), completion(11, 1, 5), 0]);
    assert_eq!(queue.place(&mut device, 800, 7, true, 1), None);
    device.replies.extend([completion(12, 1, 0), completion(13, 1, 0), 0]);
    assert_eq!(queue.written(&mut device), None);
    device.replies.extend([0, completion(14, 1, 0)]);
    assert_eq!(queue.finish_writes(&mut device, 2), 5);
    assert_eq!(queue.written(&mut device), Some(5));
    assert!(device.replies.is_empty());
}

#[test]
fn reads_fill_the_cache_unless_the_block_changes_or_fails() {
    let mut queue = Queue::after_superblock();
    let mut device = Device::default();
    let read = |block: u64| Request { op: Operation::Read, page: 0x1000, lba: block * 8, nlb: 7 };
    for block in [100, 101, 102] {
        assert!(queue.start_read(&mut device, block, read(block)));
    }
    assert!(queue.is_reading(101) && !queue.is_reading(103));
    assert!(queue.fills(101 % 16, 16) && !queue.fills(3, 16));
    // The device hears of all at once.
    let tail = queue.tail;
    let told = |device: &Device| device.events.iter().filter(|event| matches!(event, Submit(..))).count();
    assert_eq!(told(&device), 0);
    queue.announce(&mut device);
    queue.announce(&mut device);
    assert_eq!(device.events.last(), Some(&Submit(IO_SQ, tail)));
    assert_eq!(told(&device), 1);
    // Block 101 changes while its old contents arrive.
    let write = Request { op: Operation::Write, page: 0x2000, ..read(101) };
    device.replies.push_back(0);
    let place = queue.place(&mut device, write.lba, write.nlb, false, 1).unwrap();
    assert_eq!(queue.start_write(&mut device, place, write), 0);
    device.events.clear();
    device.replies.extend([completion(9, 1, 0), completion(10, 1, 2), completion(8, 1, 0), completion(11, 1, 0)]);
    queue.poll(&mut device);
    let arrived: Vec<_> = device.events.iter().filter(|event| matches!(event, Arrived(_))).collect();
    assert_eq!(arrived, [&Arrived(100)]);
    let consumed = |device: &Device| device.events.iter().filter(|event| matches!(event, Consume(_))).count();
    assert_eq!(consumed(&device), 0, "the queue has room");
    assert_eq!((queue.unreadable, queue.failed), (102, 0));
    assert!(!queue.is_reading(100) && !queue.fills(101 % 16, 16));
    // There is room for a limited number.
    for block in 0..READS as u64 {
        assert!(queue.start_read(&mut device, 200 + block, read(200 + block)));
    }
    assert!(!queue.start_read(&mut device, 300, read(300)));
    // The device hears of what was consumed long before the queue is full.
    device.replies.extend((12..23).map(|cid| completion(cid, 1, 0)).chain([0]));
    queue.poll(&mut device);
    assert_eq!(consumed(&device), 0);
    device.replies.extend([completion(23, 1, 0), 0]);
    queue.poll(&mut device);
    assert_eq!(device.events.last(), Some(&Consume(queue.head)));
    assert_eq!(consumed(&device), 1);
}

/// Controller registers that answer status reads from a list.
#[derive(Default)]
struct Registers {
    writes: Vec<(u32, u64)>,
    status: std::collections::VecDeque<u32>,
    pauses: u32,
}

impl start::Registers for Registers {
    fn read(&mut self, offset: u32) -> u32 {
        assert_eq!(offset, 0x1C);
        self.status.pop_front().expect("unexpected status read")
    }
    fn write(&mut self, offset: u32, value: u32) { self.writes.push((offset, value.into())); }
    fn write_wide(&mut self, offset: u32, value: u64) { self.writes.push((offset, value)); }
    fn pause(&mut self) { self.pauses += 1; }
}

fn registers(status: &[u32]) -> Registers {
    Registers { status: status.iter().copied().collect(), ..Registers::default() }
}

#[test]
fn reset_waits_for_not_ready_within_its_budget() {
    let mut io = registers(&[1, 1, 0]);
    assert!(start::disable(&mut io, 3));
    assert_eq!((io.writes, io.pauses), (vec![(0x14, 0)], 2));
    assert!(!start::disable(&mut registers(&[1, 1, 1]), 3));
}

#[test]
fn shutdown_ends_when_the_controller_says_so() {
    // Not begun, going on, and done.
    let mut io = registers(&[1, 1 | 1 << 2, 1 | 2 << 2]);
    start::shut_down(&mut io);
    assert_eq!(io.writes, [(0x14, 0x0046_4001)]);
    assert_eq!([(); 3].map(|()| start::is_shut_down(&mut io)), [false, false, true]);
}

#[test]
fn enable_publishes_the_queues_first_and_stops_on_a_fatal_status() {
    let mut io = registers(&[0, 1]);
    assert!(start::enable(&mut io, 0x1_2345_6000, 0x9000, 2));
    assert_eq!(io.writes, [
        (0x24, 0x000F_000F), (0x28, 0x1_2345_6000), (0x30, 0x9000), (0x14, 0x0046_0001),
    ]);
    assert!(!start::enable(&mut registers(&[0, 3]), 0x1000, 0x2000, 5));
    assert!(!start::enable(&mut registers(&[0, 0]), 0x1000, 0x2000, 2));
}

#[test]
fn only_a_plausible_controller_is_started() {
    assert!(start::usable(0x7FF, 0x0001_0000));
    assert!(!start::usable(0x7FF, 0x0000_FFFF));
    assert!(start::usable(0x3F, 0x0001_0400));
    assert!(!start::usable(0xFFFF_003E, 0x0001_0400));
}

#[test]
fn first_commands_have_the_specified_fields() {
    let page = 0x1_2345_6000;
    let command = |dw0, namespace, dw10, dw11| {
        [dw0, namespace, 0, 0, 0, 0, 0x2345_6000, 1, 0, 0, dw10, dw11, 0, 0, 0, 0]
    };
    assert_eq!(start::identify_controller(1, page), command(0x1_0006, 0, 1, 0));
    assert_eq!(start::identify_namespace(2, page), command(0x2_0006, 1, 0, 0));
    assert_eq!(start::create_completion_queue(3, page), command(0x3_0005, 0, 0x3F_0001, 1));
    assert_eq!(start::create_submission_queue(4, page), command(0x4_0001, 0, 0x3F_0001, 0x1_0001));
}

#[test]
fn first_pass_uses_one_slot_and_consumes_failures() {
    let command = start::identify_controller(42, 0x1000);
    for (status, passed) in [(0, true), (5, false)] {
        let mut device = Device::default();
        device.replies.extend([0, completion(42, 1, status)]);
        assert_eq!(start::first_pass(&mut device, ADMIN_SQ, 2, command, 2), passed);
        assert_eq!(device.events, [
            Stage(2, command), Submit(ADMIN_SQ, 3), Poll(2), Pause, Poll(2), Consume(3),
        ]);
    }
    let mut device = Device::default();
    device.replies.push_back(0);
    assert!(!start::first_pass(&mut device, IO_SQ, 0, command, 1));
    assert_eq!(device.events.last(), Some(&Pause));
    assert!(!start::first_pass(&mut device, IO_SQ, ENTRIES - 1, command, 1));
}

#[test]
fn namespace_must_be_active_with_plain_512_byte_sectors() {
    // Size, capacity and use of 100 sectors; format 1 of 2 is active.
    let edit = |changes: &[(usize, u8)]| {
        let mut data = [0u8; 4096];
        for &(offset, value) in [(0, 100), (8, 100), (16, 50), (0x19, 1), (0x1A, 1), (0x86, 9)]
            .iter().chain(changes) {
            data[offset] = value;
        }
        start::namespace_sectors(&data)
    };
    assert_eq!(edit(&[]), Some(100));
    assert_eq!(edit(&[(0x18, 0x34)]), Some(100)); // QEMU 10
    assert_eq!(edit(&[(8, 60), (0x18, 1)]), Some(100)); // thin provisioning
    for changes in [
        &[(0, 0), (8, 0), (16, 0)][..], &[(8, 0), (16, 0), (0x18, 1)], &[(8, 101)], &[(16, 101)],
        &[(8, 60)], &[(0x18, 0x40)], &[(0x18, 0x20)], &[(0x19, 16)], &[(0x1A, 0x11)],
        &[(0x1A, 2)], &[(0x84, 8)], &[(0x86, 12)],
    ] {
        assert_eq!(edit(changes), None, "{changes:x?}");
    }
}

#[test]
fn rejects_invalid_ranges_before_dma_and_checks_ext4_lba_overflow() {
    for (size, shift) in [(1024, 1), (2048, 2), (4096, 3)] {
        assert_eq!(block_range(9, 10, size), Some((9 << shift, (1 << shift) - 1)));
        assert_eq!(block_range(10, 10, size), None);
        assert_eq!(block_range((u64::MAX >> shift) + 1, u64::MAX, size), None);
    }
    for size in [0, 512, 1536, 8192] {
        assert_eq!(block_range(9, 10, size), None);
    }
    let mut device = Device::default();
    let mut queue = Queue::after_superblock();
    let valid = request(Operation::Write);
    for bad in [
        Request { page: 0, ..valid }, Request { page: 0x1001, ..valid },
        Request { nlb: 8, ..valid }, Request { lba: u64::MAX, ..valid },
    ] {
        assert_eq!(queue.transfer(&mut device, bad, 1), 1);
    }
    assert_eq!(queue, Queue::after_superblock());
    assert!(device.events.is_empty());
}

#[test]
fn metadata_write_verification_requires_an_exact_full_page_match() {
    let expected = [0x5a; 4096];
    assert!(metadata_page_matches(&expected, &expected));

    for index in [0, 2048, 4095] {
        let mut actual = expected;
        if let Some(byte) = actual.get_mut(index) {
            *byte ^= 0xff;
        }
        assert!(!metadata_page_matches(&expected, &actual));
    }
}
