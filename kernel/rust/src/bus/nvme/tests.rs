use super::*;

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Invalidate, Stage(u32, Command), Submit(u32, u32), Poll(u32), Pause, Consume(u32),
}
use Event::*;

#[derive(Default)]
struct Device {
    events: Vec<Event>,
    replies: std::collections::VecDeque<u32>,
}

impl Transport for Device {
    fn invalidate(&mut self) { self.events.push(Invalidate); }
    fn stage(&mut self, index: u32, command: Command) { self.events.push(Stage(index, command)); }
    fn submit(&mut self, offset: u32, tail: u32) { self.events.push(Submit(offset, tail)); }
    fn completion(&mut self, index: u32) -> u32 {
        self.events.push(Poll(index));
        self.replies.pop_front().expect("unexpected poll")
    }
    fn pause(&mut self) { self.events.push(Pause); }
    fn consume(&mut self, head: u32) { self.events.push(Consume(head)); }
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
            expected.push(Invalidate);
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
        assert_eq!(queue, Queue { tail: 5, head: 5, phase: 1, next_cid: 9 });
    }
}

#[test]
fn wraps_indices_and_identifier_while_ignoring_old_phase() {
    let mut queue = Queue { tail: 15, head: 15, phase: 1, next_cid: u32::MAX };
    let mut device = Device::default();
    device.replies.extend([
        completion(0xffff, 0, 0x7777), completion(0xffff, 1, 0),
        completion(0, 1, 0), completion(0, 0, 0x4567),
    ]);
    assert_eq!(queue.transfer(&mut device, request(Operation::Read), 2), 0);
    assert_eq!(queue, Queue { tail: 0, head: 0, phase: 0, next_cid: 0 });
    assert_eq!(device.events[1..], [Submit(0x1008, 0), Poll(15), Pause, Poll(15), Consume(0)]);
    device.events.clear();
    assert_eq!(queue.transfer(&mut device, request(Operation::Write), 2), 0x4567);
    assert_eq!(queue, Queue { tail: 1, head: 1, phase: 0, next_cid: 1 });
    assert_eq!(device.events[2..], [Submit(0x1008, 1), Poll(0), Pause, Poll(0), Consume(1)]);
}

#[test]
fn write_timeout_keeps_cq_and_invalidates_even_with_no_confirmation() {
    let mut queue = Queue::after_superblock();
    let mut device = Device::default();
    device.replies.extend([0, 0, 0]);
    assert_eq!(queue.transfer(&mut device, request(Operation::WriteFua), 3), 1);
    assert_eq!(device.events.first(), Some(&Invalidate));
    assert_eq!(device.events[3..], [Poll(4), Pause, Poll(4), Pause, Poll(4), Pause]);
    assert_eq!(queue, Queue { tail: 5, head: 4, phase: 1, next_cid: 9 });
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
fn prebuilt_commands_leave_acknowledgement_to_caller() {
    for doorbell in [ADMIN_SQ, IO_SQ] {
        let mut device = Device::default();
        device.replies.extend([0, completion(42, 1, 0)]);
        assert_eq!(submit_initial(&mut device, doorbell, 3, 42, 2), 0);
        assert_eq!(device.events, [Submit(doorbell, 3), Poll(0), Pause, Poll(0)]);
    }
}

#[test]
fn rejects_invalid_ranges_before_dma_and_checks_ext4_lba_overflow() {
    for shift in 1..=3 {
        let sectors = 1 << shift;
        assert_eq!(block_range(9, 10, shift, sectors), Some((9 << shift, sectors - 1)));
        assert_eq!(block_range(10, 10, shift, sectors), None);
        assert_eq!(block_range((u64::MAX >> shift) + 1, u64::MAX, shift, sectors), None);
        assert_eq!(block_range(9, 10, shift, sectors + 1), None);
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
    assert_eq!(submit_initial(&mut device, IO_CQ, 0, 1, 1), 1);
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
