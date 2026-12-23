use super::*;
use std::collections::BTreeMap;

const LENGTH: u32 = 0x4000;
const LEGACY: u32 = 0x500;

/// A controller with four ports that answers each request at once.
struct Fake {
    words: BTreeMap<u32, u32>,
    writes: Vec<(u32, u32)>,
    firmware_keeps: bool,
}

impl Fake {
    fn new() -> Self {
        let words = BTreeMap::from([
            (0x00, 0x0100_0040), (0x04, 0x0400_0140), (0x08, 0x1020_0000),
            (0x10, LEGACY / 4 << 16 | 4), (0x14, 0x2000), (0x18, 0x1000),
            (0x40 + PAGE_SIZE, 1), (0x40, RUN), (LEGACY, FIRMWARE_OWNS | LEGACY_SUPPORT),
            (LEGACY + 4, 0xE011),
        ]);
        Self { words, writes: Vec::new(), firmware_keeps: false }
    }

    fn wrote(&self, offset: u32) -> Vec<u32> {
        self.writes.iter().filter(|write| write.0 == offset).map(|write| write.1).collect()
    }
}

impl Registers for Fake {
    fn read(&mut self, offset: u32) -> u32 {
        self.words.get(&offset).copied().unwrap_or(0)
    }

    fn write(&mut self, offset: u32, value: u32) {
        self.writes.push((offset, value));
        let old = self.read(offset);
        let new = match offset {
            0x40 => {
                self.words.insert(0x44, u32::from(value & RUN == 0));
                value & !RESET
            }
            LEGACY if !self.firmware_keeps => value & !FIRMWARE_OWNS,
            0x440..=0x47F if offset % 0x10 == 0 => {
                let mut port = old & !(value & CHANGES);
                if value & ENABLED != 0 {
                    port &= !ENABLED;
                }
                if value & PORT_RESET != 0 {
                    port |= ENABLED | 1 << 21;
                }
                port | value & POWER
            }
            _ => value,
        };
        self.words.insert(offset, new);
    }

    fn pause(&mut self) {}
}

fn layout(io: &mut Fake) -> Layout {
    Layout::read(io, LENGTH).unwrap()
}

#[test]
fn the_capabilities_describe_the_register_groups() {
    assert_eq!(layout(&mut Fake::new()), Layout {
        operational: 0x40, runtime: 0x1000, doorbells: 0x2000, extended: LEGACY,
        slots: 0x40, ports: 4, scratchpads: 1 << 5 | 2, context_bytes: 64,
    });
}

#[test]
fn a_window_that_misses_registers_is_refused() {
    let doorbells_end = 0x2000 + 0x41 * 4;
    assert!(Layout::read(&mut Fake::new(), doorbells_end).is_some());
    assert!(Layout::read(&mut Fake::new(), doorbells_end - 1).is_none());
    let mut missing = Fake::new();
    missing.words.insert(0, !0);
    assert!(Layout::read(&mut missing, LENGTH).is_none());
}

#[test]
fn the_firmware_gives_the_controller_away() {
    let mut io = Fake::new();
    let layout = layout(&mut io);
    assert!(take_from_firmware(&mut io, &layout, LENGTH, 3));
    assert_eq!(io.words[&LEGACY] & (SYSTEM_OWNS | FIRMWARE_OWNS), SYSTEM_OWNS);
    assert_eq!(io.words[&(LEGACY + 4)], FIRMWARE_EVENTS);

    let mut io = Fake::new();
    io.firmware_keeps = true;
    assert!(!take_from_firmware(&mut io, &layout, LENGTH, 3));
}

#[test]
fn reset_and_start_run_the_controller_with_its_memory() {
    let mut io = Fake::new();
    let layout = layout(&mut io);
    let memory = Memory {
        contexts: 0x1_0000_1000, commands: 0x2000, events: 0x3000, event_table: 0x4000,
    };
    assert!(reset(&mut io, &layout, 3));
    assert!(start(&mut io, &layout, &memory, 3));
    assert_eq!(io.wrote(0x40), [0, RESET, RUN]);
    assert_eq!((io.words[&0x70], io.words[&0x74]), (0x1000, 1));
    assert_eq!(io.words[&0x58], 0x2001);
    assert_eq!((io.words[&0x1030], io.words[&0x1038]), (0x4000, 0x3000));
}

#[test]
fn a_controller_that_disappears_does_not_start() {
    let mut io = Fake::new();
    let layout = layout(&mut io);
    io.words.insert(0x44, !0);
    assert!(!wait(&mut io, layout.operational + STATUS, HALTED, HALTED, 3));
}

struct Entries(Vec<Trb>);

impl Ring for Entries {
    fn write(&mut self, index: usize, trb: Trb) {
        self.0[index] = trb;
    }
}

#[test]
fn a_filled_ring_links_back_and_flips_its_cycle_bit() {
    let mut ring = Entries(vec![[0; 4]; RING_ENTRIES]);
    let mut producer = Producer::NEW;
    for index in 0..RING_ENTRIES as u64 - 1 {
        let address = producer.push(&mut ring, 0x1_0000_0000, command(TYPE_NO_OP));
        assert_eq!(address, 0x1_0000_0000 + index * 16);
    }
    assert_eq!(ring.0[RING_ENTRIES - 1], [0, 1, 0, 6 << 10 | 3]);
    assert_eq!(producer.push(&mut ring, 0x1_0000_0000, command(TYPE_NO_OP)), 0x1_0000_0000);
    assert_eq!(ring.0[0], [0, 0, 0, 23 << 10]);
}

#[test]
fn events_are_read_once_in_each_round() {
    let mut consumer = Consumer::NEW;
    assert_eq!(consumer.take([0; 4]), None);
    for _ in 0..RING_ENTRIES {
        assert!(consumer.take([0, 0, 0, 1]).is_some());
    }
    assert_eq!(consumer.index(), 0);
    assert_eq!(consumer.take([0, 0, 0, 1]), None);
    assert!(consumer.take([0; 4]).is_some());
}

#[test]
fn a_command_event_gives_the_slot_or_the_error() {
    let event = |code: u32| [0x2010, 1, code << 24, 5 << 24 | 33 << 10 | 1];
    assert_eq!(command_result(event(1), 0x1_0000_2010), Some(Ok(5)));
    assert_eq!(command_result(event(9), 0x1_0000_2010), Some(Err(9)));
    assert_eq!(command_result(event(1), 0x2010), None);
    assert_eq!(command_result([0x2010, 1, 1 << 24, 34 << 10 | 1], 0x1_0000_2010), None);
}

#[test]
fn ports_are_powered_reset_and_their_changes_cleared() {
    let mut io = Fake::new();
    let layout = layout(&mut io);
    io.words.insert(0x450, POWER | CONNECTED | 3 << 10 | 1 << 17);
    io.words.insert(0x460, POWER | CONNECTED | ENABLED | 4 << 10 | 1 << 17);
    power_ports(&mut io, &layout);
    assert_eq!(io.words[&0x440], POWER);
    assert!(io.wrote(0x450).is_empty());

    let port = |changed, connected, enabled| Some(Port { changed, connected, enabled });
    assert_eq!(look_at_port(&mut io, &layout, 1), port(false, false, None));
    assert_eq!(look_at_port(&mut io, &layout, 2), port(true, true, None));
    reset_port(&mut io, &layout, 2);
    // The end of the reset is a change too, but not one of the plug.
    assert_eq!(look_at_port(&mut io, &layout, 2), port(false, true, Some(Speed::High)));
    assert_eq!(look_at_port(&mut io, &layout, 3), port(true, true, Some(Speed::Super)));
    assert_eq!(look_at_port(&mut io, &layout, 3), port(false, true, Some(Speed::Super)));
    for at in [0x450, 0x460] {
        assert_eq!(io.words[&at] & (ENABLED | CHANGES), ENABLED);
    }
    assert_eq!(look_at_port(&mut io, &layout, 0), None);
    assert_eq!(look_at_port(&mut io, &layout, 5), None);
}

#[test]
fn a_port_event_names_its_port() {
    assert_eq!(changed_port([5 << 24, 0, 1 << 24, 34 << 10 | 1]), Some(5));
    assert_eq!(changed_port([5 << 24, 0, 1 << 24, 33 << 10 | 1]), None);
}

mod setups {
    use super::super::device::*;
    use super::super::setup::*;
    use super::super::Speed;
    use super::device_records::CONFIGURATION;

    const RINGS: Rings = Rings { control: 0x1000, reports: [0x2000, 0x3000], sound: [0x4000, 0x5000] };
    const FIRST_BYTES: [u8; 8] = [18, 1, 0, 2, 0, 0, 0, 8];

    /// Go through the first steps, up to the request for the first bytes.
    fn addressed(speed: Speed) -> Setup {
        let (mut setup, action) = Setup::new(3, 0);
        assert_eq!(action, Action::Wait(DEBOUNCE));
        assert_eq!(setup.next(Outcome::Done), Some(Action::Enable));
        assert!(matches!(setup.next(Outcome::Enabled(speed)), Some(Action::Wait(_))));
        assert_eq!(setup.next(Outcome::Done), Some(Action::NewSlot));
        assert_eq!(setup.next(Outcome::Slot(RINGS)), Some(Action::Configure(TYPE_ADDRESS_DEVICE, [
            Some((0, slot_context(speed, 3, 1))),
            Some((1, control_context(speed.first_packet(), 0x1000))),
            None, None, None,
        ])));
        assert!(matches!(setup.next(Outcome::Done), Some(Action::Wait(_))));
        let request = Request::descriptor(Request::DEVICE, 8);
        assert_eq!(setup.next(Outcome::Done), Some(Action::Request(request)));
        setup
    }

    #[test]
    fn a_device_with_two_inputs_gets_ready() {
        let mut setup = addressed(Speed::Full);
        let mut ask = |outcome| setup.next(outcome);
        let head = Request::descriptor(Request::CONFIGURATION, 9);
        assert_eq!(ask(Outcome::Answer(&FIRST_BYTES)), Some(Action::Request(head)));
        let all = Request::descriptor(Request::CONFIGURATION, 59);
        assert_eq!(ask(Outcome::Answer(&CONFIGURATION[..9])), Some(Action::Request(all)));
        let inputs: Vec<_> = inputs(CONFIGURATION).collect();
        let context = |place: usize| {
            let endpoint = &inputs[place].endpoint;
            Some((endpoint.context_index(), interrupt_context(Speed::Full, endpoint, RINGS.reports[place])))
        };
        assert_eq!(ask(Outcome::Answer(CONFIGURATION)), Some(Action::Configure(TYPE_CONFIGURE_ENDPOINT, [
            Some((0, slot_context(Speed::Full, 3, 5))), context(0), context(1), None, None,
        ])));
        assert_eq!(ask(Outcome::Done), Some(Action::Request(Request::set_configuration(1))));
        assert_eq!(ask(Outcome::Answer(&[])), Some(Action::Request(Request::set_boot_protocol(0))));
        assert_eq!(ask(Outcome::Answer(&[])), Some(Action::Request(Request::set_boot_protocol(1))));
        assert_eq!(ask(Outcome::Answer(&[])), Some(Action::Listen));
        assert_eq!(setup.inputs.iter().flatten().count(), 2);
    }

    #[test]
    fn a_headset_gets_ready() {
        use super::super::audio;
        let mut setup = addressed(Speed::Full);
        let bytes = audio::tests::headset();
        let [output, input] = [false, true].map(|records| audio::line(&bytes, Speed::Full, records).unwrap());
        let mut ask = |outcome| setup.next(outcome);
        ask(Outcome::Answer(&FIRST_BYTES)).unwrap();
        ask(Outcome::Answer(&bytes[..9])).unwrap();
        assert_eq!(ask(Outcome::Answer(&bytes)), Some(Action::Configure(TYPE_CONFIGURE_ENDPOINT, [
            Some((0, slot_context(Speed::Full, 3, 5))), None, None, Some((2, output.context(Speed::Full, 0x4000))),
            Some((5, input.context(Speed::Full, 0x5000))),
        ])));
        assert_eq!(ask(Outcome::Done), Some(Action::Request(Request::set_configuration(1))));
        assert_eq!(ask(Outcome::Answer(&[])), Some(Action::Request(output.select())));
        assert_eq!(ask(Outcome::Answer(&[])), output.set_rate().map(Action::Request));
        assert_eq!(ask(Outcome::Answer(&[])), Some(Action::Request(input.select())));
        assert_eq!(ask(Outcome::Answer(&[])), input.set_rate().map(Action::Request));
        assert_eq!(ask(Outcome::Answer(&[])), Some(Action::Listen));
        assert_eq!(setup.lines, [Some(output), Some(input)]);
    }

    #[test]
    fn another_packet_size_is_told_to_the_controller() {
        let mut setup = addressed(Speed::Full);
        let bytes = [18, 1, 0, 2, 0, 0, 0, 64];
        assert_eq!(setup.next(Outcome::Answer(&bytes)), Some(Action::Configure(TYPE_EVALUATE_CONTEXT, [
            Some((1, control_context(64, 0x1000))), None, None, None, None,
        ])));
        assert!(matches!(setup.next(Outcome::Done), Some(Action::Request(_))));
    }

    #[test]
    fn a_plug_that_was_in_before_does_not_wait_again() {
        assert_eq!(Setup::new(1, DEBOUNCE + 1).1, Action::Wait(0));
    }

    #[test]
    fn a_device_without_inputs_or_with_a_wrong_answer_is_not_used() {
        let mut setup = addressed(Speed::High);
        assert_eq!(setup.next(Outcome::Answer(&FIRST_BYTES[..7])), None);
        let mut setup = addressed(Speed::Low);
        setup.next(Outcome::Answer(&FIRST_BYTES)).unwrap();
        assert!(setup.next(Outcome::Answer(&CONFIGURATION[..9])).is_some());
        assert_eq!(setup.next(Outcome::Answer(&CONFIGURATION[..9])), None);
        let mut setup = addressed(Speed::Low);
        assert_eq!(setup.next(Outcome::Done), None);
    }
}

mod device_records {
    use super::super::device::*;
    use super::super::Speed;

    /// A keyboard whose second interface is a mouse, as wireless receivers have.
    pub const CONFIGURATION: &[u8] = &[
        9, 2, 59, 0, 2, 1, 0, 0xA0, 50,
        9, 4, 0, 0, 1, 3, 1, 1, 0,
        9, 0x21, 0x11, 1, 0, 1, 0x22, 63, 0,
        7, 5, 0x81, 3, 8, 0, 10,
        9, 4, 1, 0, 1, 3, 1, 2, 0,
        9, 0x21, 0x11, 1, 0, 1, 0x22, 52, 0,
        7, 5, 0x82, 3, 4, 0, 4,
    ];

    #[test]
    fn keyboards_and_mice_are_found_in_a_configuration() {
        let found: Vec<_> = inputs(CONFIGURATION).collect();
        assert_eq!(found, [
            Input {
                kind: Kind::Keyboard, interface: 0,
                endpoint: Endpoint { number: 1, packet: 8, interval: 10 },
            },
            Input {
                kind: Kind::Mouse, interface: 1,
                endpoint: Endpoint { number: 2, packet: 4, interval: 4 },
            },
        ]);
        assert_eq!(configuration_value(CONFIGURATION), Some(1));
    }

    #[test]
    fn broken_configurations_end_the_search() {
        for length in 0..CONFIGURATION.len() {
            assert!(inputs(&CONFIGURATION[..length]).count() <= 1, "{length}");
        }
        assert_eq!(inputs(&[0; 9]).count(), 0);
        assert_eq!(inputs(&[1, 1, 1]).count(), 0);
    }

    #[test]
    fn requests_become_two_or_three_entries() {
        let [setup, data, status] = Request::descriptor(Request::DEVICE, 18).stages(0x1_0000_2000);
        assert_eq!(setup, Some([0x0100_0680, 18 << 16, 8, 3 << 16 | 2 << 10 | 1 << 6]));
        assert_eq!(data, Some([0x2000, 1, 18, 1 << 16 | 3 << 10]));
        assert_eq!(status, Some([0, 0, 0, 4 << 10 | 1 << 5]));

        let [setup, data, status] = Request::set_boot_protocol(1).stages(0);
        assert_eq!(setup, Some([0x0000_0B21, 1, 8, 2 << 10 | 1 << 6]));
        assert_eq!(data, None);
        assert_eq!(status, Some([0, 0, 0, 1 << 16 | 4 << 10 | 1 << 5]));
    }

    #[test]
    fn a_transfer_event_names_its_device_and_missing_bytes() {
        let event = |code: u32| [0, 0, code << 24 | 5, 2 << 24 | 3 << 16 | 32 << 10 | 1];
        assert_eq!(transfer_result(event(13)), Some(Transfer { entry: 0, slot: 2, endpoint: 3, result: Ok(5) }));
        assert_eq!(transfer_result(event(6)).unwrap().result, Err(6));
        assert_eq!(transfer_result([0, 0, 1 << 24, 33 << 10]), None);
    }

    #[test]
    fn contexts_describe_the_device_and_its_endpoints() {
        assert_eq!(slot_context(Speed::High, 5, 3)[..2], [3 << 27 | 3 << 20, 5 << 16]);
        assert_eq!(control_context(64, 0x1_0000_3000)[1..5], [64 << 16 | 38, 0x3001, 1, 8]);
        let endpoint = Endpoint { number: 1, packet: 8, interval: 10 };
        assert_eq!(endpoint.context_index(), 3);
        // Ten milliseconds are at least 2^6 units, and high speed means 2^9.
        assert_eq!(interrupt_context(Speed::Low, &endpoint, 0x3000)[0], 6 << 16);
        assert_eq!(interrupt_context(Speed::High, &endpoint, 0x3000), [
            9 << 16, 8 << 16 | 62, 0x3001, 0, 8 << 16 | 8, 0, 0, 0,
        ]);
    }

    #[test]
    fn the_control_packet_size_is_one_the_speed_allows() {
        let descriptor = |size| [18, 1, 0, 2, 0, 0, 0, size];
        assert_eq!(control_packet(Speed::Full, &descriptor(64)), Some(64));
        assert_eq!(control_packet(Speed::Full, &descriptor(9)), None);
        assert_eq!(control_packet(Speed::Super, &descriptor(9)), Some(512));
        assert_eq!(control_packet(Speed::High, &descriptor(64)[..7]), None);
    }
}

mod input_reports {
    use super::super::reports::*;

    fn typed(keyboard: &mut Keyboard, report: [u8; 8]) -> Vec<(u16, i32)> {
        let mut events = Vec::new();
        keyboard.report(&report, |event| events.push(event));
        if let Some(end) = events.pop() {
            assert_eq!(end, Event { kind: EV_SYN, code: 0, value: 0 });
        }
        assert!(events.iter().all(|event| event.kind == EV_KEY));
        events.iter().map(|event| (event.code, event.value)).collect()
    }

    #[test]
    fn keys_are_reported_when_they_go_down_and_up() {
        let mut keyboard = Keyboard::default();
        assert_eq!(typed(&mut keyboard, [2, 0, 4, 0, 0, 0, 0, 0]), [(42, 1), (30, 1)]);
        // Held keys may change places without an event.
        assert_eq!(typed(&mut keyboard, [2, 0, 0x28, 4, 0, 0, 0, 0]), [(28, 1)]);
        assert_eq!(typed(&mut keyboard, [2, 0, 4, 0x28, 0, 0, 0, 0]), []);
        assert_eq!(typed(&mut keyboard, [2, 0, 1, 1, 1, 1, 1, 1]), []);
        assert_eq!(typed(&mut keyboard, [0; 8]), [(42, 0), (30, 0), (28, 0)]);
    }

    #[test]
    fn the_last_and_unknown_key_codes_are_safe() {
        let mut keyboard = Keyboard::default();
        assert_eq!(typed(&mut keyboard, [0, 0, 0x65, 0x66, 0xFF, 0x52, 0, 0]), [(127, 1), (103, 1)]);
        keyboard.report(&[0; 7], |_| panic!());
        assert_eq!(keys().count(), 0x66 - 4 + 8);
    }

    #[test]
    fn a_mouse_reports_buttons_movement_and_its_wheel() {
        let mut mouse = Mouse::default();
        let mut events = Vec::new();
        for report in [&[5, 0xFF, 2][..], &[4, 0, 0, 0xFF], &[4, 0, 0], &[4, 0]] {
            mouse.report(report, |event| events.push((event.kind, event.code, event.value)));
        }
        assert_eq!(events, [
            (EV_KEY, 0x110, 1), (EV_KEY, 0x112, 1), (EV_REL, REL_X, -1), (EV_REL, REL_Y, 2), (0, 0, 0),
            (EV_KEY, 0x110, 0), (EV_REL, REL_WHEEL, -1), (0, 0, 0),
        ]);
    }
}
