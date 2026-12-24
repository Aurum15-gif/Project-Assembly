//! Optional polling COM1 diagnostics. A stalled transmitter drops one byte
//! after a bounded wait, even when called from a fatal exception.

const DATA: u16 = 0x3f8;
const IER: u16 = DATA + 1;
const FIFO: u16 = DATA + 2;
const LINE: u16 = DATA + 3;
const MODEM: u16 = DATA + 4;
const STATUS: u16 = DATA + 5;
const THRE: u8 = 0x20;
const RECEIVED: u8 = 1;
const POLL_LIMIT: u32 = 0x10000;

trait Uart {
    fn status(&mut self) -> u8;
    fn write(&mut self, port: u16, value: u8);
}

fn initialize(io: &mut impl Uart) -> bool {
    if io.status() == 0xff { return false; }
    io.write(IER, 0);      // interrupt enable
    io.write(LINE, 0x80);  // divisor latch
    io.write(DATA, 1);
    io.write(IER, 0);
    io.write(LINE, 3);     // 115200 8N1
    io.write(FIFO, 0xc7);
    io.write(MODEM, 0x0b);
    true
}

// Keep the fatal path self-contained in the verified executable interval.
#[inline(always)]
fn send(io: &mut impl Uart, byte: u8) {
    for _ in 0..POLL_LIMIT {
        if io.status() & THRE != 0 {
            io.write(DATA, byte);
            return;
        }
    }
}

#[inline(always)]
unsafe fn emit(io: &mut impl Uart, mut data: *const u8, mut count: Option<usize>) {
    while count != Some(0) {
        // SAFETY: caller provides a terminated string or the remaining count.
        let byte = unsafe { data.read() };
        match count {
            None if byte == 0 => break,
            Some(n) => count = Some(n - 1),
            None => {}
        }
        send(io, byte);
        data = data.wrapping_add(1);
    }
}

#[inline(always)]
fn hex_line(mut value: u64) -> [u8; 18] {
    let mut line = *b"0000000000000000\r\n";
    for place in line.iter_mut().take(16) {
        let digit = (value >> 60) as u8;
        *place = if digit < 10 { b'0' + digit } else { b'A' + digit - 10 };
        value <<= 4;
    }
    line
}

#[cfg(target_os = "none")]
pub(crate) mod hardware {
    use super::*;
    use crate::boot_screen::log::kernel as log;
    use core::arch::naked_asm;
    use core::sync::atomic::{AtomicU8, Ordering};

    #[no_mangle]
    #[link_section = ".bss.serial_ready"]
    static serial_ready: AtomicU8 = AtomicU8::new(0);

    // Address this exported byte directly. A GOT entry would be outside
    // the verified exception-path ranges in the flat kernel image.
    #[inline(always)]
    fn ready_flag() -> &'static AtomicU8 {
        let ptr = address!(serial_ready, *const AtomicU8);
        // SAFETY: RIP-relative address of our permanent aligned static.
        unsafe {
            &*ptr
        }
    }

    struct Com1;

    impl Uart for Com1 {
        #[inline(always)]
        fn status(&mut self) -> u8 {
            let value: u8;
            // SAFETY: only privileged kernel entry points construct Com1.
            unsafe {
                core::arch::asm!("in al, dx", in("dx") STATUS, out("al") value,
                                 options(nomem, nostack, preserves_flags));
            }
            value
        }

        #[inline(always)]
        fn write(&mut self, port: u16, value: u8) {
            // SAFETY: kernel-only calls with fixed UART register offsets.
            unsafe {
                core::arch::asm!("out dx, al", in("dx") port, in("al") value,
                                 options(nomem, nostack, preserves_flags));
            }
        }
    }

    /// # Safety
    /// Called during kernel startup with exclusive COM1 port access.
    pub unsafe extern "sysv64" fn arch_serial_init() {
        ready_flag().store(0, Ordering::Release);
        ready_flag().store(u8::from(initialize(&mut Com1)), Ordering::Release);
    }

    /// The next byte that has arrived, if any.
    pub(crate) fn receive() -> Option<u8> {
        if ready_flag().load(Ordering::Acquire) != 1 || Com1.status() & RECEIVED == 0 {
            return None;
        }
        let value: u8;
        // SAFETY: reads the UART's receive register at CPL0.
        unsafe {
            core::arch::asm!("in al, dx", in("dx") DATA, out("al") value,
                             options(nomem, nostack, preserves_flags));
        }
        Some(value)
    }

    /// # Safety
    /// Kernel port access and a readable NUL-terminated diagnostic string.
    #[no_mangle]
    #[inline(never)]
    #[link_section = ".serial_write"]
    pub unsafe extern "sysv64" fn arch_serial_write(data: *const u8) {
        if ready_flag().load(Ordering::Acquire) == 1 {
            // SAFETY: caller provides readable storage through the terminator.
            unsafe { emit(&mut Com1, data, None) };
        }
        // SAFETY: as above.
        unsafe { log::show(data, None) };
    }

    /// Terminal startup failure entry for `global_asm!` call and jump sites.
    ///
    /// A few failure paths jump here with different stack alignment. The naked
    /// entry discards that alignment (the path never returns), then makes a
    /// normal ABI call after aligning the stack for the callee.
    #[no_mangle]
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn kernel_halt() -> ! {
        naked_asm!(
            "cli",
            "and rsp, -16",
            "call {body}",
            "ud2",
            body = sym kernel_halt_body,
        )
    }

    unsafe extern "sysv64" fn kernel_halt_body() -> ! {
        // SAFETY: static, NUL-terminated fatal diagnostic; interrupts stay disabled.
        unsafe {
            arch_serial_write(b"Project Rust: kernel halted during startup\r\n\0".as_ptr());
        }
        loop {
            // SAFETY: a terminal idle loop after disabling maskable interrupts.
            unsafe { core::arch::asm!("hlt", options(nomem, nostack)) };
        }
    }

    /// # Safety
    /// Kernel port access and a readable buffer of exactly count bytes.
    #[no_mangle]
    pub unsafe extern "sysv64" fn arch_serial_write_bytes(data: *const u8, count: usize) {
        if ready_flag().load(Ordering::Acquire) == 1 {
            // SAFETY: caller guarantees the counted range is readable.
            unsafe { emit(&mut Com1, data, Some(count)) };
        }
        // SAFETY: as above.
        unsafe { log::show(data, Some(count)) };
    }

    /// # Safety
    /// Called only in kernel mode with COM1 port access.
    #[inline(never)]
    #[link_section = ".serial_hex"]
    pub unsafe extern "sysv64" fn arch_serial_write_hex64(value: u64) {
        let line = hex_line(value);
        // SAFETY: the line is readable.
        unsafe { arch_serial_write_bytes(line.as_ptr(), line.len()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Mock {
        absent: bool,
        busy: u32,
        polls: u32,
        writes: Vec<(u16, u8)>,
    }

    impl Uart for Mock {
        fn status(&mut self) -> u8 {
            self.polls += 1;
            if self.absent { 0xff } else if self.polls <= self.busy { 0 } else { THRE }
        }
        fn write(&mut self, port: u16, value: u8) { self.writes.push((port, value)); }
    }

    #[test]
    fn missing_port_and_initialization_order() {
        let mut io = Mock { absent: true, ..Default::default() };
        assert!(!initialize(&mut io));
        assert!(io.writes.is_empty());
        io.absent = false;
        assert!(initialize(&mut io));
        assert_eq!(io.writes, [(0x3f9, 0), (0x3fb, 128), (0x3f8, 1), (0x3f9, 0),
                               (0x3fb, 3), (0x3fa, 199), (0x3fc, 11)]);
    }

    #[test]
    fn timeout_drops_only_one_byte_and_last_poll_can_succeed() {
        let mut io = Mock { busy: 65536, ..Default::default() };
        send(&mut io, 1);
        send(&mut io, 2);
        assert_eq!(io.polls, 65537);
        assert_eq!(io.writes, [(DATA, 2)]);
        let mut last = Mock { busy: 65535, ..Default::default() };
        send(&mut last, 3);
        assert_eq!(last.writes, [(DATA, 3)]);
    }

    #[test]
    fn counted_output_keeps_nuls_and_hex_is_fixed_width() {
        let mut io = Mock::default();
        let text = b"A\0B";
        // SAFETY: the same buffer contains a terminator and three live bytes.
        unsafe {
            emit(&mut io, text.as_ptr(), None);
            emit(&mut io, text.as_ptr(), Some(3));
            emit(&mut io, core::ptr::null(), Some(0));
            emit(&mut io, hex_line(0x0123_4567_89ab_cdef).as_ptr(), Some(18));
        }
        let bytes: Vec<_> = io.writes.into_iter().map(|(port, b)| {
            assert_eq!(port, DATA);
            b
        }).collect();
        assert_eq!(bytes.as_slice(), b"AA\0B0123456789ABCDEF\r\n");
    }
}
