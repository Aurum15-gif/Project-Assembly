# Serial terminal

The kernel exposes its serial console as `/dev/ttyS0`, `/dev/tty` and
`/dev/console`. All three names share one terminal state. Opening the serial
device attaches it to a caller that leads a session and has no controlling
terminal.

The `vhangup` syscall requires `CAP_SYS_TTY_CONFIG`. When the caller's
session owns the serial terminal, it flushes pending input, releases the
terminal's session and foreground-group association, and sends `SIGHUP` then
`SIGCONT` to the foreground process group. A session leader can then reopen
`/dev/ttyS0` and reacquire the controlling terminal. The terminal's termios
settings remain in effect across this transition.

A caller without this terminal association does not revoke another session's
terminal. A missing terminal association is a no-op after the capability check.
