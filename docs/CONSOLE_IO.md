# Console I/O

The standard descriptors 0, 1 and 2 refer to the serial console in the
single-task user environment.

The current console has no input source. A zero-length read returns zero
without validating the buffer. A positive-length read validates that the
first output byte is writable and then returns EOF (zero).

Console writes accept a zero-length request without inspecting the buffer.
Nonempty writes are clipped to 4096 bytes, require the complete clipped source
range to be readable before output, and then emit the bytes through the COM1
serial driver. The shared diagnostic write counter increments once for each
successful nonempty write, not once per byte.

