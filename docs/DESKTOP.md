# The desktop

`desktop/` is one Rust program: the Wayland compositor, the taskbar and the launcher. It uses
[Smithay](https://github.com/Smithay/smithay) for the protocol. Its design follows
[VISION.md](VISION.md). It is a normal Linux program and does not depend on the kernel's code.

## What it looks like

A taskbar of 48 pixels at the bottom has the launcher's button, the pinned apps (Firefox, Discord and
Steam, if installed), other open apps, and the clock. An orange line marks the app at the front, and
a short gray one other open apps. Windows have a title bar of 32 pixels with buttons to minimize,
maximize and close. Nothing is animated or transparent. The font is Inter.

## How it is used

| Input | What happens |
|---|---|
| Super key or the first button | Opens the launcher; typing finds an app, Enter starts it, Escape closes it |
| Click on an app in the taskbar | Starts it, brings its window to the front, or minimizes that |
| Drag a title bar | Moves the window; a maximized one becomes small again first |
| Double click on a title bar | Maximizes the window or makes it small again |
| Drag an edge or a corner | Changes the size; 8 pixels outside of the window count too |
| Alt+Tab, with Shift backwards | Goes to the next window |
| Alt+F4 | Asks the window at the front to close |

## Rules for changes

- `layout.rs` knows where everything is, with numbers only. Drawing and input both use it, so a button
  is where it is drawn.
- `Desktop` knows nothing of screens and devices. `mouse_moved`, `mouse_button`, `wheel` and `key` take
  input, and `elements` lists what to draw, front to back.
- An app hears of a key's release only if it heard of the press.
- Only the app at the front can hold the mouse in place, and only while the launcher is closed.

## Latency

- Every event goes to its app at once and as it came: no acceleration, and no collecting until the
  next picture. The time of the event is the one of the device.
- Buttons act when they are pressed, not when they are released.
- Panels and titles are drawn once and kept until they change.
- An app at full screen has nothing above it but a mouse pointer, so its picture can go to the screen directly.

## Tests

`make check-desktop` opens windows of test apps over real connections in one process, moves the
mouse, presses keys and compares pixels. `DESKTOP_PICTURE=screen.ppm cargo test` in `desktop/` also
saves a picture to look at.
