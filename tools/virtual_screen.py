"""A screen that nobody sees, for programs that draw with OpenGL in a window."""

from __future__ import annotations

import os
from pathlib import Path
import select
import shutil
import subprocess


def find_server() -> str | None:
    """The X server that keeps its screen in memory."""
    return shutil.which("Xvfb")


class VirtualScreen:
    """Runs the X server; inside the context, `environment` leads programs to it.

    The processor draws, so that this works the same on every computer."""

    # How long the server may take to start.
    PATIENCE = 20.0

    def __init__(self, log: Path) -> None:
        self.log = log
        self.environment: dict[str, str] = {}
        self._server: subprocess.Popen[bytes] | None = None

    def __enter__(self) -> "VirtualScreen":
        server = find_server()
        if server is None:
            raise OSError("Xvfb is not installed")
        # The server chooses a free number and writes it here when it is ready.
        read, write = os.pipe()
        try:
            with self.log.open("wb") as log:
                self._server = subprocess.Popen(
                    [server, "-displayfd", str(write), "-screen", "0", "1280x800x24", "-nolisten", "tcp"],
                    stdin=subprocess.DEVNULL, stdout=log, stderr=log, pass_fds=(write,),
                )
            os.close(write)
            write = -1
            number = b""
            while not number.endswith(b"\n"):
                ready, _, _ = select.select([read], [], [], self.PATIENCE)
                part = os.read(read, 16) if ready else b""
                if not part:
                    raise OSError("Xvfb did not start")
                number += part
        except OSError:
            self._stop()
            raise
        finally:
            os.close(read)
            if write >= 0:
                os.close(write)
        self.environment = {
            "DISPLAY": f":{int(number)}", "LIBGL_ALWAYS_SOFTWARE": "1", "SDL_VIDEODRIVER": "x11",
        }
        return self

    def __exit__(self, *_: object) -> None:
        self._stop()

    def _stop(self) -> None:
        if self._server is None:
            return
        self._server.terminate()
        try:
            self._server.wait(10)
        except subprocess.TimeoutExpired:
            self._server.kill()
            self._server.wait()
        self._server = None
