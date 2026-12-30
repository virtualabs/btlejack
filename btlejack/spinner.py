"""
Minimal stdlib spinner, replacing the former `halo` dependency.

No-ops cleanly when stderr/stdout is not a TTY (e.g. piped/redirected).
"""

import itertools
import sys
import threading
from time import sleep

SPINNERS = {
    'line': ['-', '\\', '|', '/'],
    'dots': ['.  ', '.. ', '...', ' ..', '  .', '   '],
}


class Spinner:
    def __init__(self, text='', spinner='line'):
        self.text = text
        self._frames = SPINNERS.get(spinner, SPINNERS['line'])
        self._stream = sys.stderr
        self._enabled = bool(getattr(self._stream, 'isatty', lambda: False)())
        self._thread = None
        self._stop = threading.Event()

    def _run(self):
        for frame in itertools.cycle(self._frames):
            if self._stop.is_set():
                break
            self._stream.write('\r%s %s' % (frame, self.text))
            self._stream.flush()
            sleep(0.1)

    def start(self):
        if not self._enabled or (self._thread and self._thread.is_alive()):
            return self
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join()
            self._thread = None
        if self._enabled:
            # Clear the spinner line.
            self._stream.write('\r\033[K')
            self._stream.flush()
        return self

    def stop_and_persist(self, symbol='', text=''):
        self.stop()
        line = '%s %s' % (symbol, text if text else self.text)
        if self._enabled:
            self._stream.write(line + '\n')
            self._stream.flush()
        else:
            print(line)
        return self
