"""
Hardware-free tests for btlejack.spinner.Spinner.

No real hanging: the spinner thread is started briefly and stopped. The
no-TTY path is the default under pytest (captured stderr is not a TTY).
"""
import time
from io import StringIO

from btlejack.spinner import SPINNERS, Spinner


def test_noop_when_not_tty():
    s = Spinner(text='working')
    assert s._enabled is False  # pytest stderr is not a TTY
    s.start()
    assert s._thread is None    # no thread spun up
    s.stop()                    # must not raise


def test_stop_and_persist_prints_when_not_tty(capsys):
    s = Spinner(text='done')
    s.stop_and_persist(symbol='X', text='finished')
    out = capsys.readouterr().out
    assert 'X finished' in out


def test_cycles_frames_when_enabled():
    s = Spinner(text='busy', spinner='line')
    # Force the enabled path with an in-memory stream (no real TTY needed).
    s._stream = StringIO()
    s._enabled = True
    s.start()
    time.sleep(0.12)  # a couple of frame ticks (0.1s each) then stop
    s.stop()
    written = s._stream.getvalue()
    assert any(frame in written for frame in SPINNERS['line'])
    assert 'busy' in written


def test_start_is_idempotent_and_returns_self():
    s = Spinner()
    s._enabled = True
    s._stream = StringIO()
    assert s.start() is s
    t = s._thread
    s.start()                  # second start must not spawn a new thread
    assert s._thread is t
    s.stop()


def test_text_is_settable():
    s = Spinner(text='a')
    s.text = 'b'
    assert s.text == 'b'
