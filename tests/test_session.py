"""
Hardware-free tests for btlejack.session.BtlejackSession.

Path.home() is monkeypatched to tmp_path so no real ~/.btlejack is touched.
The singleton cache is reset per test.
"""
from pathlib import Path

import pytest

from btlejack.session import BtlejackSession


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, 'home', classmethod(lambda cls: tmp_path))
    BtlejackSession.instance = None
    yield tmp_path
    BtlejackSession.instance = None


def test_creates_session_dir(home):
    BtlejackSession.get_instance()
    assert (home / '.btlejack').is_dir()


def test_add_find_remove_clear(home):
    s = BtlejackSession.get_instance()
    s.add_connection(0x11223344, {'crcinit': 0xabc})
    assert s.find_connection(0x11223344) == s.find_connection('287454020')
    found = s.find_connection(0x11223344)
    assert found['crcinit'] == 0xabc
    assert 'start' in found  # stamped on first add

    s.remove_connection(0x11223344)
    assert s.find_connection(0x11223344) is None

    s.add_connection(1, {'a': 1})
    s.clear()
    assert s.find_connection(1) is None


def test_add_updates_not_duplicates(home):
    s = BtlejackSession.get_instance()
    s.add_connection(42, {'a': 1})
    s.add_connection(42, {'b': 2})      # update, same key
    assert len(s.connections) == 1
    conn = s.find_connection(42)
    assert conn['a'] == 1 and conn['b'] == 2


def test_save_load_roundtrip_and_remove_after_reload(home):
    """The key-type fix: keys are always str, so an int access address still
    resolves after a JSON round-trip (JSON object keys are strings)."""
    s = BtlejackSession.get_instance()
    s.add_connection(0x55667788, {'crcinit': 7})
    s.save()

    BtlejackSession.instance = None
    s2 = BtlejackSession.get_instance()
    assert s2.load() is True
    assert s2.find_connection(0x55667788)['crcinit'] == 7

    # No duplicate created, and remove works after the reload.
    s2.add_connection(0x55667788, {'hop': 9})
    assert len(s2.connections) == 1
    s2.remove_connection(0x55667788)
    assert s2.find_connection(0x55667788) is None


def test_load_missing_file_returns_false(home):
    s = BtlejackSession.get_instance()
    assert s.load() is False  # no sessions file yet


def test_load_corrupt_file_graceful(home):
    s = BtlejackSession.get_instance()
    Path(s._session_path).write_text('{ this is not json ]')
    assert s.load() is False  # returns False, no exception
