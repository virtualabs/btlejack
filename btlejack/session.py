"""
Bluetooth Low Energy session.
"""

import json
import os
from pathlib import Path
from time import time


class BtlejackSessionError(Exception):
    pass

class BtlejackSession:
    """
    Btlejack user session class

    This class provides some primitives to keep track of sessions, in the user
    directory (~/.btlejack/).
    """

    instance = None

    def __init__(self):
        """
        Compute session file path and initialize sessions array.
        """
        # ensure the directory exists
        session_dir = Path.home() / '.btlejack'
        try:
            session_dir.mkdir(exist_ok=True)
        except OSError as e:
            raise BtlejackSessionError() from e
        if not session_dir.is_dir():
            raise BtlejackSessionError()

        self._session_dir = str(session_dir)
        self._session_path = str(session_dir / 'sessions')

        self.connections = {}


    def add_connection(self, access_address, parameters):
        """
        Add or update an existing BLE connection to this session.
        """
        key = str(access_address)
        if key in self.connections:
            for param in parameters:
                self.connections[key][param] = parameters[param]
        else:
            self.connections[key] = parameters
            self.connections[key]['start'] = int(time())

    def find_connection(self, access_address):
        """
        Search an existing connection.
        """
        return self.connections.get(str(access_address))

    def remove_connection(self, access_address):
        """
        Remove a given connection from the session.
        """
        key = str(access_address)
        if key in self.connections:
            del self.connections[key]

    def clear(self):
        """
        Clear current session.
        """
        self.connections={}
        self.save()

    def load(self):
        """
        Load user' session.

        @return bool True if loading successfully, False otherwise.
        """
        try:
            with open(self._session_path, 'r') as session:
                self.connections = json.load(session)
            return True
        except (OSError, ValueError):
            return False

    def save(self):
        """
        Save current sessions as JSON.

        Writes to a temp file then atomically replaces the target to avoid
        truncation/corruption if interrupted mid-write.
        """
        tmp_path = self._session_path + '.tmp'
        with open(tmp_path, 'w') as sessionfile:
            json.dump(self.connections, sessionfile)
        os.replace(tmp_path, self._session_path)


    @staticmethod
    def get_instance():
        if BtlejackSession.instance is None:
            BtlejackSession.instance = BtlejackSession()
        return BtlejackSession.instance
