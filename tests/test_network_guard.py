import socket

import pytest

from conftest import NetworkAccessError


def test_socket_connect_is_blocked():
    with pytest.raises(NetworkAccessError):
        socket.create_connection(("example.invalid", 443), timeout=1)
