import pytest
import paramiko
import socket
from ssh_honeypot import Server, handle_command, emulated_shell

class FakeChannel:
    def __init__(self, incoming=b""):
        self.incoming = list(incoming)
        self.output = b""
        self.closed = False
        self.timeout = None

    def settimeout(self, timeout):
        self.timeout = timeout

    def recv(self, size):
        if not self.incoming:
            raise socket.timeout()

        return bytes([self.incoming.pop(0)])

    def send(self, data):
        self.output += data
        return len(data)

    def close(self):
        self.closed = True

def test_ssh_accepts_any_credentials_without_configuration():
    server = Server("127.0.0.1")

    result = server.check_auth_password("random_user", "random_password")

    assert result == paramiko.AUTH_SUCCESSFUL


def test_ssh_accepts_configured_credentials():
    server = Server("127.0.0.1", "admin", "secret")

    result = server.check_auth_password("admin", "secret")

    assert result == paramiko.AUTH_SUCCESSFUL


def test_ssh_rejects_incorrect_password():
    server = Server("127.0.0.1", "admin", "secret")

    result = server.check_auth_password("admin", "wrong")

    assert result == paramiko.AUTH_FAILED


def test_ssh_rejects_incorrect_username():
    server = Server("127.0.0.1", "admin", "secret")

    result = server.check_auth_password("root", "secret")

    assert result == paramiko.AUTH_FAILED


def test_ssh_requires_username_and_password_together():
    with pytest.raises(ValueError):
        Server("127.0.0.1", "admin", None)

    with pytest.raises(ValueError):
        Server("127.0.0.1", None, "secret")


@pytest.mark.parametrize(
    "command, expected",
    [
        ("pwd", "/usr/local"),
        ("whoami", "svc-deploy"),
        ("ls", "gateway.conf"),
        ("cat gateway.conf", "Go to https://pointerpointer.com/"),
    ],
)
def test_ssh_command_responses(command, expected):
    assert handle_command(command) == expected


def test_ssh_unknown_command():
    assert handle_command("unknown_command") is None


def test_shell_echoes_printable_characters():
    channel = FakeChannel(b"whoami\nexit\n")

    emulated_shell(channel, "127.0.0.1")

    assert b"whoami" in channel.output
    assert b"svc-deploy" in channel.output


def test_shell_handles_backspace():
    channel = FakeChannel(b"whox\x08ami\nexit\n")

    emulated_shell(channel, "127.0.0.1")

    assert b"\x08 \x08" in channel.output
    assert b"svc-deploy" in channel.output


def test_shell_handles_ctrl_c():
    channel = FakeChannel(b"pwd\x03whoami\nexit\n")

    emulated_shell(channel, "127.0.0.1")

    assert b"^C" in channel.output
    assert b"/usr/local" not in channel.output
    assert b"svc-deploy" in channel.output


def test_shell_handles_crlf_and_lf_line_endings():
    channel = FakeChannel(b"pwd\r\nwhoami\nexit\r\n")

    emulated_shell(channel, "127.0.0.1")

    assert channel.output.count(b"/usr/local") == 1
    assert channel.output.count(b"svc-deploy") == 1
    assert b"Goodbye!" in channel.output


def test_shell_handles_idle_timeout():
    channel = FakeChannel()

    emulated_shell(channel, "127.0.0.1")

    assert b"Session timed out due to inactivity." in channel.output
    assert channel.closed