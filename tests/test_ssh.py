import pytest
import paramiko
import socket
import logging
import ssh_honeypot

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


@pytest.fixture
def server():
    return Server("127.0.0.1", session_id="test-session")


@pytest.fixture
def capture_ssh_logs(caplog, monkeypatch):
    monkeypatch.setattr(ssh_honeypot.funnel_logger, "propagate", True)
    monkeypatch.setattr(ssh_honeypot.cmd_logger, "propagate", True)
    caplog.set_level(logging.INFO)

    return caplog


# Authentication tests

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


# Command response tests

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


# Interactive shell tests

def test_shell_echoes_printable_characters(server):
    channel = FakeChannel(b"whoami\nexit\n")

    emulated_shell(channel, server)

    assert b"whoami" in channel.output
    assert b"svc-deploy" in channel.output


def test_shell_handles_backspace(server):
    channel = FakeChannel(b"whox\x08ami\nexit\n")

    emulated_shell(channel, server)

    assert b"\x08 \x08" in channel.output
    assert b"svc-deploy" in channel.output


def test_shell_handles_ctrl_c(server):
    channel = FakeChannel(b"pwd\x03whoami\nexit\n")

    emulated_shell(channel, server)

    assert b"^C" in channel.output
    assert b"/usr/local" not in channel.output
    assert b"svc-deploy" in channel.output


def test_shell_handles_crlf_and_lf_line_endings(server):
    channel = FakeChannel(b"pwd\r\nwhoami\nexit\r\n")

    emulated_shell(channel, server)

    assert channel.output.count(b"/usr/local") == 1
    assert channel.output.count(b"svc-deploy") == 1
    assert b"Goodbye!" in channel.output


def test_shell_handles_idle_timeout(server):
    channel = FakeChannel()

    emulated_shell(channel, server)

    assert b"Session timed out due to inactivity." in channel.output
    assert channel.closed


# Telemetry tests

def test_ssh_authentication_logs_credentials_and_session_id(
    server, capture_ssh_logs
):
    server.check_auth_password("attacker", "test-password")

    logs = capture_ssh_logs.text

    assert "Authentication attempt" in logs
    assert "Session ID: test-session" in logs
    assert "IP: 127.0.0.1" in logs
    assert "attacker" in logs
    assert "test-password" in logs
    assert "Result: SUCCESS" in logs


def test_ssh_credentials_are_truncated_after_256_characters(
    server, capture_ssh_logs
):
    username = "u" * 300
    password = "p" * 300

    server.check_auth_password(username, password)

    logs = capture_ssh_logs.text

    assert "Username truncated: True" in logs
    assert "Password truncated: True" in logs
    assert "u" * 256 in logs
    assert "p" * 256 in logs
    assert "u" * 257 not in logs
    assert "p" * 257 not in logs


def test_ssh_direct_commands_have_increasing_sequence_numbers(
    server, capture_ssh_logs
):
    server.check_channel_exec_request(None, b"whoami")
    server.check_channel_exec_request(None, b"pwd")

    logs = capture_ssh_logs.text

    assert "Session ID: test-session" in logs
    assert "Sequence: 1" in logs
    assert "Sequence: 2" in logs
    assert "Execution type: direct" in logs


def test_ssh_interactive_commands_are_logged_in_sequence(
    server, capture_ssh_logs
):
    channel = FakeChannel(b"pwd\nwhoami\nexit\n")

    emulated_shell(channel, server)

    logs = capture_ssh_logs.text

    assert "Session ID: test-session" in logs
    assert "Sequence: 1" in logs
    assert "Sequence: 2" in logs
    assert "Command: 'pwd'" in logs
    assert "Command: 'whoami'" in logs
    assert "Execution type: interactive" in logs


def test_ssh_oversized_direct_command_is_logged(
    server, capture_ssh_logs
):
    oversized_command = b"a" * (
        ssh_honeypot.MAX_COMMAND_LENGTH + 1
    )

    server.check_channel_exec_request(None, oversized_command)

    logs = capture_ssh_logs.text

    assert server.exec_rejected is True
    assert "Rejected oversized direct command" in logs
    assert "Session ID: test-session" in logs
    assert "Sequence: 1" in logs


def test_ssh_client_banner_is_logged(
    caplog, monkeypatch
):
    class FakeClient:
        def settimeout(self, timeout):
            pass

        def close(self):
            pass

    class FakeTransport:
        def __init__(self, client):
            self.remote_version = "SSH-2.0-TestClient"

        def start_server(self, server):
            server.event.set()

        def add_server_key(self, key):
            pass

        def accept(self, timeout):
            return None

        def close(self):
            pass

    monkeypatch.setattr(
        ssh_honeypot.paramiko,
        "Transport",
        FakeTransport
    )

    monkeypatch.setattr(
        ssh_honeypot.connection_semaphore,
        "release",
        lambda: None
    )

    monkeypatch.setattr(
        ssh_honeypot.funnel_logger,
        "propagate",
        True
    )

    caplog.set_level(logging.INFO)

    ssh_honeypot.client_handle(
        FakeClient(),
        ("192.0.2.10", 54321),
        None,
        None,
        object()
    )

    logs = caplog.text

    assert "SSH client identified" in logs
    assert "SSH-2.0-TestClient" in logs
    assert "192.0.2.10" in logs