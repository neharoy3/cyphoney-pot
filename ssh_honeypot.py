#libraries
import logging
from log_config import get_logger, log_event
import socket
import paramiko
import threading
from pathlib import Path
import os
import uuid

#constants
SSH_BANNER = "SSH-2.0-Cyphny_1.0"
MAX_CONNECTIONS = 50
PER_IP_SOFT_LIMIT = 10
PER_IP_HARD_LIMIT = 20
connection_semaphore = threading.BoundedSemaphore(MAX_CONNECTIONS)

#tracks currently active connections from each IP
active_connections = {}
connection_lock = threading.Lock()

MAX_COMMAND_LENGTH = 1024
IDLE_TIMEOUT = 300

BASE_DIR = Path(__file__).resolve().parent

os.umask(0o077)

KEY_PATH = BASE_DIR/"server.key"

#SSH loggers
funnel_logger = get_logger(
    "FunnelLogger",
    "audits.jsonl"
)

cmd_logger = get_logger(
    "CommandLogger",
    "cmd_audits.jsonl"

)

paramiko_logger = get_logger(
    "paramiko",
    "ssh_errors.jsonl",
    level = logging.WARNING
)

#connection management funcs
def acquire_connection_slot(client_ip):
    """
    Reserve a global and per-IP connection slot.

    Returns:
        (accepted, reason, active_count)
    """
    with connection_lock:
        current_count = active_connections.get(client_ip, 0)

        if current_count>=PER_IP_HARD_LIMIT:
            return False, "per_ip_limit_reached", current_count

        if not connection_semaphore.acquire(blocking=False):
            return False, "global_limit_reached", current_count

        active_connections[client_ip] = current_count+1
        new_count = current_count+1

        return True, None, new_count


def release_connection_slot(client_ip):
    """Release the global slot and update per-IP tracking."""
    with connection_lock:
        current_count = active_connections.get(client_ip, 0)

        if current_count<=1:
            active_connections.pop(client_ip, None)
        else:
            active_connections[client_ip] = current_count-1

        connection_semaphore.release()

#command handler
def handle_command(command):
    responses = {
        "pwd": "/usr/local",
        "whoami": "svc-deploy",
        "ls": "gateway.conf",
        "cat gateway.conf": "Go to https://pointerpointer.com/"
    }

    return responses.get(command)

#emulated shell
def emulated_shell(channel, server):
    client_ip = server.client_ip
    session_id = server.session_id

    channel.settimeout(IDLE_TIMEOUT)
    channel.send(b'corp-gateway$ ')
    command = b""
    previous_cr = False
    discard_input = False

    while True:
        try:
            char = channel.recv(1)
        except socket.timeout:
            log_event(
            funnel_logger,
            logging.WARNING,
            "ssh_session_timeout",
            session_id=session_id,
            ip=client_ip,
            reason="idle_timeout"
        )
            channel.send(b"\r\nSession timed out due to inactivity.\r\n")
            channel.close()
            return
        
        if not char:
            channel.close()
            return

        #handle ctrl+c
        if char==b'\x03':
            discard_input = False
            command = b""
            channel.send(b'^C\r\ncorp-gateway$ ')
            previous_cr = False
            continue

        #handle enter (CR or LF)
        if char in (b'\r', b'\n'):
            if discard_input:
                discard_input = False
                command = b""
                previous_cr = (char == b'\r')
                channel.send(b'\r\ncorp-gateway$ ')
                continue

            if char == b'\n' and previous_cr:
                previous_cr = False
                continue

            previous_cr = (char == b'\r')
            current_command = command.strip()

            if current_command:
                sequence = server.next_command_sequence()

                log_event(
                    cmd_logger,
                    logging.INFO,
                    "ssh_command",
                    session_id=session_id,
                    sequence=sequence,
                    command=current_command.decode(errors="replace"),
                    source_ip=client_ip,
                    execution_type="interactive"
                )

            if current_command == b"exit":
                channel.send(b"\r\nGoodbye!\r\n")
                channel.close()
                return

            command_text = current_command.decode(errors="replace")
            response = handle_command(command_text)

            if response is None:
                response = command_text

            response = response.encode()

            channel.send(b"\r\n" + response + b"\r\n")
            channel.send(b'corp-gateway$ ')
            command = b""
            continue

        previous_cr = False

        #handle backspace and delete
        if char in (b'\x08', b'\x7f'):
            if command:
                command = command[:-1]
                channel.send(b'\b \b')
            continue

        #echo printable chars
        if char>= b' ' and char<= b'~':
            if discard_input:
                continue
            if len(command)<MAX_COMMAND_LENGTH:
                command+= char
                channel.send(char)
            else:
                sequence = server.next_command_sequence()
                log_event(
                    cmd_logger,
                    logging.WARNING,
                    "ssh_command_rejected",
                    session_id=session_id,
                    sequence=sequence,
                    reason="command_too_long",
                    command_length=len(command) + 1,
                    source_ip=client_ip,
                    execution_type="interactive"
                )
                channel.send(b'\r\nInput too long. Command discarded.\r\n')
                command = b""
                discard_input = True


#SSH server + sockets
class Server(paramiko.ServerInterface):

    def __init__(self, client_ip, input_username=None, input_password=None, session_id=None):
        if(input_username is None)!=(input_password is None):
            raise ValueError("Username and password must be provided together")
        
        self.event = threading.Event()
        self.client_ip = client_ip
        self.session_id = session_id
        self.input_username = input_username
        self.input_password = input_password
        self.exec_command = None
        self.exec_rejected = False
        self.command_sequence = 0

    def next_command_sequence(self):
        self.command_sequence+=1
        return self.command_sequence

    def check_channel_request(self, kind, chanid):
        if(kind=='session'):
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):

        authenticated = (
            self.input_username is None
            or (
                username == self.input_username
                and password == self.input_password
            )
        )

        logged_username = username[:256]
        logged_password = password[:256]

        log_event(
            funnel_logger,
            logging.INFO,
            "ssh_authentication_attempt",
            session_id=self.session_id,
            ip=self.client_ip,
            username=logged_username,
            username_truncated=len(username)>256,
            password=logged_password,
            password_truncated=len(password)>256,
            result="SUCCESS" if authenticated else "FAILED"
        )

        return (
            paramiko.AUTH_SUCCESSFUL
            if authenticated
            else paramiko.AUTH_FAILED
        )

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_exec_request(self, channel, command):
        if len(command)>MAX_COMMAND_LENGTH:
            self.exec_rejected = True
            sequence = self.next_command_sequence()

            log_event(
                cmd_logger,
                logging.WARNING,
                "ssh_command_rejected",
                session_id=self.session_id,
                sequence=sequence,
                reason="command_too_long",
                command_length=len(command),
                source_ip=self.client_ip,
                execution_type="direct"
            )

            self.event.set()
            return True

        self.exec_command = command.decode(errors="replace")
        sequence = self.next_command_sequence()

        log_event(
            cmd_logger,
            logging.INFO,
            "ssh_command",
            session_id=self.session_id,
            sequence=sequence,
            command=self.exec_command,
            source_ip=self.client_ip,
            execution_type="direct"
        )

        self.event.set()
        return True

#client handle
def client_handle(client, addr, username, password, host_key):
    client_ip = addr[0]
    session_id = str(uuid.uuid4())
    print(f"[+] SSH connection from {client_ip}")

    transport = None
    channel = None

    try:
        log_event(
            funnel_logger,
            logging.INFO,
            "ssh_connection_established",
            session_id=session_id,
            ip=client_ip
        )

        client.settimeout(30)
        transport = paramiko.Transport(client)
        transport.local_version = SSH_BANNER
        server = Server(client_ip=client_ip, input_username=username, input_password=password, session_id=session_id)

        transport.add_server_key(host_key)
        transport.start_server(server=server)

        channel = transport.accept(100)

        #capture SSH client identification
        client_banner = transport.remote_version or "Unknown"

        log_event(
            funnel_logger,
            logging.INFO,
            "ssh_client_identified",
            session_id=session_id,
            ip=client_ip,
            client_banner=client_banner
        )

        if channel is None:
            log_event(
                funnel_logger,
                logging.WARNING,
                "ssh_channel_not_opened",
                session_id=session_id,
                ip=client_ip
            )
            return

        if not server.event.wait(10):
            log_event(
                funnel_logger,
                logging.WARNING,
                "ssh_no_shell_or_exec_request",
                session_id=session_id,
                ip=client_ip
            )
            return

        if server.exec_rejected:
            channel.send(b"Input too long. Command discarded.\r\n")
            return

        if server.exec_command is not None:
            command = server.exec_command.strip()

            response = handle_command(command)

            if response is None:
                response = f"Command not found: {command}"

            channel.send((response + "\r\n").encode())
            channel.close()

        else:
            standard_banner = (b"Welcome to Ubuntu 22.04 LTS (Cypher Cat)!\r\n\r\n")
            channel.send(standard_banner)
            emulated_shell(channel, server)

    except (paramiko.SSHException, OSError) as error:
        log_event(
            funnel_logger,
            logging.ERROR,
            "ssh_error",
            session_id=session_id,
            ip=client_ip,
            error_type=type(error).__name__,
            error=str(error)
        )

    except Exception as error:
        log_event(
            funnel_logger,
            logging.ERROR,
            "ssh_unexpected_error",
            session_id=session_id,
            ip=client_ip,
            error_type=type(error).__name__,
            error=str(error)
        )

    finally:
        try:
            log_event(
                funnel_logger,
                logging.INFO,
                "ssh_connection_closed",
                session_id=session_id,
                ip=client_ip
            )
        finally:
            try:
                if channel is not None:
                    channel.close()
            finally:
                try:
                    if transport is not None:
                        transport.close()
                finally:
                    try:
                        client.close()
                    finally:
                        release_connection_slot(client_ip)

#SSH-based honeypot
def honeypot(address, port, username=None, password=None):
    if not KEY_PATH.exists():
        raise FileNotFoundError(
            f"SSH host key not found: {KEY_PATH}"
        )

    if KEY_PATH.stat().st_mode & 0o077:
        raise PermissionError(
            f"SSH host key permissions are too open. Run: chmod 600 {KEY_PATH}"
        )

    host_key = paramiko.RSAKey.from_private_key_file(str(KEY_PATH))

    socks = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    socks.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        socks.bind((address, port))
        socks.listen(100)

        print(f"SSH server is listening on {address}:{port}.")

        while True:
            client, addr = socks.accept()

            #check global and per-ip connection limits
            accepted, reason, active_count = acquire_connection_slot(addr[0])

            if not accepted:
                log_event(
                    funnel_logger,
                    logging.WARNING,
                    "ssh_connection_rejected",
                    ip=addr[0],
                    reason=reason,
                    active_connections=active_count,
                    per_ip_limit=PER_IP_HARD_LIMIT,
                    global_limit=MAX_CONNECTIONS
                )

                client.close()
                continue

            try:
                if active_count == PER_IP_SOFT_LIMIT+1:
                        log_event(
                            funnel_logger,
                            logging.WARNING,
                            "ssh_connection_threshold_exceeded",
                            ip=addr[0],
                            active_connections=active_count,
                            threshold=PER_IP_SOFT_LIMIT
                        )

                ssh_honeypot_thread = threading.Thread(
                    target=client_handle,
                    args=(client, addr, username, password, host_key),
                    daemon=True
                )
                ssh_honeypot_thread.start()
            except Exception:
                release_connection_slot(addr[0])
                try:
                    client.close()
                except Exception:
                    # Preserve the thread-start/logging exception.
                    pass
                raise

    finally:
        socks.close()