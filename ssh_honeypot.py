#libraries
import logging
from logging.handlers import RotatingFileHandler
import socket
import paramiko
import threading
from pathlib import Path
import os
import uuid

#constants
logging_format = logging.Formatter(
    '%(asctime)s | %(levelname)s | %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
SSH_BANNER = "SSH-2.0-Cyphny_1.0"
MAX_CONNECTIONS = 50
connection_semaphore = threading.BoundedSemaphore(MAX_CONNECTIONS)
MAX_COMMAND_LENGTH = 1024
IDLE_TIMEOUT = 300

BASE_DIR = Path(__file__).resolve().parent

os.umask(0o077)

KEY_PATH = BASE_DIR/"server.key"

#loggers & logging files
LOG_DIR = BASE_DIR/"logs"
LOG_DIR.mkdir(mode=0o700, exist_ok=True)
LOG_DIR.chmod(0o700)

funnel_logger = logging.getLogger('FunnelLogger')
funnel_logger.setLevel(logging.INFO)
funnel_logger.propagate = False

if not funnel_logger.handlers:
    funnel_handler = RotatingFileHandler(
        LOG_DIR/"audits.log",
        maxBytes=1_000_000,
        backupCount=5,
        encoding="utf-8"
    )
    funnel_handler.setFormatter(logging_format)
    Path(funnel_handler.baseFilename).chmod(0o600)
    funnel_logger.addHandler(funnel_handler)

cmd_logger = logging.getLogger('CommandLogger')
cmd_logger.setLevel(logging.INFO)
cmd_logger.propagate = False

if not cmd_logger.handlers:
    cmd_handler = RotatingFileHandler(
        LOG_DIR/"cmd_audits.log",
        maxBytes=1_000_000,
        backupCount=5,
        encoding="utf-8"
    )
    cmd_handler.setFormatter(logging_format)
    Path(cmd_handler.baseFilename).chmod(0o600)
    cmd_logger.addHandler(cmd_handler)

#paramiko logger
paramiko_logger = logging.getLogger("paramiko")
paramiko_logger.setLevel(logging.WARNING)
paramiko_logger.propagate = False

if not paramiko_logger.handlers:
    paramiko_handler = RotatingFileHandler(
        LOG_DIR/"ssh_errors.log",
        maxBytes=1_000_000,
        backupCount=5,
        encoding="utf-8"
    )
    paramiko_handler.setFormatter(logging_format)
    Path(paramiko_handler.baseFilename).chmod(0o600)
    paramiko_logger.addHandler(paramiko_handler)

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
            funnel_logger.info(
                f"Idle connection timed out | "
                f"Session ID: {session_id} | "
                f"IP: {client_ip}"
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

                cmd_logger.info(
                    f"Session ID: {session_id} | "
                    f"Sequence: {sequence} | "
                    f"Command: {current_command.decode(errors='replace')!r} | "
                    f"Source IP: {client_ip} | "
                    f"Execution type: interactive"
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

        funnel_logger.info(
            f"Authentication attempt | "
            f"Session ID: {self.session_id} | "
            f"IP: {self.client_ip} | "
            f"Username: {logged_username!r} | "
            f"Username truncated: {len(username) > 256} | "
            f"Password: {logged_password!r} | "
            f"Password truncated: {len(password) > 256} | "
            f"Result: {'SUCCESS' if authenticated else 'FAILED'}"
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

            cmd_logger.warning(
                f"Session ID: {self.session_id} | "
                f"Sequence: {sequence} | "
                f"Rejected oversized direct command | "
                f"Length: {len(command)} bytes | "
                f"Source IP: {self.client_ip}"
            )

            self.event.set()
            return True

        self.exec_command = command.decode(errors="replace")
        sequence = self.next_command_sequence()

        cmd_logger.info(
            f"Session ID: {self.session_id} | "
            f"Sequence: {sequence} | "
            f"Command: {self.exec_command!r} | "
            f"Source IP: {self.client_ip} | "
            f"Execution type: direct"
        )

        self.event.set()
        return True

#client handle
def client_handle(client, addr, username, password, host_key):
    client_ip = addr[0]
    session_id = str(uuid.uuid4())
    print(f"[+] SSH connection from {client_ip}")
    funnel_logger.info(
        f"SSH connection established | "
        f"Session ID: {session_id} | "
        f"IP: {client_ip}"
    )

    transport = None
    channel = None

    try:
        client.settimeout(30)
        transport = paramiko.Transport(client)
        transport.local_version = SSH_BANNER
        server = Server(client_ip=client_ip, input_username=username, input_password=password, session_id=session_id)

        transport.add_server_key(host_key)
        transport.start_server(server=server)

        channel = transport.accept(100)

        #capture SSH client identification
        client_banner = transport.remote_version or "Unknown"

        funnel_logger.info(
            f"SSH client identified | "
            f"Session ID: {session_id} | "
            f"IP: {client_ip} | "
            f"Client banner: {client_banner!r}"
        )

        if channel is None:
            funnel_logger.info(
                f"No channel opened | "
                f"Session ID: {session_id} | "
                f"IP: {client_ip}"
            )
            return

        if not server.event.wait(10):
            funnel_logger.info(
                f"No shell or exec request received | "
                f"Session ID: {session_id} | "
                f"IP: {client_ip}"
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
        funnel_logger.info(
            f"SSH error | Session ID: {session_id} | "
            f"SSH connection ended for {client_ip}: {error!r}"
        )

    except Exception:
        funnel_logger.exception(
            f"SSH error | Session ID: {session_id} | "
            f"Unexpected error while handling {client_ip}"
        )

    finally:
        funnel_logger.info(
            f"SSH connection closed | "
            f"Session ID: {session_id} | "
            f"IP: {client_ip}"
        )

        if channel is not None:
            channel.close()
        if transport is not None:
            transport.close()
        client.close()
        connection_semaphore.release()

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

            #check available connection slots
            if not connection_semaphore.acquire(blocking=False):
                funnel_logger.warning(f"Connection limit reached. Rejected {addr[0]}")
                client.close()
                continue

            ssh_honeypot_thread = threading.Thread(
                target=client_handle,
                args=(client, addr, username, password, host_key),
                daemon=True
            )

            try:
                ssh_honeypot_thread.start()
            except Exception:
                connection_semaphore.release()
                client.close()
                raise

    finally:
        socks.close()