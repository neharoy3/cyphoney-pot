#libraries
import logging
from logging.handlers import RotatingFileHandler
import socket
import paramiko
import threading
import os

#consonants
logging_format = logging.Formatter('%(message)s')
SSH_BANNER = "SSH-2.0-Cypher_1.0"
host_key = paramiko.RSAKey(filename='server.key')

#loggers & logging files
LOG_DIR = "logs"
os.makedirs(LOG_DIR, exist_ok=True)

funnel_logger = logging.getLogger('FunnelLogger')
funnel_logger.setLevel(logging.INFO)
funnel_handler = RotatingFileHandler(
    os.path.join(LOG_DIR, "audits.log"),
    maxBytes=1_000_000,
    backupCount=5,
    encoding="utf-8"
)
funnel_handler.setFormatter(logging_format)
funnel_logger.addHandler(funnel_handler)

creds_logger = logging.getLogger('CredsLogger')
creds_logger.setLevel(logging.INFO)
creds_handler = RotatingFileHandler(
    os.path.join(LOG_DIR, "cmd_audits.log"),
    maxBytes=1_000_000,
    backupCount=5,
    encoding="utf-8"
)
creds_handler.setFormatter(logging_format)
creds_logger.addHandler(creds_handler)

#emulated shell
def emulated_shell(channel, client_ip):
    channel.send(b'corporate-jumpbox2$ ')
    command = b""
    while True:
        char = channel.recv(1)
        if not char:
            channel.close()
        command+= char

        if char==b'\r':
            if command.strip() == b'exit':
                response = b'\r\nGoodbye!\r\n'
                channel.send(response)
                channel.close()
                break

            elif command.strip() == b'pwd':
                response = b'\r\n/usr/local\r\n'

            elif command.strip() == b'whoami':
                response = b'\r\ncorpuser1\r\n'

            elif command.strip() == b'ls':
                response = b'\r\njumpbox1.conf\r\n'

            elif command.strip() == b'cat jumpbox1.conf':
                response = b'\r\nGo to deeboodah.com\r\n'

            else:
                response = b'\r\n' + command.strip() + b'\r\n'

            funnel_logger.info(
                f"Command '{command.strip().decode(errors='replace')}' executed by {client_ip}"
            )

            channel.send(response)
            channel.send(b'corporate-jumpbox2$ ')
            command = b''



#SSH server + sockets
class Server(paramiko.ServerInterface):

    def __init__(self, client_ip, input_username=None, input_password=None):
        self.event = threading.Event()
        self.client_ip = client_ip
        self.input_username = input_username
        self.input_password = input_password

    def check_channel_request(self, kind, chanid)-> int:
        if(kind=='session'):
            return paramiko.OPEN_SUCCEEDED

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        funnel_logger.info(f"Client {self.client_ip} attempted connection with "+f"username: {username}," +f"password: {password}")
        creds_logger.info(f"{self.client_ip}, {username}, {password}")

        if self.input_username is not None and self.input_password is not None:
            if username== self.input_username and password== self.input_password:
                return paramiko.AUTH_SUCCESSFUL
            else:
                return paramiko.AUTH_FAILED
        else:
            return paramiko.AUTH_SUCCESSFUL

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_exec_request(self, channel, command):
        command = str(command)
        return True

def client_handle(client, addr, username, password):
    client_ip = addr[0]
    print(f"{client_ip} has connected to the server.")

    try:
        transport = paramiko.Transport(client)
        transport.local_version = SSH_BANNER
        server = Server(client_ip=client_ip, input_username=username, input_password=password)

        transport.add_server_key(host_key)
        transport.start_server(server=server)

        channel = transport.accept(100)
        if channel is None:
            print("No channel was opened.")

        standard_banner = "Welcome to Ubuntu 22.04 LTS (Cypher Cat)!\r\n\r\n"
        channel.send(standard_banner)
        emulated_shell(channel, client_ip=client_ip)

    except Exception as error:
        print(error)
        print("!!! Error !!!")

    finally:
        try:
            transport.close()
        except Exception as error:
            print(error)
            print('!!! Error !!!')
        client.close()

#provision SSH-based honeypot
def honeypot(address, port, username, password):
    socks = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    socks.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    socks.bind((address, port))

    socks.listen(100)
    print(f"SSH server is listening on port {port}.")

    while True:
        try:
            client, addr = socks.accept()
            ssh_honeypot_thread = threading.Thread(target=client_handle, args=(client, addr, username, password))
            ssh_honeypot_thread.start()  
        except Exception as error:
            print(error)

honeypot("127.0.0.1", 2223, username=None, password=None)