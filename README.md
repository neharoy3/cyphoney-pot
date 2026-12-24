# cyphoney-pot

A Python-based SSH and HTTP honeypot designed to simulate vulnerable services, capture attacker interactions, and record activity through structured logs.

## Features

### SSH Honeypot
- Paramiko-based SSH service.
- Emulated interactive shell with simulated command responses.
- Captures SSH authentication attempts and executed commands.
- Global connection limit of 50 concurrent connections.
- Per-IP connection limits with soft-threshold warnings and hard-limit rejection.
- Connection lifecycle and error logging.

### HTTP Honeypot
- Flask-based HTTP service.
- WordPress-style login page and common WordPress endpoints.
- Captures HTTP requests, submitted login credentials, and response metadata.
- Records application errors and rejected requests.

### Logging and Security
- Structured JSONL logging.
- UTC timestamps and consistent event names.
- Protection against event data overriding reserved log fields.
- Log rotation at 10 MB with 10 backup files.
- Restricted log directory and file permissions.

## Getting Started

### 1. Clone the Repository

```bash
git clone <repository-url>
cd cyphoney-pot
```

### 2. Create a Virtual Environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Generate the SSH Host Key

The SSH honeypot requires a private host key named `server.key` in the project root.

```bash
ssh-keygen -t rsa -b 3072 -N "" -f server.key
chmod 600 server.key
```

The private key is ignored by Git and must not be committed.

### 5. View Available Arguments

```bash
python cyphoney.py --help
```

## Command-Line Arguments

| Argument | Description |
|---|---|
| `-a`, `--address` | Address to bind to (default: `127.0.0.1`) |
| `-p`, `--port` | Port for the selected honeypot |
| `-u`, `--username` | Username to accept |
| `-pw`, `--password` | Password to accept |
| `-s`, `--ssh` | Start the SSH honeypot |
| `-w`, `--http` | Start the HTTP honeypot |

**Note:** Exactly one honeypot type (`-s` or `-w`) must be selected. Username and password must either both be provided or both omitted.

## Running the Honeypots

### SSH Honeypot

Start with default settings (port `2223`):

```bash
python cyphoney.py -s
```

Start with custom credentials:

```bash
python cyphoney.py -s -u admin -pw secret123
```

Start on a custom port:

```bash
python cyphoney.py -s -p 2224
```

Bind to all network interfaces:

```bash
python cyphoney.py -s -a 0.0.0.0 -p 2223
```

### HTTP Honeypot

Start with default settings (port `5000`, username `admin`, password `password`):

```bash
python cyphoney.py -w
```

Start with custom credentials:

```bash
python cyphoney.py -w -u admin -pw secret123
```

Start on a custom port:

```bash
python cyphoney.py -w -p 8080
```

Bind to all network interfaces:

```bash
python cyphoney.py -w -a 0.0.0.0 -p 5000
```

## Connecting to the Honeypots

### SSH

Connect using:

```bash
ssh -p 2223 attacker@127.0.0.1
```

Try the simulated commands:

```bash
whoami
pwd
ls
cat gateway.conf
exit
```

### HTTP

Open the following URL in your browser:

```text
http://127.0.0.1:5000
```

WordPress-style login page:

```text
http://127.0.0.1:5000/wp-admin
```

Test using cURL:

```bash
curl -i http://127.0.0.1:5000/
curl -i http://127.0.0.1:5000/wp-admin
curl -i http://127.0.0.1:5000/robots.txt
```

Submit login credentials:

```bash
curl -i -X POST http://127.0.0.1:5000/wp-login.php \
  -d "log=admin&pwd=password"
```

## Monitoring Logs

Cyphoney-Pot stores activity in JSON Lines (`.jsonl`) files under the `logs/` directory.

| Log file | Description |
|---|---|
| `audits.jsonl` | SSH connection and session events |
| `cmd_audits.jsonl` | SSH commands submitted by clients |
| `ssh_errors.jsonl` | SSH and Paramiko warnings/errors |
| `http_audits.jsonl` | HTTP requests, responses, and login attempts |
| `http_errors.jsonl` | HTTP application errors |

Monitor logs in real time:

```bash
tail -f logs/audits.jsonl
tail -f logs/cmd_audits.jsonl
tail -f logs/ssh_errors.jsonl
tail -f logs/http_audits.jsonl
tail -f logs/http_errors.jsonl
```

Each JSONL line represents an individual structured log event, making the files suitable for filtering and further analysis.

Log rotation is configured for a maximum size of 10 MB per file, retaining 10 backups.

## Stopping the Honeypot

Press `Ctrl + C` in the terminal running the honeypot.

## Clearing Logs

Stop the honeypot first, then execute:

```bash
rm -f logs/*.jsonl
```

Log files are recreated when logging starts again.

## Security Considerations

- Run the honeypot only on systems and networks you are authorized to use.
- Binding to `0.0.0.0` makes the service reachable through available network interfaces. Do not expose it casually.
- Run the honeypot in an isolated environment, preferably a dedicated VM.
- Do not run it with unnecessary privileges.
- Logs may contain submitted passwords, usernames, IP addresses, and other attacker-provided data. Restrict access and establish a retention policy.
- Never reuse credentials captured by the honeypot.
- Never execute attacker-submitted commands or treat captured input as trusted data.