# Cyphoney-Pot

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

### 4. View Available Arguments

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

Monitor the log files using:

```bash
tail -f logs/audits.log
tail -f logs/cmd_audits.log
tail -f logs/ssh_errors.log
tail -f logs/http_audits.log
tail -f logs/http_errors.log
```

## Running Tests

Execute the test suite using:

```bash
python -m pytest -v
```

## Stopping the Honeypot

Press `Ctrl + C` in the terminal running the honeypot.

## Clearing Logs

Stop the honeypot first, then execute:

```bash
rm -f logs/*.log
```

Log files are recreated when logging starts again.