import argparse
from ssh_honeypot import honeypot
from web_honeypot import run_web_honeypot


def main():
    parser = argparse.ArgumentParser(
        description="Cyphny - SSH and HTTP Honeypot"
    )

    parser.add_argument(
        "-a", "--address",
        type=str,
        default="127.0.0.1",
        help="Address to bind the honeypot to"
    )

    parser.add_argument(
        "-p", "--port",
        type=int,
        help="Port for the selected honeypot"
    )

    parser.add_argument("-u", "--username", type=str)
    parser.add_argument("-pw", "--password", type=str)

    honeypot_type = parser.add_mutually_exclusive_group(required=True)
    honeypot_type.add_argument("-s", "--ssh", action="store_true")
    honeypot_type.add_argument("-w", "--http", action="store_true")

    args = parser.parse_args()

    try:
        if args.ssh:
            port = args.port if args.port is not None else 2223
            print("[-] Starting Cyphny SSH Honeypot...")
            honeypot(
                args.address,
                port,
                args.username,
                args.password
            )

        elif args.http:
            port = args.port if args.port is not None else 5000
            username = args.username or "admin"
            password = args.password or "password"

            print("[-] Starting Cyphny HTTP Honeypot...")
            run_web_honeypot(port, username, password, args.address)

    except KeyboardInterrupt:
        print("\n[!] Shutting down Cyphny.")

    except OSError as error:
        print(f"[!] Network error: {error}")


if __name__ == "__main__":
    main()
