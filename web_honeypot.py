#libraries
import logging
from logging.handlers import RotatingFileHandler
from flask import Flask, render_template, request, redirect
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR/"logs"
LOG_DIR.mkdir(exist_ok=True)

#logging format
logging_format = logging.Formatter('%(asctime)s %(message)s')

#HTTP logger
funnel_logger = logging.getLogger('HTTPLogger')
funnel_logger.setLevel(logging.INFO)

if not funnel_logger.handlers:
    funnel_handler = RotatingFileHandler(
        LOG_DIR/"http_audits.log",
        maxBytes=1_000_000,
        backupCount=5,
        encoding="utf-8"
    )
    funnel_handler.setFormatter(logging_format)
    funnel_logger.addHandler(funnel_handler)

VALID_CREDENTIALS = {
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "123456"),
    ("root", "toor"),
    ("administrator", "admin123"),
    ("wordpress", "wordpress"),
    ("wpadmin", "password123"),
    ("editor", "editor123"),
    ("developer", "dev123"),
    ("test", "test")
}

#baseline honeypot
def web_honeypot(input_username=None, input_password=None):
    app = Flask(__name__)
    valid_credentials = VALID_CREDENTIALS.copy()

    if input_username is not None and input_password is not None:
        valid_credentials.add((input_username, input_password))
    elif input_username is not None or input_password is not None:
        raise ValueError("Username and password must be provided together.")

    @app.route('/')
    def index():
        return render_template('wp-admin.html')

    @app.route('/wp-admin-login', methods=['POST'])
    def login():
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        ip_address = request.remote_addr

        authenticated = (username, password) in valid_credentials

        funnel_logger.info(
            f"Login attempt from {ip_address} | "
            f"Username: {username!r} | "
            f"Password: {password!r} | "
            f"Successful: {authenticated}"
        )

        if authenticated:
            return redirect("https://pointerpointer.com/")

        return "Invalid username or password. Please try again!", 401

    return app
    

def run_web_honeypot(
    port=5000,
    input_username="admin",
    input_password="password",
    host="127.0.0.1"):
    app = web_honeypot(input_username, input_password)
    app.run(debug=False, port=port, host=host)