#libraries
import logging
from logging.handlers import RotatingFileHandler
from flask import Flask, render_template, request, redirect, g
from pathlib import Path
from werkzeug.exceptions import HTTPException
import os
import json
import time
import uuid

BASE_DIR = Path(__file__).resolve().parent
os.umask(0o077)
LOG_DIR = BASE_DIR/"logs"
LOG_DIR.mkdir(mode=0o700, exist_ok=True)
LOG_DIR.chmod(0o700) #accessible only to the owner

#logging format
logging_format = logging.Formatter(
    '%(asctime)s | %(levelname)s | %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)

#HTTP logger
funnel_logger = logging.getLogger('HTTPLogger')
funnel_logger.setLevel(logging.INFO)
funnel_logger.propagate = False

if not funnel_logger.handlers:
    funnel_handler = RotatingFileHandler(
        LOG_DIR/"http_audits.log",
        maxBytes=1_000_000,
        backupCount=5,
        encoding="utf-8"
    )
    funnel_handler.setFormatter(logging_format)
    Path(funnel_handler.baseFilename).chmod(0o600)
    funnel_logger.addHandler(funnel_handler)

#HTTP error logger
http_error_logger = logging.getLogger('HTTPErrorLogger')
http_error_logger.setLevel(logging.WARNING)
http_error_logger.propagate = False

if not http_error_logger.handlers:
    error_handler = RotatingFileHandler(
        LOG_DIR/"http_errors.log",
        maxBytes=1_000_000,
        backupCount=5,
        encoding="utf-8"
    )
    error_handler.setFormatter(logging_format)
    Path(error_handler.baseFilename).chmod(0o600)
    http_error_logger.addHandler(error_handler)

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
    app.config['MAX_CONTENT_LENGTH'] = 1*1024*1024  #1 MB
    valid_credentials = VALID_CREDENTIALS.copy()

    if input_username is not None and input_password is not None:
        valid_credentials.add((input_username, input_password))
    elif input_username is not None or input_password is not None:
        raise ValueError("Username and password must be provided together.")

    #log every incoming HTTP request and capture its parameters
    @app.before_request
    def log_http_request():
        g.request_id = str(uuid.uuid4())
        g.request_start_time = time.perf_counter()

        query_params = request.args.to_dict(flat=False)
        form_data = request.form.to_dict(flat=False)

        json_data = (
            request.get_json(silent=True)
            if request.is_json
            else None
        )

        query_text = json.dumps(query_params, ensure_ascii=True)
        form_text = json.dumps(form_data, ensure_ascii=True)
        json_text = json.dumps(json_data, ensure_ascii=True, default=str)

        #limit logged payload size
        query_truncated = len(query_text) > 4096
        form_truncated = len(form_text) > 4096
        json_truncated = len(json_text) > 4096

        query_text = query_text[:4096]
        form_text = form_text[:4096]
        json_text = json_text[:4096]

        funnel_logger.info(
            f"HTTP request received | "
            f"Request ID: {g.request_id} | "
            f"IP: {request.remote_addr} | "
            f"Method: {request.method} | "
            f"Path: {request.path} | "
            f"Query params: {query_text!r} | "
            f"Query truncated: {query_truncated} | "
            f"Form data: {form_text!r} | "
            f"Form truncated: {form_truncated} | "
            f"JSON data: {json_text!r} | "
            f"JSON truncated: {json_truncated}"
        )

    @app.after_request
    def add_response_headers(response):
        response.headers["X-Powered-By"] = "PHP/8.2"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        if 300<= response.status_code< 400:
            response.headers["X-Redirect-By"] = "WordPress"

        #calc req processing time
        duration = (
            time.perf_counter()-g.request_start_time
        )*1000

        #capture client metadata
        user_agent = request.headers.get('User-Agent', 'Unknown')
        referer = request.headers.get('Referer', 'Unknown')
        content_type = request.content_type or 'Unknown'
        content_length = request.content_length or 0

        #limit metadata field len
        user_agent = user_agent[:512].replace('\n','').replace('\r','')
        referer = referer[:512].replace('\n','').replace('\r','')

        funnel_logger.info(
            f"HTTP response sent | "
            f"Request ID: {getattr(g, 'request_id', 'Unknown')} | "
            f"IP: {request.remote_addr} | "
            f"Method: {request.method} | "
            f"Path: {request.path} | "
            f"Status: {response.status_code} | "
            f"User-Agent: {user_agent!r} | "
            f"Referer: {referer!r} | "
            f"Content-Type: {content_type} | "
            f"Request Content-Length: {content_length} | "
            f"Duration: {duration:.2f} ms"
        )

        return response

    @app.route('/wp-admin/')
    @app.route('/wp-admin')
    def wp_admin():
        return redirect('/wp-login.php?redirect_to=/wp-admin/')

    @app.route('/favicon.ico')
    def favicon():
        return '', 204

    @app.route('/robots.txt')
    def robots():
        return "User-agent: *\nDisallow: /wp-admin/\n", 200, {
            "Content-Type": "text/plain; charset=utf-8"
        }

    @app.route('/')
    def index():
        return render_template('wp-admin.html')

    @app.route('/wp-login.php', methods=['GET', 'POST'])
    @app.route('/wp-admin-login', methods=['POST'])

    #login function
    def login():
        if request.method == 'GET':
            return render_template('wp-admin.html')
        
        username = request.form.get('log', '')
        password = request.form.get('pwd', '')
        ip_address = request.remote_addr

        authenticated = (username, password) in valid_credentials

        funnel_logger.info(
            f"Login attempt | "
            f"IP: {ip_address} | "
            f"Result: {'SUCCESS' if authenticated else 'FAILED'}"
        )

        if authenticated:
            return redirect("https://pointerpointer.com/")

        return render_template('wp-admin.html', login_failed=True)

    @app.errorhandler(Exception)
    def handle_http_error(error):
        if isinstance(error, HTTPException):
            return error
        
        http_error_logger.exception(f"HTTP application error")
        return "Internal Server Error", 500

    @app.errorhandler(413)
    def handle_large_request(error):
        ip_address = request.remote_addr
        content_length = request.content_length

        http_error_logger.warning(
            f"Request too large | "
            f"IP: {ip_address} | "
            f"Content-Length: {content_length}"
        )

        return "Request Entity Too Large", 413

    return app
    

def run_web_honeypot(
    port=5000,
    input_username="admin",
    input_password="password",
    host="127.0.0.1"):
    app = web_honeypot(input_username, input_password)
    app.run(debug=False, port=port, host=host)