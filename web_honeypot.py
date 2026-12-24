#libraries
import logging
from log_config import get_logger, log_event
from flask import Flask, render_template, request, redirect, g
from werkzeug.exceptions import HTTPException
import json
import time
import uuid

#HTTP logger
funnel_logger = get_logger(
    "HTTPLogger",
    "http_audits.jsonl"
)

#HTTP error logger
http_error_logger = get_logger(
    "HTTPErrorLogger",
    "http_errors.jsonl",
    level=logging.WARNING
)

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

        log_event(
            funnel_logger,
            logging.INFO,
            "http_request_received",
            request_id=g.request_id,
            source_ip=request.remote_addr,
            method=request.method,
            path=request.path,
            query_params=query_text,
            query_truncated=query_truncated,
            form_data=form_text,
            form_truncated=form_truncated,
            json_data=json_text,
            json_truncated=json_truncated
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
        content_type = response.content_type or 'Unknown'
        content_length = response.content_length
        if content_length is None:
            content_length = response.calculate_content_length()

        #limit metadata field len
        user_agent = user_agent[:512].replace('\n','').replace('\r','')
        referer = referer[:512].replace('\n','').replace('\r','')

        log_event(
            funnel_logger,
            logging.INFO,
            "http_response_sent",
            request_id=getattr(g, 'request_id', 'Unknown'),
            source_ip=request.remote_addr,
            method=request.method,
            path=request.path,
            status_code=response.status_code,
            user_agent=user_agent,
            referer=referer,
            content_type=content_type,
            content_length=content_length,
            duration_ms=round(duration, 2)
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

        log_event(
            funnel_logger,
            logging.INFO,
            "http_login_attempt",
            request_id = g.request_id,
            source_ip=ip_address,
            username=username[:256],
            password=password[:256],
            username_truncated=len(username)>256,
            password_truncated=len(password)>256,
            result="success" if authenticated else "failed"
        )

        if authenticated:
            return redirect("https://pointerpointer.com/")

        return render_template('wp-admin.html', login_failed=True)

    @app.errorhandler(Exception)
    def handle_http_error(error):
        if isinstance(error, HTTPException):
            return error
        
        log_event(
            http_error_logger,
            logging.ERROR,
            "http_application_error",
            request_id=getattr(g, "request_id", "Unknown"),
            source_ip=request.remote_addr,
            method=request.method,
            path=request.path,
            error_type=type(error).__name__,
            error_message=str(error),
            exc_info=True
        )
        return "Internal Server Error", 500

    @app.errorhandler(413)
    def handle_large_request(error):
        ip_address = request.remote_addr
        content_length = request.content_length

        log_event(
            http_error_logger,
            logging.WARNING,
            "http_request_rejected",
            request_id=getattr(g, "request_id", "Unknown"),
            source_ip=ip_address,
            method=request.method,
            path=request.path,
            content_length=content_length,
            reason="request_too_large"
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