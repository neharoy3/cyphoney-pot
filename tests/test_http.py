import pytest
import logging
import web_honeypot as web_module
from web_honeypot import web_honeypot

@pytest.fixture
def client():
    app = web_honeypot()
    app.config["TESTING"] = True

    with app.test_client() as client:
        yield client


@pytest.fixture
def capture_http_logs(caplog, monkeypatch):
    monkeypatch.setattr(
        web_module.funnel_logger,
        "propagate",
        True
    )

    caplog.set_level(logging.INFO)

    return caplog


# Existing route tests

def test_homepage_loads(client):
    response = client.get("/")

    assert response.status_code == 200


def test_wordpress_login_page_loads(client):
    response = client.get("/wp-login.php")

    assert response.status_code == 200


def test_wp_admin_redirects_to_login(client):
    response = client.get("/wp-admin/")

    assert response.status_code == 302
    assert response.headers["Location"] == (
        "/wp-login.php?redirect_to=/wp-admin/"
    )


def test_successful_login_redirects_externally(client):
    response = client.post(
        "/wp-login.php",
        data={"log": "admin", "pwd": "password"}
    )

    assert response.status_code == 302
    assert response.headers["Location"] == "https://pointerpointer.com/"


def test_failed_login_returns_login_page(client):
    response = client.post(
        "/wp-login.php",
        data={"log": "admin", "pwd": "wrong"}
    )

    assert response.status_code == 200


def test_custom_credentials_are_accepted():
    app = web_honeypot("custom", "secret")
    app.config["TESTING"] = True

    with app.test_client() as client:
        response = client.post(
            "/wp-login.php",
            data={"log": "custom", "pwd": "secret"}
        )

    assert response.status_code == 302
    assert response.headers["Location"] == "https://pointerpointer.com/"


def test_custom_credentials_require_both_values():
    with pytest.raises(ValueError):
        web_honeypot("custom", None)

    with pytest.raises(ValueError):
        web_honeypot(None, "secret")


def test_favicon_returns_no_content(client):
    response = client.get("/favicon.ico")

    assert response.status_code == 204


def test_robots_txt(client):
    response = client.get("/robots.txt")

    assert response.status_code == 200
    assert "Disallow: /wp-admin/" in response.get_data(as_text=True)


def test_response_security_headers(client):
    response = client.get("/")

    assert response.headers["X-Powered-By"] == "PHP/8.2"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert (
        response.headers["Referrer-Policy"]
        == "strict-origin-when-cross-origin"
    )


def test_oversized_request_returns_413(client):
    response = client.post(
        "/wp-login.php",
        data={"log": "a" * (1024 * 1024), "pwd": "password"}
    )

    assert response.status_code == 413


# Telemetry tests

def test_http_request_logs_request_metadata(
    client, capture_http_logs
):
    response = client.get(
        "/?probe=alpha",
        headers={"User-Agent": "TelemetryTest/1.0"}
    )

    assert response.status_code == 200

    logs = capture_http_logs.text

    assert "HTTP request received" in logs
    assert "IP: 127.0.0.1" in logs
    assert "Method: GET" in logs
    assert "Path: /" in logs
    assert "probe" in logs
    assert "alpha" in logs


def test_http_logs_form_payload(client, capture_http_logs):
    response = client.post(
        "/wp-login.php",
        data={
            "log": "attacker-user",
            "pwd": "attacker-password"
        }
    )

    assert response.status_code == 200

    logs = capture_http_logs.text

    assert "Form data:" in logs
    assert "attacker-user" in logs
    assert "attacker-password" in logs


def test_http_logs_json_payload(client, capture_http_logs):
    response = client.post(
        "/wp-login.php",
        json={
            "username": "json-attacker",
            "password": "json-password"
        }
    )

    assert response.status_code == 200

    logs = capture_http_logs.text

    assert "JSON data:" in logs
    assert "json-attacker" in logs
    assert "json-password" in logs


def test_http_logs_repeated_query_parameters(
    client, capture_http_logs
):
    response = client.get("/?tag=first&tag=second")

    assert response.status_code == 200

    logs = capture_http_logs.text

    assert "first" in logs
    assert "second" in logs


def test_http_response_logs_status_and_metadata(
    client, capture_http_logs
):
    response = client.get(
        "/",
        headers={
            "User-Agent": "TelemetryTest/1.0",
            "Referer": "https://example.com/"
        }
    )

    assert response.status_code == 200

    logs = capture_http_logs.text

    assert "HTTP response sent" in logs
    assert "Request ID:" in logs
    assert "Status: 200" in logs
    assert "User-Agent: 'TelemetryTest/1.0'" in logs
    assert "Referer: 'https://example.com/'" in logs
    assert "Duration:" in logs


def test_http_request_and_response_share_request_id(
    client, capture_http_logs
):
    client.get("/")

    request_ids = set()

    for record in capture_http_logs.records:
        message = record.message

        if "Request ID:" in message:
            request_id = message.split(
                "Request ID: ", 1
            )[1].split(" | ", 1)[0]

            request_ids.add(request_id)

    assert len(request_ids) == 1

    logs = capture_http_logs.text

    assert "HTTP request received" in logs
    assert "HTTP response sent" in logs


def test_http_unknown_path_is_logged(
    client, capture_http_logs
):
    response = client.get("/nonexistent-endpoint")

    assert response.status_code == 404

    logs = capture_http_logs.text

    assert "/nonexistent-endpoint" in logs
    assert "Status: 404" in logs


def test_http_query_payload_truncation_is_recorded(
    client, capture_http_logs
):
    long_value = "a" * 5000

    response = client.get("/", query_string={"probe": long_value})

    assert response.status_code == 200

    logs = capture_http_logs.text

    assert "Query truncated: True" in logs