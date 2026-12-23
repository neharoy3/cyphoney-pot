import pytest

from web_honeypot import web_honeypot


@pytest.fixture
def client():
    app = web_honeypot()
    app.config["TESTING"] = True

    with app.test_client() as client:
        yield client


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