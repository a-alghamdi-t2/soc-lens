"""soc-lens behind a reverse proxy under a path (https://ds.t2.sa/soclens): pages, API, files, the sign-in cookie
and email links all work under it; a proxy that strips the path works too; the root setup is unchanged."""

import re

import pytest
from fastapi.testclient import TestClient

from soc_web.app import CSRF_HEADER, CSRF_VALUE, WEB_DIST, create_app

from webhelp import ADMIN, ADMIN_PASSWORD, make_settings

needs_pages = pytest.mark.skipif(not (WEB_DIST / "index.html").exists(), reason="web/dist is not built")
PUBLIC = "https://ds.t2.sa/soclens"


def test_base_path_comes_from_the_public_address():
    assert make_settings(web_public_url="http://localhost:8000").base_path == ""
    assert make_settings(web_public_url="https://ds.t2.sa/").base_path == ""
    assert make_settings(web_public_url="https://ds.t2.sa/soclens").base_path == "/soclens"
    assert make_settings(web_public_url="https://ds.t2.sa/soc-lens/").base_path == "/soc-lens"
    assert make_settings(web_public_url="https://ds.t2.sa/soclens/").public_url == "https://ds.t2.sa/soclens"


def browser(app) -> TestClient:
    c = TestClient(app, base_url="https://ds.t2.sa")  # https, so the Secure cookie is sent back
    c.headers[CSRF_HEADER] = CSRF_VALUE
    return c


@needs_pages
def test_everything_works_under_the_path(db_url):
    app = create_app(make_settings(web_public_url=PUBLIC), db_url, serve_web=True)
    with browser(app) as c:
        # the page, also a deep link: it is told its base path and loads its files from under it
        for path in ("/soclens", "/soclens/", "/soclens/incidents", "/soclens/devices/some-id"):
            page = c.get(path)
            assert page.status_code == 200 and '<meta name="soc-base" content="/soclens" />' in page.text, path
        assert '"./' not in page.text and '"/assets/' not in page.text
        asset = re.search(r'src="(/soclens/assets/[^"]+\.js)"', page.text).group(1)
        assert c.get(asset).status_code == 200 and c.get("/soclens/favicon.svg").status_code == 200
        # the API, the cookie limited to the path and Secure
        r = c.post("/soclens/api/auth/login", json={"email": ADMIN, "password": ADMIN_PASSWORD})
        cookie = r.headers["set-cookie"]
        assert r.status_code == 200 and "Path=/soclens" in cookie and "Secure" in cookie and "HttpOnly" in cookie
        assert c.get("/soclens/api/me").json()["user"]["email"] == ADMIN
        assert c.get("/soclens/api/nothing-here").status_code == 404
        # changes still need our header
        assert c.post("/soclens/api/auth/logout", headers={CSRF_HEADER: ""}).status_code == 403
        # email links carry the path
        link = c.post("/soclens/api/users/invite", json={"email": "new@example.com"}).json()["link"]
        assert link.startswith("https://ds.t2.sa/soclens/invite/")
        # a proxy that strips /soclens before passing the request on reaches the same routes
        assert c.get("/api/me", headers={"Cookie": f"soc_session={c.cookies['soc_session']}"}).status_code == 200
        assert c.get("/incidents").status_code == 200


@needs_pages
def test_the_root_setup_is_unchanged(db_url):
    app = create_app(make_settings(web_public_url="http://soc.test"), db_url, serve_web=True)
    with TestClient(app, base_url="http://soc.test") as c:
        page = c.get("/incidents")
        assert '<meta name="soc-base" content="" />' in page.text and 'src="/assets/' in page.text
        r = c.post("/api/auth/login", json={"email": ADMIN, "password": ADMIN_PASSWORD}, headers={CSRF_HEADER: CSRF_VALUE})
        assert "Path=/;" in r.headers["set-cookie"] and "Secure" not in r.headers["set-cookie"]
        other = c.get("/soclens/api/me")  # no path set: nothing special about /soclens, it is just a page address
        assert other.headers["content-type"].startswith("text/html")
