"""Tests for WAF/tech fingerprinting."""

from http_auditor_ultra.fingerprint import detect_technologies, detect_waf


def test_detect_cloudflare_by_ray_header():
    assert "Cloudflare" in detect_waf({"cf-ray": "8abc-SIN"}, "", "")


def test_detect_sucuri():
    assert "Sucuri" in detect_waf({"x-sucuri-id": "123"}, "", "")


def test_detect_waf_body_signature():
    assert "Imperva Incapsula" in detect_waf(
        {}, "", "<html>Incapsula incident ID: 123</html>")


def test_no_waf_on_plain_response():
    assert detect_waf({"server": "nginx"}, "", "<html>hello</html>") == []


def test_nginx_version_extraction():
    matches = detect_technologies({"server": "nginx/1.24.0 (Ubuntu)"}, "")
    nginx = [m for m in matches if m.name == "nginx"]
    assert nginx and nginx[0].version == "1.24.0"
    assert nginx[0].confidence == "high"


def test_apache_and_php_versions():
    headers = {"server": "Apache/2.4.58 (Debian)", "x-powered-by": "PHP/8.2.12"}
    matches = {m.name: m for m in detect_technologies(headers, "")}
    assert matches["Apache httpd"].version == "2.4.58"
    assert matches["PHP"].version == "8.2.12"


def test_wordpress_generator_version():
    body = '<meta name="generator" content="WordPress 6.5.2">'
    matches = detect_technologies({}, body)
    wp = [m for m in matches if m.name == "WordPress"]
    assert wp and wp[0].version == "6.5.2"


def test_wordpress_body_markers_without_version():
    matches = detect_technologies({}, '<link href="/wp-content/themes/x.css">')
    wp = [m for m in matches if m.name == "WordPress"]
    assert wp and wp[0].version is None
