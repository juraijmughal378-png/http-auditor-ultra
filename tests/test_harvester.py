"""Tests for the email/social harvester."""

from http_auditor_ultra.harvester import harvest_html

HTML = """
<html><body>
  <a href="mailto:hello@example.com">mail</a>
  <p>Reach us at support@example.com or admin [at] example [dot] org</p>
  <img src="logo@2x.png">
  <a href="https://github.com/example/project">GitHub</a>
  <a href="https://x.com/example">X</a>
  <a href="/about">About</a>
</body></html>
"""


def test_emails_extracted():
    result = harvest_html(HTML, "https://example.com/")
    assert "hello@example.com" in result.emails
    assert "support@example.com" in result.emails
    assert "admin@example.org" in result.emails


def test_asset_filenames_not_emails():
    result = harvest_html(HTML, "https://example.com/")
    assert not any("logo" in e for e in result.emails)


def test_social_links_extracted():
    result = harvest_html(HTML, "https://example.com/")
    assert "https://github.com/example/project" in result.social_links
    assert "https://x.com/example" in result.social_links


def test_findings_labelled_osint():
    result = harvest_html(HTML, "https://example.com/")
    assert result.details["module_note"].startswith("OSINT-lite")
    assert any("email address" in f.title for f in result.findings)
