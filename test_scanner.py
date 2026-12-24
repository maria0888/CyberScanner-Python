from datetime import datetime

import pytest

import scanner_v2 as sc


def test_validate_target():
    assert sc.validate_target("192.168.0.7/24") == "192.168.0.0/24"
    assert sc.validate_target("10.0.0.5") == "10.0.0.5"
    with pytest.raises(SystemExit):
        sc.validate_target("10.0.0.0/8")
    with pytest.raises(SystemExit):
        sc.validate_target("rede; rm -rf /")


def test_report_escapes_untrusted_values():
    results = [{"ip": "192.0.2.10", "hostname": "<script>x</script>", "state": "up",
                "services": [{"port": 80, "proto": "tcp", "state": "open", "service": "http", "version": "nginx 1.25"}]}]
    page = sc.render_html("192.0.2.0/24", results, datetime(2026, 1, 1, 9, 0))
    assert "<script>" not in page and "&lt;script&gt;" in page
    assert "80/tcp" in page and "1 dispositivo" in page
