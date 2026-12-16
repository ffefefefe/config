import base64
import json

import pytest

from compat import is_bad_host, is_placeholder_secret, normalise_transport, reject_reason
from config import Settings
from helpers import UUID, ss_plain, ss_sip002, trojan_link, vless_link, vmess_link

DEFAULT = Settings()


@pytest.mark.parametrize(
    "host",
    [
        "10.0.0.5",
        "192.168.1.1",
        "172.16.4.4",
        "127.0.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "192.0.2.10",
        "198.51.100.7",
        "203.0.113.1",
        "[::1]",
        "[fe80::1]",
        "[fd00::1]",
        "localhost",
        "my.localhost",
        "printer.local",
        "host.invalid",
        "x.test",
        "example.com",
        "vpn.example.org",
        "server",
        "",
    ],
)
def test_bad_hosts(host):
    assert is_bad_host(host)


@pytest.mark.parametrize(
    "host",
    ["8.8.8.8", "45.90.10.7", "1.1.1.1", "[2606:4700::1111]", "cdn.cloudflare.com", "a.b.workers.dev", "xn--fiqs8s.com"],
)
def test_good_hosts(host):
    assert not is_bad_host(host)


@pytest.mark.parametrize(
    "value",
    [
        "00000000-0000-0000-0000-000000000000",
        "11111111-1111-1111-1111-111111111111",
        "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
        "********-****-****-****-************",
        "your-uuid",
        "UUID",
        "Password",
        "",
    ],
)
def test_placeholder_secrets(value):
    assert is_placeholder_secret(value)


@pytest.mark.parametrize("value", [UUID, "s3cretpass", "a1b2c3d4-0000-4000-8000-000000000001"])
def test_real_secrets_are_kept(value):
    assert not is_placeholder_secret(value)


def test_clean_links_pass():
    for link in (vless_link(), vmess_link(), trojan_link(), ss_sip002()):
        assert reject_reason(link, DEFAULT) is None


def test_private_ip_and_example_domain_rejected_across_protocols():
    assert reject_reason(vless_link(host="192.168.1.5"), DEFAULT) == "bad_host"
    assert reject_reason(vmess_link(add="127.0.0.1"), DEFAULT) == "bad_host"
    assert reject_reason(trojan_link(host="example.com"), DEFAULT) == "bad_host"
    assert reject_reason(ss_sip002(host="10.1.1.1"), DEFAULT) == "bad_host"


def test_placeholder_secret_rejected():
    zero = "00000000-0000-0000-0000-000000000000"
    assert reject_reason(f"vless://{zero}@45.90.10.7:443?type=tcp", DEFAULT) == "bad_secret"
    assert reject_reason(vmess_link(id=zero), DEFAULT) == "bad_secret"
    assert reject_reason(trojan_link(password="password"), DEFAULT) == "bad_secret"


def test_reality_requires_public_key():
    base = f"vless://{UUID}@45.90.10.7:443?type=tcp&security=reality&sni=a.com&fp=chrome&sid=ab"
    assert reject_reason(base, DEFAULT) == "reality_key"
    assert reject_reason(base + "&pbk=KEYVALUE", DEFAULT) is None
    assert reject_reason(base.replace("security=reality", "security=tls"), DEFAULT) is None


def test_obvious_bad_filter_can_be_switched_off():
    settings = Settings(drop_obvious_bad=False)
    assert reject_reason(vless_link(host="192.168.1.5"), settings) is None


def test_ss_method_whitelist():
    assert reject_reason(ss_plain(method="aes-256-gcm"), DEFAULT) is None
    assert reject_reason(ss_plain(method="chacha20-ietf-poly1305"), DEFAULT) is None
    assert reject_reason(ss_plain(method="aes-128-gcm"), DEFAULT) is None
    assert reject_reason(ss_plain(method="rc4-md5"), DEFAULT) == "ss_method"
    assert reject_reason(ss_plain(method="aes-256-cfb"), DEFAULT) == "ss_method"
    key = "YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D"
    assert reject_reason(ss_plain(method="2022-blake3-aes-256-gcm", password=key), DEFAULT) == "ss_method"
    assert reject_reason(ss_plain(method="AES-256-GCM"), DEFAULT) is None


def test_ss_method_filter_off_with_empty_list():
    settings = Settings(ss_methods=())
    assert reject_reason(ss_plain(method="rc4-md5"), settings) is None


def test_transport_exclusion():
    settings = Settings(exclude_transports=("xhttp", "raw"))
    assert reject_reason(vless_link(query="type=xhttp&security=tls"), settings) == "transport"
    assert reject_reason(vless_link(query="type=splithttp&security=tls"), settings) == "transport"
    assert reject_reason(vless_link(query="type=ws&security=tls"), settings) is None
    assert reject_reason(vmess_link(net="raw"), settings) == "transport"
    assert reject_reason(vmess_link(net="ws"), settings) is None
    assert reject_reason(ss_sip002(), settings) is None


def test_default_transport_exclusion_is_empty():
    assert reject_reason(vless_link(query="type=xhttp&security=tls"), DEFAULT) is None
    assert reject_reason(vmess_link(net="raw"), DEFAULT) is None


def test_missing_type_counts_as_tcp():
    assert normalise_transport("") == "tcp"
    assert normalise_transport(None) == "tcp"
    settings = Settings(exclude_transports=("tcp",))
    assert reject_reason(vless_link(query="security=tls"), settings) == "transport"


def test_unreadable_link_is_reported():
    broken = "vmess://" + base64.b64encode(json.dumps({"id": "x"}).encode()).decode()
    assert reject_reason(broken, DEFAULT) == "unreadable"
