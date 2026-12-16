from helpers import (
    UUID,
    decode_vmess_link,
    ss_legacy,
    ss_plain,
    ss_sip002,
    trojan_link,
    vless_link,
    vmess_link,
)
from parser import extract_candidates, extract_configs, is_valid


def test_extracts_all_four_protocols():
    links = [vless_link(), vmess_link(), trojan_link(), ss_sip002()]
    text = "سلام این کانفیگ‌هاست\n" + "\n".join(links) + "\nتمام"
    valid, invalid = extract_configs(text)
    assert valid == links
    assert invalid == 0


def test_extracts_from_markdown_and_inline_text():
    vless = vless_link()
    text = f"`{vless}` و **{trojan_link()}** سپس ({vmess_link()})"
    valid, invalid = extract_configs(text)
    assert len(valid) == 3
    assert invalid == 0
    assert valid[0].startswith("vless://")
    assert valid[1].startswith("trojan://")
    assert valid[2].startswith("vmess://")


def test_glued_links_are_split():
    text = vless_link(name="a") + trojan_link(name="b")
    valid, _ = extract_configs(text)
    assert [v.split("://")[0] for v in valid] == ["vless", "trojan"]


def test_trailing_punctuation_is_removed_without_fragment():
    link = f"vless://{UUID}@45.90.10.7:443?type=tcp&security=none"
    valid, _ = extract_configs(f"{link}.")
    assert valid == [link]


def test_invalid_links_are_counted_and_dropped():
    text = "\n".join(
        [
            "vless://abc",
            f"vless://{UUID}@host.example.com:99999?type=tcp",
            "vless://@host.example.com:443",
            "trojan://pass@host.example.com",
            "vmess://notbase64!!!",
            "vmess://" + "e30=",
            "ss://@host:1",
            vless_link(),
        ]
    )
    valid, invalid = extract_configs(text)
    assert len(valid) == 1
    assert invalid >= 6


def test_vmess_requires_core_fields():
    assert is_valid(vmess_link())
    assert not is_valid(vmess_link(add=""))
    assert not is_valid(vmess_link(port="abc"))
    assert not is_valid(vmess_link(port=70000))
    assert not is_valid(vmess_link(id=""))


def test_vmess_urlsafe_and_unpadded_base64():
    link = vmess_link(ps="نام فارسی")
    payload = link[len("vmess://"):].rstrip("=").replace("+", "-").replace("/", "_")
    assert is_valid("vmess://" + payload)


def test_vmess_uri_style_is_accepted():
    assert is_valid(f"vmess://{UUID}@45.90.10.7:443?type=ws&path=%2Fws#x")


def test_shadowsocks_formats():
    assert is_valid(ss_sip002())
    assert is_valid(ss_legacy())
    assert is_valid(ss_plain())
    assert is_valid(ss_sip002(host="[2001:db8::1]"))
    assert is_valid(ss_sip002() + "")
    plugin = ss_sip002().split("#")[0] + "/?plugin=obfs-local%3Bobfs%3Dhttp#n"
    assert is_valid(plugin)
    assert not is_valid("ss://%%%@host:1")
    assert not is_valid("ss://YWVzLTI1Ni1nY206cGFzcw")


def test_fragments_with_unicode_do_not_break_extraction():
    link = vless_link(name="🇩🇪-Germany-آلمان")
    valid, invalid = extract_configs(f"پیام {link}")
    assert len(valid) == 1 and invalid == 0


def test_no_false_positive_inside_words():
    assert extract_candidates("class://abc and https://example.com") == []


def test_html_escaped_ampersand_is_restored():
    link = f"vless://{UUID}@45.90.10.7:443?type=ws&amp;path=%2Fws"
    valid, _ = extract_configs(link)
    assert valid == [f"vless://{UUID}@45.90.10.7:443?type=ws&path=%2Fws"]


def test_decode_helper_roundtrip():
    assert decode_vmess_link(vmess_link())["ps"] == "old name"


def test_protocol_filter_skips_other_protocols_without_counting_them_invalid():
    text = "\n".join([vless_link(), vmess_link(), trojan_link(), ss_sip002()])
    valid, invalid = extract_configs(text, ("vless", "vmess"))
    assert [v.split("://")[0] for v in valid] == ["vless", "vmess"]
    assert invalid == 0
