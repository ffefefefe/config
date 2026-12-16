from helpers import (
    UUID,
    UUID_2,
    ss_legacy,
    ss_plain,
    ss_sip002,
    trojan_link,
    vless_link,
    vmess_link,
)
from deduplicator import connection_key, deduplicate


def test_same_vless_with_different_names_is_duplicate():
    unique, dups = deduplicate([vless_link(name="a"), vless_link(name="b"), vless_link(name="")])
    assert len(unique) == 1 and dups == 2


def test_first_occurrence_is_kept():
    unique, _ = deduplicate([vless_link(name="first"), vless_link(name="second")])
    assert unique == [vless_link(name="first")]


def test_query_order_does_not_matter():
    a = vless_link(query="type=ws&security=tls&path=%2Fws")
    b = vless_link(query="path=%2Fws&type=ws&security=tls")
    assert len(deduplicate([a, b])[0]) == 1


def test_host_case_is_ignored():
    a = vless_link(host="Example.COM")
    b = vless_link(host="example.com")
    assert len(deduplicate([a, b])[0]) == 1


def test_uuid_case_is_ignored():
    a = f"vless://{UUID.upper()}@1.1.1.1:443?type=tcp#a"
    b = f"vless://{UUID}@1.1.1.1:443?type=tcp#b"
    assert len(deduplicate([a, b])[0]) == 1


def test_different_connection_info_is_kept():
    links = [
        vless_link(name="same", port=443),
        vless_link(name="same", port=8443),
        vless_link(name="same", host="198.51.100.8"),
        vless_link(name="same", query="type=tcp&security=none"),
        f"vless://{UUID_2}@45.90.10.7:443?encryption=none&security=tls&type=ws&host=a.example.com&path=%2Fws&sni=a.example.com#same",
    ]
    unique, dups = deduplicate(links)
    assert len(unique) == 5 and dups == 0


def test_trojan_password_is_case_sensitive():
    a = trojan_link(password="AbC")
    b = trojan_link(password="abc")
    assert len(deduplicate([a, b])[0]) == 2


def test_vmess_ps_is_ignored():
    a = vmess_link(ps="one")
    b = vmess_link(ps="two")
    unique, dups = deduplicate([a, b])
    assert len(unique) == 1 and dups == 1


def test_vmess_other_fields_matter():
    a = vmess_link(path="/a")
    b = vmess_link(path="/b")
    c = vmess_link(sni="other.example.com")
    d = vmess_link(port=444)
    assert len(deduplicate([a, b, c, d])[0]) == 4


def test_vmess_numeric_and_string_values_match():
    a = vmess_link(aid=0, port=443)
    b = vmess_link(aid="0", port="443")
    assert len(deduplicate([a, b])[0]) == 1


def test_vmess_empty_and_missing_fields_match():
    a = vmess_link(type="")
    b = vmess_link()
    b_data_without_type = vmess_link(type="none")
    assert connection_key(a) != connection_key(b_data_without_type)
    assert len(deduplicate([a, a])[0]) == 1


def test_shadowsocks_formats_are_equivalent():
    unique, dups = deduplicate([ss_sip002(name="a"), ss_legacy(name="b"), ss_plain(name="c")])
    assert len(unique) == 1 and dups == 2


def test_shadowsocks_different_password_is_kept():
    unique, _ = deduplicate([ss_sip002(password="one"), ss_sip002(password="two")])
    assert len(unique) == 2


def test_different_protocols_never_merge():
    unique, _ = deduplicate([vless_link(), trojan_link(), vmess_link(), ss_sip002()])
    assert len(unique) == 4


def test_order_is_preserved():
    links = [trojan_link(host="2.2.2.2"), vless_link(host="1.1.1.1"), trojan_link(host="2.2.2.2", name="x")]
    unique, _ = deduplicate(links)
    assert unique == links[:2]
