import base64
import json

from helpers import (
    decode_vmess_link,
    ss_legacy,
    ss_plain,
    ss_sip002,
    trojan_link,
    vless_link,
    vmess_data,
    vmess_link,
)
from normalizer import rename, rename_all
from parser import is_valid


def test_vless_rename_only_changes_fragment():
    link = vless_link(name="Old%20Server")
    new = rename(link, "monsmain 1")
    assert new == link.split("#")[0] + "#monsmain%201"


def test_trojan_rename_only_changes_fragment():
    link = trojan_link(name="whatever")
    new = rename(link, "monsmain 7")
    assert new == link.split("#")[0] + "#monsmain%207"


def test_links_without_fragment_get_one():
    link = vless_link().split("#")[0]
    assert rename(link, "monsmain 3").endswith("#monsmain%203")


def test_vmess_rename_changes_only_ps():
    link = vmess_link(ps="old", extra_flag="x")
    new = rename(link, "monsmain 2")
    before = decode_vmess_link(link)
    after = decode_vmess_link(new)
    assert after["ps"] == "monsmain 2"
    before.pop("ps")
    after.pop("ps")
    assert before == after
    assert "#" not in new


def test_vmess_rename_adds_ps_when_missing():
    data = vmess_data()
    data.pop("ps")
    link = "vmess://" + base64.b64encode(json.dumps(data).encode()).decode()
    new = rename(link, "monsmain 5")
    assert decode_vmess_link(new)["ps"] == "monsmain 5"


def test_vmess_keeps_value_types():
    link = vmess_link(port=443, aid=0)
    link = "vmess://" + base64.b64encode(
        json.dumps({**vmess_data(), "port": 443, "aid": 0}).encode()
    ).decode()
    after = decode_vmess_link(rename(link, "monsmain 1"))
    assert after["port"] == 443 and after["aid"] == 0


def test_shadowsocks_formats_keep_body():
    for link in (ss_sip002(name="old"), ss_legacy(name="old"), ss_plain(name="old")):
        new = rename(link, "monsmain 4")
        assert new == link.split("#")[0] + "#monsmain%204"
        assert is_valid(new)


def test_shadowsocks_plugin_query_is_kept():
    base = ss_sip002().split("#")[0] + "/?plugin=obfs-local%3Bobfs%3Dhttp"
    new = rename(base + "#x", "monsmain 9")
    assert new == base + "#monsmain%209"


def test_shared_sequential_numbering_across_protocols():
    links = [vless_link(host="1.1.1.1"), vmess_link(add="2.2.2.2"), trojan_link(host="3.3.3.3"), ss_sip002(host="4.4.4.4")]
    renamed, skipped = rename_all(links, "monsmain")
    assert skipped == 0
    assert renamed[0].endswith("#monsmain%201")
    assert decode_vmess_link(renamed[1])["ps"] == "monsmain 2"
    assert renamed[2].endswith("#monsmain%203")
    assert renamed[3].endswith("#monsmain%204")


def test_numbers_continue_past_100_without_gaps():
    links = [vless_link(host=f"10.0.{i // 250}.{i % 250 + 1}") for i in range(120)]
    renamed, _ = rename_all(links, "monsmain")
    assert renamed[99].endswith("#monsmain%20100")
    assert renamed[119].endswith("#monsmain%20120")
    assert len({r.split("#")[1] for r in renamed}) == 120


def test_old_names_are_gone():
    renamed, _ = rename_all([vless_link(name="SecretOldName")], "monsmain")
    assert "SecretOldName" not in renamed[0]


def test_numbering_restarts_each_run():
    links = [vless_link(host="1.1.1.1"), trojan_link(host="2.2.2.2")]
    first, _ = rename_all(links, "monsmain")
    second, _ = rename_all(links, "monsmain")
    assert first == second


def test_broken_link_is_skipped_without_gap():
    links = [vless_link(host="1.1.1.1"), "vmess://%%%", trojan_link(host="2.2.2.2")]
    renamed, skipped = rename_all(links, "monsmain")
    assert skipped == 1
    assert renamed[1].endswith("#monsmain%202")
