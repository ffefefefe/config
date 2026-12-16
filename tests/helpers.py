import base64
import json

UUID = "b6a7e1c4-5d3f-4c1a-9a43-2f8a1c0e7d11"
UUID_2 = "0f8fad5b-d9cb-469f-a165-70867728950e"


def vmess_data(ps="old name", add="45.90.11.10", port=443, **extra):
    data = {
        "v": "2",
        "ps": ps,
        "add": add,
        "port": str(port),
        "id": UUID,
        "aid": "0",
        "net": "ws",
        "type": "none",
        "host": "cdn.example.com",
        "path": "/ws",
        "tls": "tls",
        "sni": "cdn.example.com",
    }
    data.update(extra)
    return data


def vmess_link(ps="old name", add="45.90.11.10", port=443, **extra):
    raw = json.dumps(vmess_data(ps, add, port, **extra), separators=(",", ":"), ensure_ascii=False)
    return "vmess://" + base64.b64encode(raw.encode("utf-8")).decode()


def vless_link(
    name="old",
    host="45.90.10.7",
    port=443,
    query="encryption=none&security=tls&type=ws&host=a.example.com&path=%2Fws&sni=a.example.com",
):
    return f"vless://{UUID}@{host}:{port}?{query}#{name}"


def trojan_link(name="old", host="45.90.12.50", port=443, password="s3cretpass"):
    return f"trojan://{password}@{host}:{port}?security=tls&sni=t.example.com&type=tcp#{name}"


def ss_sip002(name="old", host="45.90.13.60", port=8388, method="aes-256-gcm", password="pa55word"):
    userinfo = base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
    return f"ss://{userinfo}@{host}:{port}#{name}"


def ss_legacy(name="old", host="45.90.13.60", port=8388, method="aes-256-gcm", password="pa55word"):
    body = base64.b64encode(f"{method}:{password}@{host}:{port}".encode()).decode()
    return f"ss://{body}#{name}"


def ss_plain(name="old", host="45.90.13.60", port=8388, method="aes-256-gcm", password="pa55word"):
    return f"ss://{method}:{password}@{host}:{port}#{name}"


def decode_vmess_link(link):
    payload = link[len("vmess://"):]
    payload += "=" * (-len(payload) % 4)
    return json.loads(base64.b64decode(payload))
