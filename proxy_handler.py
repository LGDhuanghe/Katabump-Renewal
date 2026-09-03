#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
proxy_handler.py -- Parse PROXY_URL and generate sing-box or xray-core config

Supported protocols:
  socks5://[user:pass@]host:port
  http://[user:pass@]host:port
  https://[user:pass@]host:port
  vless://uuid@host:port?security=tls&type=ws&...#name
  vmess://base64EncodedJSON
  shadowsocks://method:password@host:port
  trojan://password@host:port?sni=xxx
  hy2://password@host:port?sni=xxx&insecure=1
  hysteria2://password@host:port?sni=xxx
  anytls://password@host:port?sni=xxx&fp=chrome
  tuic://uuid:password@host:port?sni=xxx&alpn=h3&congestion_control=bbr

Output:
  - sing-box: config.json with HTTP inbound on 127.0.0.1:8080
  - xray: xray_config.json with HTTP inbound on 127.0.0.1:8080
"""

import os
import sys
import json
import base64
from urllib.parse import urlparse, parse_qs, unquote

LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 8080
PROXY_TYPE = os.environ.get("PROXY_TYPE", "singbox").lower()  # "singbox" or "xray"


# ============================================================
# Protocol Parsers
# ============================================================

def parse_socks5(parsed):
    outbound = {
        "type": "socks",
        "tag": "proxy",
        "server": parsed.hostname,
        "server_port": parsed.port or 1080,
        "version": "5",
    }
    if parsed.username:
        outbound["username"] = unquote(parsed.username)
    if parsed.password:
        outbound["password"] = unquote(parsed.password)
    return outbound


def parse_http(parsed):
    outbound = {
        "type": "http",
        "tag": "proxy",
        "server": parsed.hostname,
        "server_port": parsed.port or 8080,
    }
    if parsed.username:
        outbound["username"] = unquote(parsed.username)
    if parsed.password:
        outbound["password"] = unquote(parsed.password)
    if parsed.scheme == "https":
        outbound["tls"] = {"enabled": True}
    return outbound


def parse_vless(parsed, params):
    outbound = {
        "type": "vless",
        "tag": "proxy",
        "server": parsed.hostname,
        "server_port": parsed.port or 443,
        "uuid": parsed.username,
    }

    # Flow (e.g. xtls-rprx-vision)
    flow = params.get("flow", [""])[0]
    if flow:
        outbound["flow"] = flow

    # TLS / REALITY
    security = params.get("security", [""])[0]
    if security in ("tls", "reality"):
        tls = {"enabled": True}

        sni = params.get("sni", [""])[0]
        if sni:
            tls["server_name"] = sni

        fp = params.get("fp", [""])[0]
        if fp:
            tls["utls"] = {"enabled": True, "fingerprint": fp}

        alpn = params.get("alpn", [""])[0]
        if alpn:
            tls["alpn"] = alpn.split(",")

        insecure = params.get("insecure", params.get("allowInsecure", ["0"]))[0]
        if insecure == "1":
            tls["insecure"] = True

        if security == "reality":
            reality = {"enabled": True}
            pbk = params.get("pbk", [""])[0]
            if pbk:
                reality["public_key"] = pbk
            sid = params.get("sid", [""])[0]
            if sid:
                reality["short_id"] = sid
            tls["reality"] = reality

        outbound["tls"] = tls

    # Transport
    net_type = params.get("type", [""])[0]
    if net_type == "ws":
        transport = {"type": "ws"}
        path = params.get("path", [""])[0]
        if path:
            transport["path"] = unquote(path)
        host = params.get("host", [""])[0]
        if host:
            transport["headers"] = {"Host": host}
        outbound["transport"] = transport
    elif net_type == "grpc":
        transport = {"type": "grpc"}
        sn = params.get("serviceName", [""])[0]
        if sn:
            transport["service_name"] = sn
        outbound["transport"] = transport
    elif net_type in ("http", "h2"):
        transport = {"type": "http"}
        path = params.get("path", [""])[0]
        if path:
            transport["path"] = unquote(path)
        host = params.get("host", [""])[0]
        if host:
            transport["host"] = [host]
        outbound["transport"] = transport

    return outbound


def parse_vmess(url_str):
    encoded = url_str[len("vmess://"):]
    # Fix base64 padding
    pad = 4 - len(encoded) % 4
    if pad != 4:
        encoded += "=" * pad
    decoded = base64.b64decode(encoded).decode("utf-8")
    cfg = json.loads(decoded)

    outbound = {
        "type": "vmess",
        "tag": "proxy",
        "server": cfg.get("add", ""),
        "server_port": int(cfg.get("port", 443)),
        "uuid": cfg.get("id", ""),
        "security": cfg.get("scy", "auto"),
        "alter_id": int(cfg.get("aid", 0)),
    }

    # TLS
    if cfg.get("tls") == "tls":
        tls = {"enabled": True}
        sni = cfg.get("sni", "")
        if sni:
            tls["server_name"] = sni
        elif cfg.get("host"):
            tls["server_name"] = cfg["host"]
        alpn = cfg.get("alpn", "")
        if alpn:
            tls["alpn"] = alpn.split(",")
        outbound["tls"] = tls

    # Transport
    net = cfg.get("net", "tcp")
    if net == "ws":
        transport = {"type": "ws"}
        if cfg.get("path"):
            transport["path"] = cfg["path"]
        if cfg.get("host"):
            transport["headers"] = {"Host": cfg["host"]}
        outbound["transport"] = transport
    elif net == "grpc":
        transport = {"type": "grpc"}
        if cfg.get("path"):
            transport["service_name"] = cfg["path"]
        outbound["transport"] = transport
    elif net in ("h2", "http"):
        transport = {"type": "http"}
        if cfg.get("path"):
            transport["path"] = cfg["path"]
        if cfg.get("host"):
            transport["host"] = [cfg["host"]]
        outbound["transport"] = transport

    return outbound


def parse_hysteria2(parsed, params):
    outbound = {
        "type": "hysteria2",
        "tag": "proxy",
        "server": parsed.hostname,
        "server_port": parsed.port or 443,
        "password": unquote(parsed.username or ""),
    }

    tls = {"enabled": True}
    sni = params.get("sni", [""])[0]
    if sni:
        tls["server_name"] = sni
    insecure = params.get("insecure", params.get("allowInsecure", ["0"]))[0]
    if insecure == "1":
        tls["insecure"] = True
    alpn = params.get("alpn", [""])[0]
    if alpn:
        tls["alpn"] = alpn.split(",")
    outbound["tls"] = tls

    # Obfuscation (optional)
    obfs = params.get("obfs", [""])[0]
    if obfs:
        obfs_pwd = params.get("obfs-password", [""])[0]
        outbound["obfs"] = {"type": obfs, "password": obfs_pwd}

    return outbound


def parse_anytls(parsed, params):
    """Translate anytls:// URI to a sing-box anytls outbound."""
    outbound = {
        "type": "anytls",
        "tag": "proxy",
        "server": parsed.hostname,
        "server_port": parsed.port or 443,
        "password": unquote(parsed.username or ""),
    }
    tls = {"enabled": True}
    sni = params.get("sni", [""])[0]
    if sni:
        tls["server_name"] = sni
    fp = params.get("fp", params.get("client-fingerprint", [""]))[0]
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    insecure = params.get("insecure", params.get("allowInsecure", ["0"]))[0]
    if insecure == "1":
        tls["insecure"] = True
    outbound["tls"] = tls
    return outbound


def parse_trojan(parsed, params):
    """Translate trojan:// URI to a sing-box trojan outbound."""
    outbound = {
        "type": "trojan",
        "tag": "proxy",
        "server": parsed.hostname,
        "server_port": parsed.port or 443,
        "password": unquote(parsed.username or ""),
    }
    tls = {"enabled": True}
    sni = params.get("sni", [""])[0]
    if sni:
        tls["server_name"] = sni
    insecure = params.get("insecure", params.get("allowInsecure", ["0"]))[0]
    if insecure == "1":
        tls["insecure"] = True
    alpn = params.get("alpn", [""])[0]
    if alpn:
        tls["alpn"] = alpn.split(",")
    outbound["tls"] = tls
    transport = params.get("type", [""])[0]
    if transport == "ws":
        ws = {"type": "ws"}
        path = params.get("path", [""])[0]
        if path:
            ws["path"] = unquote(path)
        host = params.get("host", [""])[0]
        if host:
            ws["headers"] = {"Host": host}
        outbound["transport"] = ws
    return outbound


def parse_tuic(parsed, params):
    outbound = {
        "type": "tuic",
        "tag": "proxy",
        "server": parsed.hostname,
        "server_port": parsed.port or 443,
        "uuid": "",
        "password": "",
        "congestion_control": params.get("congestion_control", ["bbr"])[0],
    }

    user_part = unquote(parsed.username or "")
    pass_part = unquote(parsed.password or "")

    if ":" in user_part and not pass_part:
        outbound["uuid"], outbound["password"] = user_part.split(":", 1)
    else:
        outbound["uuid"] = user_part
        outbound["password"] = pass_part

    tls = {"enabled": True}
    sni = params.get("sni", [""])[0]
    if sni:
        tls["server_name"] = sni
    insecure = params.get("insecure", params.get("allowInsecure", ["0"]))[0]
    if insecure == "1":
        tls["insecure"] = True
    alpn = params.get("alpn", [""])[0]
    if alpn:
        tls["alpn"] = alpn.split(",")
    outbound["tls"] = tls

    return outbound


def parse_shadowsocks(parsed, params):
    """Parse shadowsocks:// URI to sing-box shadowsocks outbound."""
    outbound = {
        "type": "shadowsocks",
        "tag": "proxy",
        "server": parsed.hostname,
        "server_port": parsed.port or 8388,
        "method": "",
        "password": "",
    }

    user_part = unquote(parsed.username or "")
    if ":" in user_part:
        method, password = user_part.split(":", 1)
        outbound["method"] = method
        outbound["password"] = password

    plugin = params.get("plugin", [""])[0]
    if plugin:
        outbound["plugin"] = plugin
        plugin_opts = params.get("plugin-opts", [""])[0]
        if plugin_opts:
            outbound["plugin_opts"] = plugin_opts

    return outbound


# ============================================================
# Xray Config Generators
# ============================================================

def generate_xray_vmess(parsed, cfg):
    """Generate xray vmess outbound from parsed vmess config."""
    outbound = {
        "protocol": "vmess",
        "tag": "proxy",
        "settings": {
            "vnext": [
                {
                    "address": cfg.get("add", ""),
                    "port": int(cfg.get("port", 443)),
                    "users": [
                        {
                            "id": cfg.get("id", ""),
                            "alterId": int(cfg.get("aid", 0)),
                            "security": cfg.get("scy", "auto"),
                        }
                    ],
                }
            ]
        },
    }

    stream_settings = {"network": cfg.get("net", "tcp")}

    if cfg.get("tls") == "tls":
        stream_settings["security"] = "tls"
        tls_settings = {}
        sni = cfg.get("sni", "") or cfg.get("host", "")
        if sni:
            tls_settings["serverName"] = sni
        alpn = cfg.get("alpn", "")
        if alpn:
            tls_settings["alpn"] = alpn.split(",")
        if tls_settings:
            stream_settings["tlsSettings"] = tls_settings

    net = cfg.get("net", "tcp")
    if net == "ws":
        ws_settings = {}
        if cfg.get("path"):
            ws_settings["path"] = cfg["path"]
        if cfg.get("host"):
            ws_settings["headers"] = {"Host": cfg["host"]}
        if ws_settings:
            stream_settings["wsSettings"] = ws_settings
    elif net == "grpc":
        grpc_settings = {}
        if cfg.get("path"):
            grpc_settings["serviceName"] = cfg["path"]
        if grpc_settings:
            stream_settings["grpcSettings"] = grpc_settings
    elif net in ("h2", "http"):
        http_settings = {}
        if cfg.get("path"):
            http_settings["path"] = cfg["path"]
        if cfg.get("host"):
            http_settings["host"] = [cfg["host"]]
        if http_settings:
            stream_settings["httpSettings"] = http_settings

    if len(stream_settings) > 1:
        outbound["streamSettings"] = stream_settings

    return outbound


def generate_xray_vless(parsed, params):
    """Generate xray vless outbound."""
    outbound = {
        "protocol": "vless",
        "tag": "proxy",
        "settings": {
            "vnext": [
                {
                    "address": parsed.hostname,
                    "port": parsed.port or 443,
                    "users": [
                        {
                            "id": parsed.username,
                            "encryption": "none",
                        }
                    ],
                }
            ]
        },
    }

    flow = params.get("flow", [""])[0]
    if flow:
        outbound["settings"]["vnext"][0]["users"][0]["flow"] = flow

    stream_settings = {}
    security = params.get("security", [""])[0]

    if security == "tls":
        stream_settings["security"] = "tls"
        tls_settings = {}
        sni = params.get("sni", [""])[0]
        if sni:
            tls_settings["serverName"] = sni
        alpn = params.get("alpn", [""])[0]
        if alpn:
            tls_settings["alpn"] = alpn.split(",")
        insecure = params.get("insecure", params.get("allowInsecure", ["0"]))[0]
        if insecure == "1":
            tls_settings["allowInsecure"] = True
        fp = params.get("fp", [""])[0]
        if fp:
            tls_settings["fingerprint"] = fp
        if tls_settings:
            stream_settings["tlsSettings"] = tls_settings
    elif security == "reality":
        stream_settings["security"] = "reality"
        reality_settings = {}
        sni = params.get("sni", [""])[0]
        if sni:
            reality_settings["serverName"] = sni
        pbk = params.get("pbk", [""])[0]
        if pbk:
            reality_settings["publicKey"] = pbk
        sid = params.get("sid", [""])[0]
        if sid:
            reality_settings["shortId"] = sid
        fp = params.get("fp", [""])[0]
        if fp:
            reality_settings["fingerprint"] = fp
        if reality_settings:
            stream_settings["realitySettings"] = reality_settings

    net_type = params.get("type", [""])[0]
    if net_type:
        stream_settings["network"] = net_type

    if net_type == "ws":
        ws_settings = {}
        path = params.get("path", [""])[0]
        if path:
            ws_settings["path"] = unquote(path)
        host = params.get("host", [""])[0]
        if host:
            ws_settings["headers"] = {"Host": host}
        if ws_settings:
            stream_settings["wsSettings"] = ws_settings
    elif net_type == "grpc":
        grpc_settings = {}
        sn = params.get("serviceName", [""])[0]
        if sn:
            grpc_settings["serviceName"] = sn
        if grpc_settings:
            stream_settings["grpcSettings"] = grpc_settings
    elif net_type in ("http", "h2"):
        http_settings = {}
        path = params.get("path", [""])[0]
        if path:
            http_settings["path"] = unquote(path)
        host = params.get("host", [""])[0]
        if host:
            http_settings["host"] = [host]
        if http_settings:
            stream_settings["httpSettings"] = http_settings
    elif net_type == "xhttp" or net_type == "splithttp":
        # xhttp support (use xhttpSettings for newer xray-core)
        xhttp_settings = {}
        path = params.get("path", [""])[0]
        if path:
            xhttp_settings["path"] = unquote(path)
        host = params.get("host", [""])[0]
        if host:
            xhttp_settings["host"] = host
        mode = params.get("mode", [""])[0]
        if mode:
            xhttp_settings["mode"] = mode
        if xhttp_settings:
            stream_settings["xhttpSettings"] = xhttp_settings
    elif net_type == "tcp":
        # TCP with headerType support
        tcp_settings = {}
        header_type = params.get("headerType", [""])[0]
        if header_type and header_type != "none":
            tcp_settings["header"] = {"type": header_type}
            if header_type == "http":
                http_request = {}
                path = params.get("path", [""])[0]
                if path:
                    http_request["path"] = [unquote(path)]
                host = params.get("host", [""])[0]
                if host:
                    http_request["headers"] = {"Host": [host]}
                if http_request:
                    tcp_settings["header"]["request"] = http_request
        if tcp_settings:
            stream_settings["tcpSettings"] = tcp_settings

    if stream_settings:
        outbound["streamSettings"] = stream_settings

    return outbound


def generate_xray_trojan(parsed, params):
    """Generate xray trojan outbound."""
    outbound = {
        "protocol": "trojan",
        "tag": "proxy",
        "settings": {
            "servers": [
                {
                    "address": parsed.hostname,
                    "port": parsed.port or 443,
                    "password": unquote(parsed.username or ""),
                }
            ]
        },
    }

    stream_settings = {"security": "tls"}
    tls_settings = {}

    sni = params.get("sni", [""])[0]
    if sni:
        tls_settings["serverName"] = sni
    alpn = params.get("alpn", [""])[0]
    if alpn:
        tls_settings["alpn"] = alpn.split(",")
    insecure = params.get("insecure", params.get("allowInsecure", ["0"]))[0]
    if insecure == "1":
        tls_settings["allowInsecure"] = True
    fp = params.get("fp", [""])[0]
    if fp:
        tls_settings["fingerprint"] = fp

    if tls_settings:
        stream_settings["tlsSettings"] = tls_settings

    transport = params.get("type", [""])[0]
    if transport:
        stream_settings["network"] = transport

    if transport == "ws":
        ws_settings = {}
        path = params.get("path", [""])[0]
        if path:
            ws_settings["path"] = unquote(path)
        host = params.get("host", [""])[0]
        if host:
            ws_settings["headers"] = {"Host": host}
        if ws_settings:
            stream_settings["wsSettings"] = ws_settings

    outbound["streamSettings"] = stream_settings
    return outbound


def generate_xray_shadowsocks(parsed, params):
    """Generate xray shadowsocks outbound."""
    method = ""
    password = ""

    # shadowsocks URL format: ss://method:password@host:port
    # urlparse correctly splits method as username and password as password
    method = unquote(parsed.username or "")
    password = unquote(parsed.password or "")

    # If no password, try legacy base64 format: ss://base64(method:password)@host:port
    if not password and method:
        try:
            decoded = base64.b64decode(method).decode("utf-8")
            if ":" in decoded:
                method, password = decoded.split(":", 1)
        except Exception:
            pass

    outbound = {
        "protocol": "shadowsocks",
        "tag": "proxy",
        "settings": {
            "servers": [
                {
                    "address": parsed.hostname,
                    "port": parsed.port or 8388,
                    "method": method,
                    "password": password,
                }
            ]
        },
    }

    return outbound


def generate_xray_socks(parsed):
    """Generate xray socks outbound."""
    outbound = {
        "protocol": "socks",
        "tag": "proxy",
        "settings": {
            "servers": [
                {
                    "address": parsed.hostname,
                    "port": parsed.port or 1080,
                }
            ]
        },
    }

    if parsed.username:
        outbound["settings"]["servers"][0]["users"] = [
            {
                "user": unquote(parsed.username),
                "pass": unquote(parsed.password or ""),
            }
        ]

    return outbound


def generate_xray_http(parsed):
    """Generate xray http outbound."""
    outbound = {
        "protocol": "http",
        "tag": "proxy",
        "settings": {
            "servers": [
                {
                    "address": parsed.hostname,
                    "port": parsed.port or 8080,
                }
            ]
        },
    }

    if parsed.username:
        outbound["settings"]["servers"][0]["users"] = [
            {
                "user": unquote(parsed.username),
                "pass": unquote(parsed.password or ""),
            }
        ]

    return outbound

def _load_pool():
    """Read pool.json (node topology, no passwords) if present."""
    pool_file = os.environ.get("POOL_FILE", "pool.json")
    if not os.path.exists(pool_file):
        return []
    with open(pool_file) as f:
        data = json.load(f)
    return [n for n in data if n.get("server") and n.get("port")]


def _build_pool_outbounds(base_out, pool_nodes):
    """Expand an anytls base outbound into one outbound per pool node.

    All pool nodes share the same server domain + password; only port/SNI
    differ. Password/fingerprint comes from the PROXY_URL credentials.
    """
    outbounds = []
    for i, node in enumerate(pool_nodes, 1):
        ob = json.loads(json.dumps(base_out))  # deep copy
        ob["tag"] = f"node-{i}"
        ob["server_port"] = int(node["port"])
        if node.get("sni"):
            ob.setdefault("tls", {}).setdefault("enabled", True)
            ob["tls"]["server_name"] = node["sni"]
        outbounds.append(ob)

    outbounds.append(
        {
            "type": "urltest",
            "tag": "proxy",
            "outbounds": [f"node-{i}" for i in range(1, len(pool_nodes) + 1)],
            "url": "https://www.gstatic.com/generate_204",
            "interval": "30s",
        }
    )
    outbounds.append({"type": "direct", "tag": "direct"})
    return outbounds


def main():
    proxy_url = os.environ.get("PROXY_URL", "").strip()
    if not proxy_url:
        print("PROXY_URL is empty, skipping proxy config generation.")
        sys.exit(0)

    scheme = proxy_url.split("://")[0].lower()
    print(f"Parsing proxy URI ({scheme}://***) for {PROXY_TYPE}")

    outbound = None
    xray_outbound = None

    # Parse URL
    if scheme == "vmess":
        if PROXY_TYPE == "xray":
            encoded = proxy_url[len("vmess://"):]
            pad = 4 - len(encoded) % 4
            if pad != 4:
                encoded += "=" * pad
            decoded = base64.b64decode(encoded).decode("utf-8")
            cfg = json.loads(decoded)
            xray_outbound = generate_xray_vmess(urlparse(proxy_url), cfg)
        else:
            outbound = parse_vmess(proxy_url)
    else:
        parsed = urlparse(proxy_url)
        params = parse_qs(parsed.query)

        if scheme == "socks5":
            if PROXY_TYPE == "xray":
                xray_outbound = generate_xray_socks(parsed)
            else:
                outbound = parse_socks5(parsed)
        elif scheme in ("http", "https"):
            if PROXY_TYPE == "xray":
                xray_outbound = generate_xray_http(parsed)
            else:
                outbound = parse_http(parsed)
        elif scheme == "vless":
            if PROXY_TYPE == "xray":
                xray_outbound = generate_xray_vless(parsed, params)
            else:
                outbound = parse_vless(parsed, params)
        elif scheme in ("hy2", "hysteria2"):
            if PROXY_TYPE == "xray":
                print("Warning: xray-core doesn't natively support hysteria2")
                sys.exit(1)
            else:
                outbound = parse_hysteria2(parsed, params)
        elif scheme == "trojan":
            if PROXY_TYPE == "xray":
                xray_outbound = generate_xray_trojan(parsed, params)
            else:
                outbound = parse_trojan(parsed, params)
        elif scheme == "anytls":
            if PROXY_TYPE == "xray":
                print("Warning: xray-core doesn't support anytls protocol")
                sys.exit(1)
            else:
                outbound = parse_anytls(parsed, params)
        elif scheme == "tuic":
            if PROXY_TYPE == "xray":
                print("Warning: xray-core doesn't natively support tuic")
                sys.exit(1)
            else:
                outbound = parse_tuic(parsed, params)
        elif scheme == "shadowsocks" or scheme == "ss":
            if PROXY_TYPE == "xray":
                xray_outbound = generate_xray_shadowsocks(parsed, params)
            else:
                outbound = parse_shadowsocks(parsed, params)
        else:
            print(f"Unsupported protocol: {scheme}")
            sys.exit(1)

    # Generate config
    if PROXY_TYPE == "xray":
        if not xray_outbound:
            print("Failed to generate xray outbound")
            sys.exit(1)

        config = {
            "log": {"loglevel": "info"},
            "inbounds": [
                {
                    "tag": "http-in",
                    "port": LISTEN_PORT,
                    "listen": LISTEN_HOST,
                    "protocol": "http",
                }
            ],
            "outbounds": [
                xray_outbound,
                {"protocol": "freedom", "tag": "direct"},
            ],
        }
        config_file = "xray_config.json"

        with open(config_file, "w") as f:
            json.dump(config, f, indent=2, ensure_ascii=False)

        server = xray_outbound["settings"].get("vnext", [{}])[0].get("address") or \
                 xray_outbound["settings"].get("servers", [{}])[0].get("address", "N/A")
        port = xray_outbound["settings"].get("vnext", [{}])[0].get("port") or \
               xray_outbound["settings"].get("servers", [{}])[0].get("port", "N/A")

        print(f"xray-core config generated: {config_file}")
        print(f"  Inbound: http://{LISTEN_HOST}:{LISTEN_PORT}")
        print(f"  Outbound: {xray_outbound['protocol']} -> {server}:{port}")
    else:
        # sing-box with pool support
        outbounds = [outbound, {"type": "direct", "tag": "direct"}]
        if scheme == "anytls":
            pool = _load_pool()
            if pool:
                node_obs = _build_pool_outbounds(outbound, pool)
                if node_obs:
                    outbounds = node_obs
                    print(f"  Pool mode: {len(pool)} nodes + urltest")

        config = {
            "log": {"level": "info", "timestamp": True},
            "inbounds": [
                {
                    "type": "http",
                    "tag": "http-in",
                    "listen": LISTEN_HOST,
                    "listen_port": LISTEN_PORT,
                }
            ],
            "outbounds": outbounds,
            "route": {"final": "proxy"},
        }

        with open("config.json", "w") as f:
            json.dump(config, f, indent=2, ensure_ascii=False)

        server = outbound.get("server", "N/A")
        port = outbound.get("server_port", "N/A")
        print(f"sing-box config generated: config.json")
        print(f"  Inbound: http://{LISTEN_HOST}:{LISTEN_PORT}")
        print(f"  Outbound: {outbound['type']} -> {server}:{port}")


if __name__ == "__main__":
    main()


if __name__ == "__main__":
    main()
