#!/usr/bin/env python3
"""Generate mitm YAML fingerprint profiles from the cray presets.

Source of truth: cray's conf/fingerprint/<family>/<folder>/{tls,http2,headers}.toml
(themselves generated from wreq-util by cray/tools/gen.py). Each preset becomes
profiles/<family>/<folder>.yaml, a complete mitm config with the profile under
the `example:` key:

  tls.toml     -> tls:
  http2.toml   -> http2: (fingerprint part)
  headers.toml -> http2.headers_order/http_headers and http1.headers_*

`end_stream_on_headers: true` is a mitm-side default with no cray counterpart.

Usage: python3 tools/gen_profiles.py [path-to-cray-checkout]
       (default: ../cray, or $CRAY_ROOT)
"""
import json
import os
import sys
import tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_ROOT = sys.argv[1] if len(sys.argv) > 1 else os.environ.get(
    "CRAY_ROOT", os.path.join(os.path.dirname(ROOT), "cray")
)
SRC = os.path.join(SRC_ROOT, "conf", "fingerprint")
OUT = os.path.join(ROOT, "profiles")

TLS_FIELDS = [
    "cipher_suites", "alpn", "curves", "key_shares", "signature_algorithms",
    "extensions_order", "cert_compression", "permute_extensions", "status_request",
    "signed_certificate_timestamp", "alps", "alps_use_new_codepoint", "session_ticket",
    "psk_dhe_ke", "grease_enabled", "grease_sigalgs_enabled", "enable_ech",
    "enable_ech_grease", "aes_hw_override", "min_tls_version", "max_tls_version",
    "trust_anchors", "delegated_credentials", "record_size_limit", "doh",
]
SETTINGS_FIELDS = [
    "header_table_size", "enable_push", "max_concurrent_streams", "initial_window_size",
    "max_frame_size", "max_header_list_size", "enable_connect_protocol",
    "no_rfc7540_priorities",
]


def scalar(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        return str(v)
    return json.dumps(str(v), ensure_ascii=False)


def emit(v, ind=0):
    pad = "  " * ind
    if isinstance(v, dict):
        if not v:
            return [pad + "{}"]
        lines = []
        for k, val in v.items():
            if isinstance(val, (dict, list)) and val:
                lines.append(f"{pad}{k}:")
                lines += emit(val, ind + 1)
            elif isinstance(val, (dict, list)):
                lines.append(f"{pad}{k}: {'{}' if isinstance(val, dict) else '[]'}")
            else:
                lines.append(f"{pad}{k}: {scalar(val)}")
        return lines
    if isinstance(v, list):
        lines = []
        for item in v:
            if isinstance(item, dict):
                sub = emit(item, ind + 1)
                lines.append(pad + "- " + sub[0].lstrip())
                lines += sub[1:]
            else:
                lines.append(f"{pad}- {scalar(item)}")
        return lines
    return [pad + scalar(v)]


def load(base, name):
    with open(os.path.join(base, name), "rb") as f:
        return tomllib.load(f)


def make(family, folder):
    base = os.path.join(SRC, family, folder)
    tls, h2, hd = load(base, "tls.toml"), load(base, "http2.toml"), load(base, "headers.toml")
    unknown = (set(tls) - set(TLS_FIELDS)) | (set(h2.get("settings", {})) - set(SETTINGS_FIELDS))
    if unknown:
        print(f"warning: {family}/{folder}: unmapped keys ignored: {sorted(unknown)}", file=sys.stderr)

    prof = {
        "config": {"port": 9090, "upstream_proxy": None, "cert": "ca.crt", "key": "ca.key"},
        "tcp": {
            "mark": None, "qnum_syn": 301, "qnum_tcp": 302, "auto_iptables": False,
            "ttl": 64, "window_size": 64240, "mss": 1460, "window_scale": 7,
            "dont_fragment": True, "timestamp": True,
            "tcp_options_order": ["mss", "sack_perm", "timestamp", "wscale", "nop"],
        },
        "tls": {f: tls.get(f) for f in TLS_FIELDS},
        "http2": {
            "settings": {f: h2.get("settings", {}).get(f) for f in SETTINGS_FIELDS},
            "settings_order": h2.get("settings_order"),
            "connection_window_update": h2.get("connection_window_update"),
            "initial_stream_id": h2.get("initial_stream_id"),
            "priority_frames": h2.get("priority_frames"),
            "headers_priority": h2.get("headers_priority"),
            "end_stream_on_headers": True,
            "pseudo_headers_order": h2.get("pseudo_headers_order"),
            "headers_order": hd.get("headers_order"),
            "http_headers": hd.get("http_headers"),
        },
        "http1": {"headers_order": hd.get("headers_order"), "http_headers": hd.get("http_headers")},
    }
    header = (
        f"# Fingerprint preset: {family}/{folder} (generated from cray conf/fingerprint/{family}/{folder}/*.toml\n"
        "# by tools/gen_profiles.py). Presets come from wreq-util via cray's gen.py and may contain\n"
        "# inaccuracies; verify against a real capture before relying on them (see profiles/README.md).\n"
        "# `end_stream_on_headers: true` is a mitm-side default, not part of the cray preset.\n"
        "# Replace config.cert/config.key unless you run from the repo root.\n"
    )
    text = header + "\n".join(emit({"example": prof})) + "\n"
    name = os.path.join(family, f"{folder}.yaml")
    out = os.path.join(OUT, name)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as f:
        f.write(text)
    return name


def main():
    os.makedirs(OUT, exist_ok=True)
    written = []
    for family in sorted(os.listdir(SRC)):
        fdir = os.path.join(SRC, family)
        if not os.path.isdir(fdir):
            continue
        for folder in sorted(os.listdir(fdir)):
            if os.path.isdir(os.path.join(fdir, folder)):
                written.append(make(family, folder))
    print(f"wrote {len(written)} profiles to {OUT}")


if __name__ == "__main__":
    main()
