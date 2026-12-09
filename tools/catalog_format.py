"""Signed Android catalog format shared with the Android store publisher."""

import base64
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path


LIMIT = 2 * 1024 * 1024
LONG_MAX = 2**63 - 1
INT_MAX = 2**31 - 1
ENTRY_FIELDS = {"id", "name", "summary", "versionName", "versionCode",
                "minSdk", "url", "sha256", "signerSha256"}
PACKAGE_ID = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+")
RELEASE_URL = re.compile(
    r"https://github\.com/([A-Za-z0-9_.~-]+)/([A-Za-z0-9_.~-]+)"
    r"/releases/download/([A-Za-z0-9_.~-]+)/([A-Za-z0-9_.~-]+\.apk)"
)
# DER SubjectPublicKeyInfo header for id-ecPublicKey, prime256v1 and
# an uncompressed 65-byte SEC1 point. The remaining 64 bytes are X and Y.
P256_HEADER = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")


def read_bounded(path):
    with path.open("rb") as stream:
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError(f"{path.name} exceeds the 2 MiB catalog limit")
    return data


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object field")
        result[key] = value
    return result


def parse(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)


def encode(value):
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def fields(value, expected, label):
    if not isinstance(value, dict) or set(value) != expected:
        raise ValueError(f"incorrect fields in {label}")


def integer(value, maximum, label):
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"{label} must be a positive integer up to {maximum}")


def validate_catalog(doc):
    fields(doc, {"schema", "revision", "apps"}, "catalog")
    integer(doc["schema"], 1, "schema")
    integer(doc["revision"], LONG_MAX, "revision")
    if not isinstance(doc["apps"], list):
        raise ValueError("apps must be an array")
    seen = set()
    for index, app in enumerate(doc["apps"]):
        fields(app, ENTRY_FIELDS, f"apps[{index}]")
        for name in ENTRY_FIELDS - {"versionCode", "minSdk"}:
            value = app[name]
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"apps[{index}].{name} requires a nonempty string")
            value.encode("utf-8")  # Reject lone surrogates allowed by some JSON decoders.
        if not PACKAGE_ID.fullmatch(app["id"]) or app["id"] in seen:
            raise ValueError(f"apps[{index}] contains an invalid or duplicate package ID")
        seen.add(app["id"])
        integer(app["versionCode"], LONG_MAX, "versionCode")
        integer(app["minSdk"], INT_MAX, "minSdk")
        for name in ("sha256", "signerSha256"):
            if not re.fullmatch(r"[0-9a-f]{64}", app[name]):
                raise ValueError(f"{name} must be lowercase SHA-256 hex")
        match = RELEASE_URL.fullmatch(app["url"])
        if (not match or any(part in (".", "..") for part in match.groups())
                or match[3].lower() in {"latest", "nightly", "current"}):
            raise ValueError(f"apps[{index}] requires a versioned GitHub Releases APK URL")
    return doc


def openssl(*args, data=None):
    result = subprocess.run(["openssl", *args], input=data, stdout=subprocess.PIPE)
    if result.returncode:
        raise ValueError("OpenSSL rejected the key, signature, or signing operation")
    return result.stdout


def public_der(path, *, private=False):
    raw = read_bounded(path)
    if private:
        private_headers = re.findall(rb"^-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----\r?$", raw, re.M)
        if len(private_headers) != 1:
            raise ValueError("signing requires one PEM private key")
        der = openssl("pkey", "-in", path.resolve(), "-pubout", "-outform", "DER")
    else:
        if not re.fullmatch(rb"-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+"
                            rb"-----END PUBLIC KEY-----", raw.strip()):
            raise ValueError("the public PEM must contain a single public key and no other material")
        der = openssl("pkey", "-pubin", "-pubout", "-outform", "DER", data=raw)
    if not (der.startswith(P256_HEADER) and len(der) == len(P256_HEADER) + 64):
        raise ValueError("expected an uncompressed named-curve P-256 public key")
    return der


def verify_signature(der, signature, payload):
    with tempfile.TemporaryDirectory() as temp:
        public = Path(temp) / "key.der"
        sig = Path(temp) / "signature.der"
        public.write_bytes(der)
        sig.write_bytes(signature)
        openssl("dgst", "-sha256", "-keyform", "DER", "-verify", public,
                "-signature", sig, data=payload)


def b64(data):
    return base64.b64encode(data).decode("ascii")


def decode64(value, label):
    if not isinstance(value, str):
        raise ValueError(f"{label} requires a base64 string")
    data = base64.b64decode(value, validate=True)
    if not data or b64(data) != value:
        raise ValueError(f"invalid canonical base64 in {label}")
    return data


def verified(raw, public_key, schema=1):
    envelope = parse(raw)
    fields(envelope, {"payload", "signature"}, "envelope")
    payload = decode64(envelope["payload"], "payload")
    signature = decode64(envelope["signature"], "signature")
    verify_signature(public_der(public_key), signature, payload)
    doc = parse(payload)
    if schema in (2, 3):
        if type(doc["schema"]) is not int or doc["schema"] != schema:
            raise ValueError("unexpected listing catalog schema")
        plain = []
        for app in doc["apps"]:
            entry = dict(app)
            if "keywords" in entry:
                terms = entry.pop("keywords")
                if not isinstance(terms, str) or not terms.strip():
                    raise ValueError("invalid keywords")
            if schema == 3:
                category = entry.pop("category", None)
                if not isinstance(category, str) or not category.strip():
                    raise ValueError("invalid category")
                category.encode("utf-8")
            plain.append(entry)
        validate_catalog({**doc, "schema": 1, "apps": plain})
        return doc
    return validate_catalog(doc)


def write_output(path, data):
    if len(data) > LIMIT:
        raise ValueError("output exceeds the 2 MiB catalog limit")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        name = Path(temp.name)
        try:
            temp.write(data)
            temp.close()
            os.replace(name, path)
        finally:
            name.unlink(missing_ok=True)
