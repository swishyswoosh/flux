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
# RFC 9881 SubjectPublicKeyInfo for ML-DSA-87, followed by the 2592-byte public key.
ML_DSA_87_HEADER = bytes.fromhex("30820a32300b060960864801650304031303820a2100")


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
        if isinstance(app, dict) and "developerKey" in app:
            developer_key(app["developerKey"])
            fields(app, ENTRY_FIELDS | {"developerKey"}, f"apps[{index}]")
        else:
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
    if not (der.startswith(ML_DSA_87_HEADER) and len(der) == len(ML_DSA_87_HEADER) + 2592):
        modulus = openssl("rsa", "-pubin", "-inform", "DER", "-modulus", "-noout", data=der).strip()
        if not re.fullmatch(rb"Modulus=[89A-F][0-9A-F]{1023}", modulus):
            raise ValueError("expected an RSA-4096 or ML-DSA-87 feed key")
    return der


def sign_payload_bytes(key, payload):
    with tempfile.TemporaryDirectory() as temp:
        message = Path(temp) / "payload"
        message.write_bytes(payload)
        if not public_der(key, private=True).startswith(ML_DSA_87_HEADER):
            return openssl("dgst", "-sha256", "-sign", key, message)
        return openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", message)


def verify_signature(der, signature, payload):
    legacy = der.startswith(ML_DSA_87_HEADER)
    if legacy and len(signature) != 4627:
        raise ValueError("invalid ML-DSA-87 signature length")
    with tempfile.TemporaryDirectory() as temp:
        public = Path(temp) / "key.der"
        sig = Path(temp) / "signature.der"
        public.write_bytes(der)
        sig.write_bytes(signature)
        message = Path(temp) / "payload"
        message.write_bytes(payload)
        if not legacy:
            openssl("dgst", "-sha256", "-keyform", "DER", "-verify", public, "-signature", sig, message)
            return
        openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                "-inkey", public, "-sigfile", sig, "-in", message)


def b64(data):
    return base64.b64encode(data).decode("ascii")


def decode64(value, label):
    if not isinstance(value, str):
        raise ValueError(f"{label} requires a base64 string")
    data = base64.b64decode(value, validate=True)
    if not data or b64(data) != value:
        raise ValueError(f"invalid canonical base64 in {label}")
    return data


# Canonical DER SPKI for the pure FIPS 204/205 OIDs under 2.16.840.1.101.3.4.3.
# Parameters are absent. The BIT STRING has zero unused bits.
def _der_length(n):
    if n < 128:
        return bytes([n])
    return b"\x82" + n.to_bytes(2, "big")


def _spki_prefix(oid_leaf, size):
    algorithm = bytes.fromhex("300b06096086480165030403") + bytes([oid_leaf])
    bits = b"\x03" + _der_length(size + 1) + b"\x00"
    return b"\x30" + _der_length(len(algorithm) + len(bits) + size) + algorithm + bits


# ML-DSA-44/65/87, then SLH-DSA SHA2 and SHAKE (128s/f, 192s/f, 256s/f).
_DEVELOPER_KEY_SIZES = (1312, 1952, 2592) + (32, 32, 48, 48, 64, 64) * 2
_DEVELOPER_KEY_PREFIXES = tuple(
    (_spki_prefix(leaf, size), size) for leaf, size in enumerate(_DEVELOPER_KEY_SIZES, start=17)
)


RSA_ALGORITHM_ID = bytes.fromhex("300d06092a864886f70d0101010500")


def developer_key(value):
    der = decode64(value, "developer key")
    if any(len(der) == len(prefix) + size and der.startswith(prefix)
           for prefix, size in _DEVELOPER_KEY_PREFIXES):
        return value
    # A 4096-bit SPKI has a four-byte outer sequence header.
    if der[4:19] != RSA_ALGORITHM_ID:
        raise ValueError("Unsupported developer key algorithm")
    canonical = openssl("pkey", "-pubin", "-inform", "DER", "-pubout", "-outform", "DER", data=der)
    modulus = openssl("rsa", "-pubin", "-inform", "DER", "-modulus", "-noout", data=der).strip()
    if (canonical != der
            or not re.fullmatch(rb"Modulus=[89A-F][0-9A-F]{1023}", modulus)):
        raise ValueError("Expected an RSA-4096, ML-DSA or SLH-DSA developer public key")
    return value


def verified(raw, public_key, schema=1):
    envelope = parse(raw)
    fields(envelope, {"payload", "signature"}, "envelope")
    payload = decode64(envelope["payload"], "payload")
    signature = decode64(envelope["signature"], "signature")
    verify_signature(public_der(public_key), signature, payload)
    doc = parse(payload)
    if schema in (2, 3, 4):
        if type(doc["schema"]) is not int or doc["schema"] != schema:
            raise ValueError("unexpected listing catalog schema")
        plain = []
        for app in doc["apps"]:
            entry = dict(app)
            if "keywords" in entry:
                terms = entry.pop("keywords")
                if not isinstance(terms, str) or not terms.strip():
                    raise ValueError("invalid keywords")
            patch_fields = {"installSha256", "signingBlock", "publisherSigner", "sourceMinSdk"}
            if schema == 4 and patch_fields.intersection(entry):
                if not patch_fields <= entry.keys():
                    raise ValueError("incomplete installation patch")
                for field in ("installSha256", "publisherSigner"):
                    if not re.fullmatch("[0-9a-f]{64}", entry.pop(field)):
                        raise ValueError("invalid installation digest")
                if not 32 <= len(decode64(entry.pop("signingBlock"), "signing block")) <= 128 * 1024:
                    raise ValueError("invalid installation block size")
                integer(entry.pop("sourceMinSdk"), INT_MAX, "source minimum SDK")
            if schema >= 3:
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
