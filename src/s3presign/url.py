"""S3 SigV4 presigned URL validation: parse, canonical, sign, validate, emit."""

from __future__ import annotations

import hashlib
import hmac
import re
from datetime import datetime, timedelta

ERROR = "invalid presigned url"
STAGES = ("parse", "canonical", "sign", "validate", "emit")
ALGORITHM = "AWS4-HMAC-SHA256"
PAYLOAD = "UNSIGNED-PAYLOAD"
MAX_EXPIRES = 604800
MIN_EXPIRES = 1
MAX_URL = 2048
SUFFIX = ".s3.amazonaws.com"
HOST = "s3.amazonaws.com"
REQUIRED = ("X-Amz-Algorithm", "X-Amz-Credential", "X-Amz-Date", "X-Amz-Expires", "X-Amz-SignedHeaders")
OPTIONAL = ("X-Amz-Signature",)
SCOPE_KEYS = ("access", "date", "region", "service", "terminator")
BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
PATH = re.compile(r"^/[A-Za-z0-9._~/-]*$")
REGION = re.compile(r"^[a-z0-9-]{1,20}$")
ACCESS = re.compile(r"^[A-Z0-9]{16,32}$")
STAMP = re.compile(r"^\d{8}T\d{6}Z$")
DAY = re.compile(r"^\d{8}$")
HEX = re.compile(r"^[0-9a-f]{64}$")
BUNDLE_KEYS = ("url", "secret", "now")


def _fail():
    raise ValueError(ERROR)


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def profile():
    """Report the signing vocabulary and the presign budgets."""
    return {
        "stages": list(STAGES),
        "algorithm": ALGORITHM,
        "payload": PAYLOAD,
        "expires": {"min": MIN_EXPIRES, "max": MAX_EXPIRES},
        "required": list(REQUIRED),
        "optional": list(OPTIONAL),
        "suffix": SUFFIX,
    }


def _rejected(stage, reason):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: index + 1]),
        "reason": reason,
        "bucket": None,
        "audit": [],
    }


def parse_url(url):
    """Split a presigned URL into its host, bucket, path and query parameters."""
    if not isinstance(url, str) or len(url) > MAX_URL:
        _fail()
    if not url.startswith("https://"):
        _fail()
    rest = url[len("https://") :]
    if "?" not in rest:
        _fail()
    target, _, query_text = rest.partition("?")
    if not target or not query_text:
        _fail()
    host, _, raw_path = target.partition("/")
    path = "/" + raw_path
    if host == HOST:
        head, _, tail = path.lstrip("/").partition("/")
        bucket = head
        path = "/" + tail
        if path == "/":
            _fail()
    elif host.endswith(SUFFIX):
        bucket = host[: -len(SUFFIX)]
        if not bucket:
            _fail()
    else:
        _fail()
    if BUCKET.match(bucket) is None or ".." in bucket:
        _fail()
    if PATH.match(path) is None:
        _fail()
    query = {}
    for chunk in query_text.split("&"):
        if not chunk:
            _fail()
        key, sep, value = chunk.partition("=")
        if not sep or not key or key in query:
            _fail()
        if key not in REQUIRED + OPTIONAL:
            _fail()
        query[key] = value
    for name in REQUIRED:
        if name not in query:
            _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": [STAGES[0]],
        "bucket": bucket,
        "host": host,
        "path": path,
        "query": query,
        "audit": [],
    }


def _scope(credential):
    parts = re.split(r"%2[fF]", credential)
    if len(parts) != len(SCOPE_KEYS):
        _fail()
    access, day, region, service, terminator = parts
    if ACCESS.match(access) is None or DAY.match(day) is None:
        _fail()
    if REGION.match(region) is None or service != "s3" or terminator != "aws4_request":
        _fail()
    return {"access": access, "date": day, "region": region, "service": service}


def canonical_request(parsed):
    """Build the canonical request from the parsed URL."""
    if parsed.get("stage") != "parse":
        return parsed
    query = parsed["query"]
    if query["X-Amz-Algorithm"] != ALGORITHM:
        _fail()
    signed_headers = query["X-Amz-SignedHeaders"]
    if signed_headers != "host":
        _fail()
    scope = _scope(query["X-Amz-Credential"])
    stamp = query["X-Amz-Date"]
    if STAMP.match(stamp) is None or stamp[:8] != scope["date"]:
        _fail()
    raw_expires = query["X-Amz-Expires"]
    expires = _int(int(raw_expires) if re.match(r"^[0-9]+$", raw_expires) else None, MIN_EXPIRES, MAX_EXPIRES)
    pairs = [(name, value) for name, value in query.items() if name not in OPTIONAL]
    pairs.sort(key=lambda item: item[0])
    canonical_query = "&".join("%s=%s" % (name, value) for name, value in pairs)
    text = "GET\n%s\n%s\nhost:%s\n\n%s\n%s" % (
        parsed["path"],
        canonical_query,
        parsed["host"],
        signed_headers,
        PAYLOAD,
    )
    return {
        "state": "canonical",
        "stage": "canonical",
        "stages": list(STAGES[:2]),
        "bucket": parsed["bucket"],
        "host": parsed["host"],
        "path": parsed["path"],
        "query": dict(query),
        "scope": scope,
        "stamp": stamp,
        "expires": expires,
        "canonical_query": canonical_query,
        "canonical": text,
        "audit": [],
    }


def signing_key(secret, scope):
    """Derive the SigV4 signing key for the credential scope."""
    if not isinstance(secret, str) or not 8 <= len(secret) <= 128:
        _fail()
    seed = ("AWS4" + secret).encode("utf-8")
    day_key = hmac.new(seed, scope["date"].encode("ascii"), hashlib.sha256).digest()
    region_key = hmac.new(day_key, scope["region"].encode("ascii"), hashlib.sha256).digest()
    service_key = hmac.new(region_key, scope["service"].encode("ascii"), hashlib.sha256).digest()
    return hmac.new(service_key, b"aws4_request", hashlib.sha256).digest()


def string_to_sign(canonical):
    """Build the SigV4 string to sign for the canonical request."""
    if canonical.get("stage") != "canonical":
        return canonical
    digest = hashlib.sha256(canonical["canonical"].encode("utf-8")).hexdigest()
    text = "%s\n%s\n%s/%s/%s/%s/aws4_request\n%s" % (
        ALGORITHM,
        canonical["stamp"],
        canonical["scope"]["access"],
        canonical["scope"]["date"],
        canonical["scope"]["region"],
        canonical["scope"]["service"],
        digest,
    )
    state = dict(canonical)
    state["stage"] = "sign"
    state["stages"] = list(STAGES[:3])
    state["string_to_sign"] = text
    return state


def verify(signed, secret, now):
    """Recompute the signature and enforce the validity window."""
    if signed.get("stage") != "sign":
        return signed
    signature = signed["query"].get("X-Amz-Signature")
    if not isinstance(signature, str) or HEX.match(signature) is None:
        _fail()
    key = signing_key(secret, signed["scope"])
    expected = hmac.new(key, signed["string_to_sign"].encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        return _rejected("validate", "signature_mismatch")
    if not isinstance(now, str) or STAMP.match(now) is None:
        _fail()
    issued = datetime.strptime(signed["stamp"], "%Y%m%dT%H%M%SZ")
    current = datetime.strptime(now, "%Y%m%dT%H%M%SZ")
    if current < issued:
        return _rejected("validate", "not_yet_valid")
    if current > issued + timedelta(seconds=signed["expires"]):
        return _rejected("validate", "expired")
    return {
        "state": "valid",
        "stage": "validate",
        "stages": list(STAGES[:4]),
        "reason": "signature_verified",
        "bucket": signed["bucket"],
        "host": signed["host"],
        "path": signed["path"],
        "scope": signed["scope"],
        "stamp": signed["stamp"],
        "expires": signed["expires"],
        "signature": signature,
        "audit": [],
    }


def audit(valid):
    """Emit the audit record for a validated presigned URL."""
    if valid.get("state") != "valid":
        return valid
    state = dict(valid)
    state["stage"] = "emit"
    state["stages"] = list(STAGES)
    state["audit"] = [
        {
            "bucket": valid["bucket"],
            "path": valid["path"],
            "access": valid["scope"]["access"],
            "date": valid["scope"]["date"],
            "region": valid["scope"]["region"],
            "expires": valid["expires"],
            "signature": valid["signature"],
        }
    ]
    return state


def run_presign(bundle):
    """Drive parse, canonical, sign, validate and emit with stage rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("parse", "malformed_bundle")
    try:
        parsed = parse_url(bundle["url"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("parse", "malformed_url")
    try:
        canonical = canonical_request(parsed)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("canonical", "malformed_canonical")
    try:
        signed = string_to_sign(canonical)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("sign", "malformed_signing_input")
    try:
        valid = verify(signed, bundle["secret"], bundle["now"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("validate", "malformed_signature")
    if valid.get("state") != "valid":
        return valid
    return audit(valid)