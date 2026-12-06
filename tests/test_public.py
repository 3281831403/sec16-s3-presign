"""Public acceptance tests for the S3 SigV4 presigned URL exercise."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from s3presign import (
    STAGES,
    audit,
    canonical_request,
    parse_url,
    profile,
    run_presign,
    signing_key,
    string_to_sign,
    verify,
)

SECRET = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
ACCESS = "AKIAIOSFODNN7EXAMPLE"
STAMP = "20261119T101500Z"
NOW = "20261119T101500Z"


def presign(path="/photos/cat.jpg", expires=3600, stamp=STAMP, region="us-east-1", bucket="photos"):
    host = bucket + ".s3.amazonaws.com"
    day = stamp[:8]
    query = {
        "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
        "X-Amz-Credential": "%s%%2F%s%%2F%s%%2Fs3%%2Faws4_request" % (ACCESS, day, region),
        "X-Amz-Date": stamp,
        "X-Amz-Expires": str(expires),
        "X-Amz-SignedHeaders": "host",
    }
    canonical_query = "&".join("%s=%s" % (name, query[name]) for name in sorted(query))
    canonical = "GET\n%s\n%s\nhost:%s\n\nhost\nUNSIGNED-PAYLOAD" % (path, canonical_query, host)
    sts = "AWS4-HMAC-SHA256\n%s\n%s/%s/%s/s3/aws4_request\n%s" % (
        stamp,
        ACCESS,
        day,
        region,
        hashlib.sha256(canonical.encode()).hexdigest(),
    )
    key = hmac.new(("AWS4" + SECRET).encode(), day.encode(), hashlib.sha256).digest()
    key = hmac.new(key, region.encode(), hashlib.sha256).digest()
    key = hmac.new(key, b"s3", hashlib.sha256).digest()
    key = hmac.new(key, b"aws4_request", hashlib.sha256).digest()
    signature = hmac.new(key, sts.encode(), hashlib.sha256).hexdigest()
    return "https://%s%s?%s&X-Amz-Signature=%s" % (host, path, canonical_query, signature)


def test_profile_and_url_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["algorithm"] == "AWS4-HMAC-SHA256"
    assert front["expires"] == {"min": 1, "max": 604800}
    assert front["payload"] == "UNSIGNED-PAYLOAD"

    parsed = parse_url(presign())
    assert parsed["stage"] == "parse" and parsed["stages"] == ["parse"]
    assert parsed["bucket"] == "photos" and parsed["path"] == "/photos/cat.jpg"
    assert parsed["host"] == "photos.s3.amazonaws.com"
    assert parsed["query"]["X-Amz-SignedHeaders"] == "host"

    with pytest.raises(ValueError):
        parse_url(presign().replace("https://", "http://", 1))
    with pytest.raises(ValueError):
        parse_url(presign().replace("photos.s3.amazonaws.com", "evil.example.com", 1))


def test_bucket_and_path_rules():
    with pytest.raises(ValueError):
        parse_url(presign(bucket="Photos"))
    with pytest.raises(ValueError):
        parse_url(presign(bucket="a"))
    with pytest.raises(ValueError):
        parse_url(presign().replace("/photos/cat.jpg", "/photos/cat%2Ejpg", 1))
    with pytest.raises(ValueError):
        parse_url(presign().replace("X-Amz-Expires=3600", "X-Amz-Expires=3600&X-Amz-Extra=1", 1))

    served = parse_url(presign())
    assert served["bucket"] == "photos" and served["path"] == "/photos/cat.jpg"


def test_canonical_query_and_signature_exclusion():
    parsed = parse_url(presign())
    canonical = canonical_request(parsed)
    assert canonical["stage"] == "canonical" and canonical["stages"] == list(STAGES[:2])
    assert "X-Amz-Signature" not in canonical["canonical_query"]
    assert canonical["canonical_query"] == (
        "X-Amz-Algorithm=AWS4-HMAC-SHA256"
        "&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20261119%2Fus-east-1%2Fs3%2Faws4_request"
        "&X-Amz-Date=20261119T101500Z&X-Amz-Expires=3600&X-Amz-SignedHeaders=host"
    )
    assert canonical["canonical"].endswith("host\nUNSIGNED-PAYLOAD")
    assert canonical["expires"] == 3600

    signed = string_to_sign(canonical)
    assert signed["stage"] == "sign" and signed["stages"] == list(STAGES[:3])
    assert signed["string_to_sign"].startswith("AWS4-HMAC-SHA256\n20261119T101500Z\n")
    assert len(signing_key(SECRET, canonical["scope"])) == 32


def test_valid_url_is_accepted():
    out = run_presign({"url": presign(), "secret": SECRET, "now": NOW})
    assert out["state"] == "valid" and out["stage"] == "emit"
    assert out["stages"] == list(STAGES)
    assert out["reason"] == "signature_verified"
    assert out["audit"][0]["bucket"] == "photos"
    assert out["audit"][0]["path"] == "/photos/cat.jpg"
    assert out["audit"][0]["expires"] == 3600

    canonical = canonical_request(parse_url(presign()))
    verified = verify(string_to_sign(canonical), SECRET, "20261119T111500Z")
    assert verified["stage"] == "validate" and verified["stages"] == list(STAGES[:4])

    with pytest.raises(ValueError):
        canonical_request(parse_url(presign(expires=604801)))


def test_expiry_window_and_date_binding():
    out = run_presign({"url": presign(), "secret": SECRET, "now": "20261119T111501Z"})
    assert out["stage"] == "validate" and out["reason"] == "expired"
    assert out["stages"] == list(STAGES[:4]) and out["audit"] == []

    early = run_presign({"url": presign(), "secret": SECRET, "now": "20261119T101459Z"})
    assert early["reason"] == "not_yet_valid"

    wrong_secret = run_presign({"url": presign(), "secret": SECRET + "x", "now": NOW})
    assert wrong_secret["reason"] == "signature_mismatch"

    tampered = presign().replace("/photos/cat.jpg", "/photos/dog.jpg", 1)
    assert run_presign({"url": tampered, "secret": SECRET, "now": NOW})["reason"] == "signature_mismatch"

    skewed = presign(stamp="20261119T101500Z").replace(
        "%2F20261119%2F", "%2F20261120%2F", 1
    )
    assert run_presign({"url": skewed, "secret": SECRET, "now": NOW})["stage"] == "canonical"

    fabricated = audit(
        {
            "state": "valid",
            "stage": "validate",
            "stages": list(STAGES[:4]),
            "bucket": "photos",
            "path": "/photos/cat.jpg",
            "scope": {"access": ACCESS, "date": "20261119", "region": "us-east-1", "service": "s3"},
            "stamp": STAMP,
            "expires": 3600,
            "signature": "0" * 64,
            "audit": [],
        }
    )
    assert fabricated["audit"][0]["access"] == ACCESS