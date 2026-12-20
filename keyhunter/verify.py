"""Vérification live des clés trouvées."""

import base64
import datetime
import hashlib
import hmac
import json

from .http import http_request


def verify_stripe(key):
    auth = base64.b64encode((key + ":").encode()).decode()
    status, body = http_request("https://api.stripe.com/v1/account",
                                {"Authorization": "Basic " + auth})
    return status == 200, body[:150]


def verify_github(tok):
    status, body = http_request("https://api.github.com/user",
                                {"Authorization": "Bearer " + tok,
                                 "Accept": "application/vnd.github+json"})
    return status == 200, body[:150]


def verify_slack(tok):
    status, body = http_request("https://slack.com/api/auth.test",
                                {"Authorization": "Bearer " + tok})
    return status == 200 and '"ok":true' in body, body[:150]


def verify_google_maps(key):
    status, body = http_request(
        f"https://maps.googleapis.com/maps/api/geocode/json?address=test&key={key}")
    return status == 200 and '"status":"OK"' in body, body[:150]


def verify_openai(key):
    status, body = http_request("https://api.openai.com/v1/models",
                                {"Authorization": "Bearer " + key})
    return status == 200, body[:150]


def verify_gitlab(tok):
    status, body = http_request("https://gitlab.com/api/v4/user",
                                {"PRIVATE-TOKEN": tok})
    return status == 200, body[:150]


def verify_npm(tok):
    status, body = http_request("https://registry.npmjs.org/-/whoami",
                                {"Authorization": "Bearer " + tok})
    return status == 200, body[:150]


def aws_sts_call(access_key, secret_key, region="us-east-1"):
    host = "sts.amazonaws.com"
    endpoint = "https://sts.amazonaws.com/"
    amzdate = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    datestamp = amzdate[:8]
    payload_hash = hashlib.sha256(b"").hexdigest()
    canonical_headers = f"host:{host}\nx-amz-date:{amzdate}\n"
    signed_headers = "host;x-amz-date"
    canonical_request = (
        f"GET /\nAction=GetCallerIdentity&Version=2011-06-15\n"
        f"{canonical_headers}\n{signed_headers}\n{payload_hash}"
    )
    credential_scope = f"{datestamp}/{region}/sts/aws4_request"
    string_to_sign = (
        f"AWS4-HMAC-SHA256\n{amzdate}\n{credential_scope}\n"
        + hashlib.sha256(canonical_request.encode()).hexdigest()
    )

    def sign(key, msg):
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()

    k = sign(("AWS4" + secret_key).encode(), datestamp)
    k = sign(k, region)
    k = sign(k, "sts")
    k = sign(k, "aws4_request")
    signature = hmac.new(k, string_to_sign.encode(), hashlib.sha256).hexdigest()
    auth = (f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}")
    status, body = http_request(endpoint, {"Authorization": auth, "x-amz-date": amzdate})
    return status == 200 and "GetCallerIdentityResponse" in body, body[:200]


def verify_finding(f):
    det, sec = f["detector"], f["secret"]
    if det.startswith("stripe"):
        return verify_stripe(sec)
    if det.startswith("github"):
        return verify_github(sec)
    if det == "slack-webhook-url":
        return None, "webhook URLs not auto-verified (POST to test)"
    if det.startswith("slack"):
        return verify_slack(sec)
    if det == "google-api-key":
        return verify_google_maps(sec)
    if det.startswith("openai"):
        return verify_openai(sec)
    if det == "gitlab-pat":
        return verify_gitlab(sec)
    if det == "npm-token":
        return verify_npm(sec)
    if det == "aws-access-key-id":
        return None, "needs paired aws-secret-access-key for SigV4 check"
    return None, f"no verifier for {det}"


def verify_all(findings):
    aws_secrets = {}
    for f in findings:
        if f["detector"] == "aws-secret-access-key":
            key = json.dumps(f["source"], sort_keys=True)
            aws_secrets.setdefault(key, []).append(f["secret"])
    for f in findings:
        det, sec = f["detector"], f["secret"]
        if det == "aws-access-key-id":
            key = json.dumps(f["source"], sort_keys=True)
            secret = aws_secrets.get(key, [None])[0]
            if secret:
                f["verified"], f["verify_detail"] = aws_sts_call(sec, secret)
            else:
                f["verified"], f["verify_detail"] = None, "no paired secret in same source"
        else:
            f["verified"], f["verify_detail"] = verify_finding(f)
    return findings
