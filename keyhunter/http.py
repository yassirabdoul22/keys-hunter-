"""Petit client HTTP stdlib."""

import json
import urllib.error
import urllib.request


def http_request(url, headers=None, method="GET", data=None, timeout=15):
    hdrs = {"User-Agent": "keyhunter/2.0", "Accept": "*/*"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs, method=method, data=data)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            body = e.read().decode("utf-8", "replace")
        except Exception:
            body = ""
        return e.code, body
    except Exception as e:
        return None, str(e)


def http_get_json(url, headers=None):
    status, body = http_request(url, headers)
    if status == 200:
        try:
            return json.loads(body)
        except Exception:
            return None
    return None
