#!/usr/bin/env python3
"""A scripted browser for the sign-in steps of the flow examples, so CI can run them without a person.

It follows redirects with a cookie jar, fills in the Keycloak login form, and optionally accepts a consent
page. It stops when a redirect points at --stop-prefix (for example an OAuth client's redirect URI that is
not running) or when a page is neither a redirect nor a form it knows. It prints one JSON object:
  {"status": <last HTTP status>, "url": <last URL>, "location": <stop URL or "">, "body": <last body>}

The Keycloak host name keycloak.keycloak.svc.cluster.local resolves to 127.0.0.1 here, the same as the
/etc/hosts line the READMEs ask you to add, so the Keycloak port-forward on localhost:8080 serves it.

Usage: browser.py <url> [--user U --password P] [--stop-prefix URL] [--cookies FILE] [--accept-consent]
                  [--method POST --data k=v&...]
"""
import argparse
import html
import http.cookiejar
import json
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request

ALIASES = {"keycloak.keycloak.svc.cluster.local": "127.0.0.1"}
_orig = socket.getaddrinfo


def _getaddrinfo(host, *a, **k):
    return _orig(ALIASES.get(host, host), *a, **k)


socket.getaddrinfo = _getaddrinfo


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def forms(page):
    out = []
    for m in re.finditer(r"<form\b([^>]*)>(.*?)</form>", page, re.S | re.I):
        attrs, inner = m.group(1), m.group(2)
        action = re.search(r'action="([^"]*)"', attrs)
        method = re.search(r'method="([^"]*)"', attrs, re.I)
        fid = re.search(r'id="([^"]*)"', attrs)
        fields = {}
        for inp in re.finditer(r"<input\b([^>]*)>", inner, re.I):
            ia = inp.group(1)
            n = re.search(r'name="([^"]*)"', ia)
            v = re.search(r'value="([^"]*)"', ia)
            t = re.search(r'type="([^"]*)"', ia, re.I)
            if n and (not t or t.group(1).lower() not in ("submit", "button", "image")):
                fields[html.unescape(n.group(1))] = html.unescape(v.group(1)) if v else ""
        buttons = []
        for b in re.finditer(r"<(?:button|input)\b([^>]*)>", inner, re.I):
            ba = b.group(1)
            t = re.search(r'type="([^"]*)"', ba, re.I)
            if t and t.group(1).lower() != "submit":
                continue
            n = re.search(r'name="([^"]*)"', ba)
            v = re.search(r'value="([^"]*)"', ba)
            if n:
                buttons.append((html.unescape(n.group(1)), html.unescape(v.group(1)) if v else ""))
        out.append({"id": fid.group(1) if fid else "", "action": html.unescape(action.group(1)) if action else "",
                    "method": (method.group(1) if method else "GET").upper(), "fields": fields, "buttons": buttons})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--user")
    ap.add_argument("--password")
    ap.add_argument("--stop-prefix", default="")
    ap.add_argument("--cookies", default="")
    ap.add_argument("--accept-consent", action="store_true")
    ap.add_argument("--method", default="GET")
    ap.add_argument("--data", default="")
    a = ap.parse_args()

    jar = http.cookiejar.MozillaCookieJar(a.cookies) if a.cookies else http.cookiejar.CookieJar()
    if a.cookies:
        try:
            jar.load(ignore_discard=True, ignore_expires=True)
        except (OSError, http.cookiejar.LoadError):
            pass
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect())

    url, method, data = a.url, a.method.upper(), (a.data.encode() if a.data else None)
    status, body, location, logged_in, consented = 0, "", "", False, False
    hops = []  # status and URL without query string, for diagnosing redirect loops
    for _ in range(40):
        req = urllib.request.Request(url, data=data if method == "POST" else None, method=method)
        if method == "POST":
            req.add_header("Content-Type", "application/x-www-form-urlencoded")
        try:
            resp = opener.open(req, timeout=30)
            status, headers, body = resp.status, resp.headers, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            status, headers, body = e.code, e.headers, e.read().decode("utf-8", "replace")
        hops.append("%s %s %s" % (status, method, url.split("?", 1)[0]))
        if 300 <= status < 400 and headers.get("Location"):
            nxt = urllib.parse.urljoin(url, headers["Location"])
            if a.stop_prefix and nxt.startswith(a.stop_prefix):
                location = nxt
                break
            url, method, data = nxt, "GET", None
            continue
        fs = forms(body) if "<form" in body.lower() else []
        login = next((f for f in fs if f["id"] == "kc-form-login" or "password" in f["fields"]), None)
        if login and a.user and not logged_in:
            fields = dict(login["fields"])
            fields.update({"username": a.user, "password": a.password or ""})
            url = urllib.parse.urljoin(url, login["action"])
            method, data, logged_in = "POST", urllib.parse.urlencode(fields).encode(), True
            continue
        if fs and a.accept_consent and not consented and not login:
            f = fs[0]
            fields = dict(f["fields"])
            pick = next((b for b in f["buttons"] if re.search(r"accept|allow|continue|approve|yes", b[0] + " " + b[1], re.I)), None)
            if pick:
                fields[pick[0]] = pick[1]
            url = urllib.parse.urljoin(url, f["action"] or url)
            method, data, consented = f["method"], urllib.parse.urlencode(fields).encode(), True
            if method == "GET":
                url = url + ("&" if "?" in url else "?") + data.decode()
                data = None
            continue
        break
    if a.cookies:
        jar.save(ignore_discard=True, ignore_expires=True)
    print(json.dumps({"status": status, "url": url, "location": location, "hops": hops[-12:], "body": body[:4000]}))


if __name__ == "__main__":
    main()
