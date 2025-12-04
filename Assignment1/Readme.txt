CSC 361 – Programming Assignment 1: Web Tester
Author: Manraj Minhas (V00998047)

What this does (in plain English)
---------------------------------
A tiny Python client that:
- Checks the hostname is valid (per the rubric message).
- Makes an HTTP/1.1 GET over TCP (or TLS for https).
- Follows redirects (301/302/303/307/308).
- Detects HTTP/2 (via TLS ALPN).
- Lists cookies from Set-Cookie (name, expires, domain).
- Flags password-protected pages (HTTP 401).

How to run (on linux.csc.uvic.ca)
---------------------------------
Requires: Python 3 (standard lib only)

Files:
- WebTester.py
- README.txt (this file)

Usage:
  python3 WebTester.py <URL>

Input tips:
- You can pass a full URL (http:// or https://).
- Bare host is okay (treated as http://<host>/), e.g., `www.google.ca`.

Examples:
  python3 WebTester.py www.google.ca
  python3 WebTester.py http://google.ca
  python3 WebTester.py https://httpbin.org/basic-auth/user/passwd
  python3 WebTester.py http://neverssl.com/
  python3 WebTester.py http://docs.engr.uvic.ca/docs/

What you’ll see
---------------
Example structure:
  website: <final host>
  1. Supports http2: yes|no
  2. List of Cookies:
     cookie name: <name>[, expires time: <...>][, domain name: <...>]
     ...
  3. Password-protected: yes|no

Quick tests (good coverage)
---------------------------
# Redirects + cookies + HTTP/2
python3 WebTester.py http://google.ca

# Password-protected (401 without creds)
python3 WebTester.py https://httpbin.org/basic-auth/user/passwd

# HTTP-only site (confirms no forced HTTPS)
python3 WebTester.py http://neverssl.com/

# Invalid hostname (exact rubric message)
python3 WebTester.py www.uvicc
# Expect: Error: Invalid hostname www.uvicc.

Notes / gotchas
---------------
- Browsers often auto-upgrade HTTP→HTTPS and can block HTTP-only sites.
  The client respects whatever scheme you pass (use http:// explicitly for HTTP-only).
- On Sep 22, 2025, from linux203, http://docs.engr.uvic.ca/docs/ timed out
  (ICMP/TCP:80 not reachable). If reachable in the grader’s environment, the client
  will report "Password-protected: yes" (401). The behavior is verifiable with:
    https://httpbin.org/basic-auth/user/passwd


