#!/usr/bin/env python3

import sys
import socket
import ssl
from urllib.parse import urlparse, urljoin

# --- Helper Functions ---

def parse_url(url_string):
    # Prepend 'http://' if no scheme is present to aid parsing
    if '://' not in url_string:
        url_string = 'http://' + url_string

    parsed = urlparse(url_string)
    scheme = parsed.scheme
    host = parsed.hostname

    # Determine port based on scheme if not specified
    if parsed.port:
        port = parsed.port
    elif scheme == 'https':
        port = 443
    else:  # default to http
        port = 80

    # Default path to '/' if it's empty
    path = parsed.path if parsed.path else '/'

    return scheme, host, port, path

def make_http_request(host, port, path, is_https):
    s = None
    try:
        # Create a standard TCP socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(10)  # a bit more generous

        # Wrap the socket with SSL if the request is for HTTPS
        if is_https:
            context = ssl.create_default_context()
            s = context.wrap_socket(sock, server_hostname=host)
        else:
            s = sock

        s.connect((host, port))

        # Construct the HTTP GET request
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Connection: close\r\n"  # Tell server to close connection after response
            f"User-Agent: CSC361-WebTester/1.0\r\n"
            f"\r\n"
        )

        s.sendall(request.encode('utf-8'))

        # Receive the response in chunks until the connection is closed
        response_parts = []
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            response_parts.append(chunk)

        # Join the chunks and decode, ignoring potential body encoding errors
        response = b"".join(response_parts).decode('utf-8', errors='ignore')

        # Split the response into headers and body
        try:
            header_text, body = response.split('\r\n\r\n', 1)
        except ValueError:
            header_text, body = response, ""  # In case there's no body
        return header_text, body, None

    except (socket.timeout, ConnectionRefusedError, OSError) as e:
        return None, None, e
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass

def parse_headers(header_text):
    if not header_text:
        return None, {}

    lines = header_text.split('\r\n')
    status_line = lines[0]
    headers = {}

    for line in lines[1:]:
        if ': ' in line:
            key, value = line.split(': ', 1)
            # To handle multiple 'Set-Cookie' headers, store values in a list
            if key in headers:
                if isinstance(headers[key], list):
                    headers[key].append(value)
                else:
                    headers[key] = [headers[key], value]
            else:
                headers[key] = value
    return status_line, headers

# --- Core Logic Functions ---

def check_http2_support(host):
    try:
        # Create a standard TCP socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)

        # Create an SSL context and specify ALPN protocols ('h2' for HTTP/2)
        context = ssl.create_default_context()
        try:
            context.set_alpn_protocols(['h2', 'http/1.1'])
        except NotImplementedError:
            # Older OpenSSL without ALPN support
            pass

        # Wrap the socket with SSL for the handshake
        wrapped_socket = context.wrap_socket(sock, server_hostname=host)
        wrapped_socket.connect((host, 443))

        # Check the protocol negotiated via ALPN
        negotiated_protocol = None
        try:
            negotiated_protocol = wrapped_socket.selected_alpn_protocol()
        finally:
            wrapped_socket.close()

        return negotiated_protocol == 'h2'

    except (ssl.SSLError, socket.timeout, ConnectionRefusedError, OSError):
        # If any error occurs (e.g., server doesn't support HTTPS on 443),
        # assume it does not support HTTP/2.
        return False

def find_cookies(headers):
    cookies = []
    if 'Set-Cookie' not in headers:
        return cookies

    # Ensure 'Set-Cookie' value is a list to handle single or multiple cookies
    cookie_headers = headers['Set-Cookie']
    if not isinstance(cookie_headers, list):
        cookie_headers = [cookie_headers]

    for cookie_string in cookie_headers:
        parts = cookie_string.split(';')
        cookie_info = {}

        # The first part is always the name=value pair
        name_value = parts[0].strip()
        if '=' in name_value:
            cookie_info['name'] = name_value.split('=', 1)[0]
        else:
            cookie_info['name'] = name_value  # Handle cookies with no value

        # Check other parts for 'expires' and 'domain'
        for part in parts[1:]:
            part = part.strip()
            if part.lower().startswith('expires='):
                cookie_info['expires'] = part.split('=', 1)[1]
            elif part.lower().startswith('domain='):
                cookie_info['domain'] = part.split('=', 1)[1]

        cookies.append(cookie_info)

    return cookies

def check_password_protected(status_line, headers):
    if status_line and ' 401 ' in status_line:
        return True
    if 'WWW-Authenticate' in headers:
        return True
    return False

# --- Main Execution ---

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 WebTester.py <URL>")
        sys.exit(1)

    initial_url = sys.argv[1]

    # 1) Error Handling: Validate hostname per rubric (exact message)
    if '://' in initial_url:
        temp_host = urlparse(initial_url).hostname
    else:
        temp_host = urlparse('//' + initial_url).hostname

    if not temp_host:
        print(f"Error: Invalid URL format '{initial_url}'.")
        sys.exit(1)

    try:
        socket.gethostbyname(temp_host)
    except socket.gaierror:
        # Exact message expected by the rubric
        print(f"Error: Invalid hostname {temp_host}.")
        sys.exit(1)

    # --- Follow Redirects (with HTTPS fallback if user omitted scheme) ---
    current_url = initial_url
    max_redirects = 5
    final_headers = {}
    final_status_line = ""
    user_supplied_scheme = '://' in initial_url

    for _ in range(max_redirects):
        scheme, host, port, path = parse_url(current_url)
        is_https = (scheme == 'https')

        header_text, _, err = make_http_request(host, port, path, is_https)

        # If request failed AND user did not specify scheme AND we tried http, retry once over https
        if header_text is None and err is not None and not user_supplied_scheme and not is_https:
            https_url = f"https://{host}{path}"
            header_text, _, err = make_http_request(host, 443, path, True)
            if header_text is None:
                print(f"Error making request to {host}:{port}: {err}")
                print(f"Failed HTTPS fallback for {https_url}")
                sys.exit(1)
            else:
                # Use HTTPS URL going forward so relative redirects resolve correctly
                current_url = https_url

        if header_text is None:
            print(f"Error making request to {host}:{port}: {err}")
            print(f"Failed to get a valid response from {current_url}")
            sys.exit(1)

        status_line, headers = parse_headers(header_text)
        if not status_line:
            print(f"Failed to parse a valid response from {current_url}")
            sys.exit(1)

        # Parse status code safely
        try:
            status_code = int(status_line.split()[1])
        except (IndexError, ValueError):
            print(f"Failed to parse status code from response at {current_url}")
            sys.exit(1)

        # Handle redirects: 301/302/303/307/308
        if status_code in [301, 302, 303, 307, 308] and 'Location' in headers:
            loc = headers['Location']
            # Resolve relative against the current URL (with scheme if needed)
            base = current_url if '://' in current_url else f"{scheme}://{host}{path}"
            current_url = urljoin(base, loc)
            print(f"Redirected to: {current_url}")
            continue
        else:
            # Not a redirect, so this is our final response
            final_status_line = status_line
            final_headers = headers
            break
    else:
        print(f"Error: Exceeded maximum redirects ({max_redirects}).")
        sys.exit(1)

    # --- Perform Analyses on the Final Response ---
    # Use the final URL's host for report + HTTP/2 check
    final_parsed = urlparse(current_url if '://' in current_url else ('https://' + current_url))
    report_host = final_parsed.hostname or temp_host

    # 2) Check for HTTP/2 support on the final host
    supports_http2 = check_http2_support(report_host)

    # 3) List Cookies
    cookies_found = find_cookies(final_headers)

    # 4) Check for Password Protection
    is_password_protected = check_password_protected(final_status_line, final_headers)

    # --- Print Final Report ---
    print("\n--- Final Report ---")
    print(f"website: {report_host}")
    print(f"1. Supports http2: {'yes' if supports_http2 else 'no'}")

    print("2. List of Cookies:")
    if not cookies_found:
        print("   No cookies found.")
    else:
        for cookie in cookies_found:
            parts = [f"cookie name: {cookie.get('name', 'N/A')}"]
            if 'expires' in cookie:
                parts.append(f"expires time: {cookie['expires']}")
            if 'domain' in cookie:
                parts.append(f"domain name: {cookie['domain']}")
            print("   " + ", ".join(parts))

    print(f"3. Password-protected: {'yes' if is_password_protected else 'no'}")