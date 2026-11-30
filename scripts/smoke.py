"""Run a real dummy upload/delete and authorization check over verified HTTPS."""
import argparse
import getpass
import hashlib
import http.cookiejar
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
import uuid


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('origin')
    p.add_argument('ca')
    p.add_argument('contributor')
    p.add_argument('reader')
    p.add_argument('--password-file', help='protected file with contributor and reader passwords on separate lines')
    p.add_argument('--deny-without-replica', action='store_true')
    a = p.parse_args()
    if a.password_file:
        with open(a.password_file, encoding='utf-8') as stream:
            pw1, pw2 = stream.read().splitlines()
    else:
        pw1, pw2 = (getpass.getpass(f'{user}: ') for user in [a.contributor, a.reader])
    sslctx = ssl.create_default_context(cafile=a.ca)

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    def client():
        return urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({}),
                                           urllib.request.HTTPSHandler(context=sslctx),
                                           urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def req(c, path, expected, data=None, typ=None):
        headers = {'Origin': a.origin}
        if typ:
            headers['Content-Type'] = typ
        request = urllib.request.Request(a.origin + path, data=data, headers=headers)
        try:
            response = c.open(request, timeout=20)
        except urllib.error.HTTPError as problem:
            response = problem
        with response:
            assert response.code in expected, (path, response.code, expected)
            return response.read(), response.headers

    def login(c, user, pw):
        req(c, '/login', {303}, urllib.parse.urlencode({'username': user, 'password': pw}).encode(),
            'application/x-www-form-urlencoded')

    contributor, reader = client(), client()
    login(contributor, a.contributor, pw1)
    login(reader, a.reader, pw2)
    marker = f'dcsm-smoke-{uuid.uuid4().hex}.txt'
    content = b'DCSM dummy file\n'
    boundary = uuid.uuid4().hex
    form = (f'--{boundary}\r\nContent-Disposition: form-data; name="label"\r\n\r\nConfidential\r\n'
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{marker}"\r\n'
            'Content-Type: text/plain\r\n\r\n').encode() + content + f'\r\n--{boundary}--\r\n'.encode()
    typ = 'multipart/form-data; boundary=' + boundary
    req(reader, '/upload', {403}, form, typ)
    if a.deny_without_replica:
        req(contributor, '/upload', {503}, form, typ)
        assert marker.encode() not in req(reader, '/', {200})[0]
        print('PASS: without a replica, upload fails and staging is invisible')
        return
    _, headers = req(contributor, '/upload', {303}, form, typ)
    listing, _ = req(reader, '/', {200})
    assert marker.encode() in listing, headers.get('Location')
    row = next((part for part in re.split(rb'</tr>|</li>|</article>', listing) if marker.encode() in part), b'')
    match = re.search(rb'(/files/[^" /]+/download)', row)
    if not match:
        raise AssertionError('download link not found in uploaded row')
    path = match.group(1).decode()
    downloaded, _ = req(reader, path, {200})
    assert downloaded == content, 'downloaded bytes differ'
    req(contributor, path.removesuffix('download') + 'delete', {200})
    req(contributor, path.removesuffix('download') + 'delete', {303}, b'')
    req(reader, path, {404})
    req(reader, '/logout', {303}, b'')
    print('PASS: HTTPS, login, reader upload denied, upload/download/delete/logout; SHA-256', hashlib.sha256(downloaded).hexdigest())


if __name__ == '__main__':
    main()
