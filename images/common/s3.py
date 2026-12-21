"""Minimal S3 client (signature V4, path-style addressing), standard library only.

Settings come from the environment:

    S3_ENDPOINT      https://s3.example.com
    S3_BUCKET        bucket name
    S3_REGION        "us-east-1" by default
    S3_ACCESS_KEY    access key
    S3_SECRET_KEY    secret key
    S3_ATTEMPTS      tries per request, 8 by default (server and network errors only)
"""

import datetime
import hashlib
import hmac
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

EMPTY_SHA256 = hashlib.sha256(b'').hexdigest()


class S3Error(Exception):
    def __init__(self, message, transient=False):
        super().__init__(message)
        self.transient = transient


def _sign(key, message):
    return hmac.new(key, message.encode(), hashlib.sha256).digest()


class Bucket:
    def __init__(self, env=os.environ):
        missing = [name for name in ('S3_ENDPOINT', 'S3_BUCKET', 'S3_ACCESS_KEY', 'S3_SECRET_KEY') if not env.get(name)]
        if missing:
            raise S3Error(f'missing settings: {", ".join(missing)}')
        endpoint = urllib.parse.urlsplit(env['S3_ENDPOINT'])
        if endpoint.scheme not in ('http', 'https') or not endpoint.netloc:
            raise S3Error('S3_ENDPOINT: invalid URL')
        self.scheme = endpoint.scheme
        self.host = endpoint.netloc
        self.bucket = env['S3_BUCKET']
        self.region = env.get('S3_REGION') or 'us-east-1'
        self.access_key = env['S3_ACCESS_KEY']
        self.secret_key = env['S3_SECRET_KEY']
        self.timeout = int(env.get('S3_TIMEOUT') or 60)
        self.attempts = max(1, int(env.get('S3_ATTEMPTS') or 8))

    def _request(self, method, key='', query=None, body=b''):
        """Send a request, again after 2, 4, 8... seconds (60 at most) on a server or network error."""
        for attempt in range(1, self.attempts + 1):
            try:
                return self._send(method, key, query, body)
            except S3Error as error:
                if not error.transient or attempt == self.attempts:
                    raise
            time.sleep(min(2 ** attempt, 60))

    def _send(self, method, key, query, body):
        now = datetime.datetime.now(datetime.timezone.utc)
        amz_date = now.strftime('%Y%m%dT%H%M%SZ')
        day = now.strftime('%Y%m%d')
        path = '/' + urllib.parse.quote(f'{self.bucket}/{key}' if key else self.bucket, safe='/-_.~')
        canonical_query = '&'.join(
            f'{urllib.parse.quote(k, safe="-_.~")}={urllib.parse.quote(str(v), safe="-_.~")}'
            for k, v in sorted((query or {}).items()))
        payload_hash = hashlib.sha256(body).hexdigest() if body else EMPTY_SHA256
        headers = {'host': self.host, 'x-amz-content-sha256': payload_hash, 'x-amz-date': amz_date}
        signed = ';'.join(sorted(headers))
        canonical = '\n'.join([method, path, canonical_query,
                               ''.join(f'{name}:{headers[name]}\n' for name in sorted(headers)),
                               signed, payload_hash])
        scope = f'{day}/{self.region}/s3/aws4_request'
        to_sign = '\n'.join(['AWS4-HMAC-SHA256', amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
        key_bytes = ('AWS4' + self.secret_key).encode()
        for part in (day, self.region, 's3', 'aws4_request'):
            key_bytes = _sign(key_bytes, part)
        signature = hmac.new(key_bytes, to_sign.encode(), hashlib.sha256).hexdigest()
        headers['authorization'] = (f'AWS4-HMAC-SHA256 Credential={self.access_key}/{scope}, '
                                    f'SignedHeaders={signed}, Signature={signature}')
        url = f'{self.scheme}://{self.host}{path}' + (f'?{canonical_query}' if canonical_query else '')
        request = urllib.request.Request(url, data=body or None, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # nosec B310: scheme checked
                return response.read()
        except urllib.error.HTTPError as error:
            raise S3Error(f'{method} {key or "bucket"}: HTTP {error.code}',
                          transient=error.code == 429 or error.code >= 500) from None
        except (urllib.error.URLError, OSError) as error:
            raise S3Error(f'{method} {key or "bucket"}: {getattr(error, "reason", error)}',
                          transient=True) from None

    def list(self, prefix=''):
        """Keys under a prefix, in lexical order."""
        keys = []
        token = None
        while True:
            query = {'list-type': '2', 'prefix': prefix}
            if token:
                query['continuation-token'] = token
            root = ET.fromstring(self._request('GET', query=query))  # nosec B314: answer of the configured endpoint
            namespace = root.tag.partition('}')[0] + '}' if root.tag.startswith('{') else ''
            keys.extend(node.findtext(f'{namespace}Key') for node in root.iter(f'{namespace}Contents'))
            token = root.findtext(f'{namespace}NextContinuationToken')
            if not token:
                return sorted(keys)

    def get(self, key):
        return self._request('GET', key)

    def put(self, key, body):
        self._request('PUT', key, body=body)

    def delete(self, key):
        self._request('DELETE', key)
