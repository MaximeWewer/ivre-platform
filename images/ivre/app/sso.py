"""Single sign-on with a JWT added by an authenticating reverse proxy.

Off unless these variables are set:

    IVRE_JWT_JWKS_URL     public keys of the proxy
    IVRE_JWT_ISSUER       expected "iss" claim
    IVRE_JWT_AUDIENCE     expected "aud" claim
    IVRE_JWT_ROLES        roles of the proxy allowed in, comma separated

Optional:
    IVRE_JWT_ADMIN_ROLES  roles of the proxy that make an administrator of IVRE
    IVRE_JWT_HEADER       header that holds the token, "Teleport-Jwt-Assertion" by default
    IVRE_JWT_USER_CLAIM   "username" by default
    IVRE_JWT_ROLES_CLAIM  "roles" by default

When on, a request needs a valid token or an API key of IVRE. Accounts are
created at the first login and their rights follow the proxy.
"""

import logging
import os
import re
import time

import jwt

ALGORITHMS = ['ES256', 'RS256']
REQUIRED = ('IVRE_JWT_JWKS_URL', 'IVRE_JWT_ISSUER', 'IVRE_JWT_AUDIENCE', 'IVRE_JWT_ROLES')
REGEX_USER = re.compile(r'[a-z0-9][a-z0-9._@+-]{0,127}')
# Seconds during which the rights of a user are not written again.
SYNC_PERIOD = 60

logger = logging.getLogger('ivre.sso')


class AccessRefused(Exception):
    pass


def split(value):
    return {item.strip() for item in (value or '').split(',') if item.strip()}


def enabled(env=os.environ):
    present = [name for name in REQUIRED if env.get(name)]
    if present and len(present) != len(REQUIRED):
        raise ValueError(f'single sign-on needs all of: {", ".join(REQUIRED)}')
    if present and not env.get('IVRE_WEB_SECRET'):
        raise ValueError('single sign-on needs IVRE_WEB_SECRET')
    return bool(present)


class JWTAuth:
    def __init__(self, env=os.environ):
        self.issuer = env['IVRE_JWT_ISSUER']
        self.audience = env['IVRE_JWT_AUDIENCE']
        self.roles = split(env['IVRE_JWT_ROLES'])
        self.admin_roles = split(env.get('IVRE_JWT_ADMIN_ROLES'))
        header = env.get('IVRE_JWT_HEADER') or 'Teleport-Jwt-Assertion'
        self.environ_key = 'HTTP_' + header.upper().replace('-', '_')
        self.user_claim = env.get('IVRE_JWT_USER_CLAIM') or 'username'
        self.roles_claim = env.get('IVRE_JWT_ROLES_CLAIM') or 'roles'
        self.keys = jwt.PyJWKClient(env['IVRE_JWT_JWKS_URL'], timeout=5)
        self.synced = {}

    def get_claims(self, token):
        if jwt.get_unverified_header(token).get('kid'):
            keys = [self.keys.get_signing_key_from_jwt(token)]
        else:
            # Some proxies do not name their key.
            keys = self.keys.get_jwk_set().keys
        for key in keys:
            try:
                return jwt.decode(token, key, algorithms=ALGORITHMS, issuer=self.issuer, audience=self.audience,
                                  leeway=30, options={'require': ['exp', 'iss', 'aud']})
            except jwt.InvalidSignatureError:
                continue
        raise jwt.InvalidSignatureError('unknown key')

    def get_user(self, token):
        """Name of the user of a token, and whether the proxy makes them an administrator."""
        claims = self.get_claims(token)
        user = str(claims.get(self.user_claim) or '').lower()
        if not REGEX_USER.fullmatch(user):
            raise AccessRefused('invalid username')
        names = claims.get(self.roles_claim) or []
        names = {names} if isinstance(names, str) else set(names)
        if not names & (self.roles | self.admin_roles):
            raise AccessRefused('no role in IVRE')
        return user, bool(names & self.admin_roles)

    def sync(self, user, is_admin):
        """Create the account at the first login, then follow the rights given by the proxy."""
        from ivre.db import db  # pylint: disable=import-outside-toplevel

        now = time.monotonic()
        known = self.synced.get(user)
        if known and known[0] == is_admin and now - known[1] < SYNC_PERIOD:
            return
        account = db.auth.ensure_remote_user(user)
        if not account.get('is_active'):
            raise AccessRefused('user disabled')
        if bool(account.get('is_admin')) != is_admin:
            db.auth.update_user(user, is_admin=is_admin)
            logger.info('%s: administrator: %s', user, is_admin)
        self.synced[user] = (is_admin, now)


class Middleware:
    """Set REMOTE_USER from the token of the proxy, never from the client."""

    def __init__(self, app, auth=None):
        self.app = app
        self.auth = auth

    def __call__(self, environ, start_response):
        environ.pop('REMOTE_USER', None)
        if self.auth is None:
            return self.app(environ, start_response)
        token = environ.get(self.auth.environ_key)
        if not token:
            if environ.get('HTTP_X_API_KEY') or environ.get('HTTP_AUTHORIZATION', '').startswith('Bearer '):
                # Checked by IVRE.
                return self.app(environ, start_response)
            return refuse(start_response, '401 Unauthorized', 'authentication required')
        try:
            user, is_admin = self.auth.get_user(token)
            self.auth.sync(user, is_admin)
        except (jwt.PyJWTError, AccessRefused) as error:
            logger.warning('access refused: %s', error)
            return refuse(start_response, '403 Forbidden', 'access refused')
        environ['REMOTE_USER'] = user
        return self.app(environ, start_response)


def refuse(start_response, status, message):
    body = message.encode()
    start_response(status, [('Content-Type', 'text/plain'), ('Content-Length', str(len(body)))])
    return [body]
