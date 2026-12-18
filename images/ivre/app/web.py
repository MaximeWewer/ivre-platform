"""WSGI application: the web interface of IVRE and its static files.

    /healthz    answers without authentication, for the probes
    /cgi/       API of IVRE
    /           static files
"""

import logging

# Registers the static routes on the default application of bottle.
import ivre.tools.httpd  # noqa: F401  pylint: disable=unused-import
from bottle import default_app
from ivre.web import app as webapp

import sso

logging.basicConfig(level=logging.INFO, format='%(asctime)s %(name)s %(levelname)s %(message)s')

# The interface asks the IVRE web site for the last version: keep the browser on this server.
SECURITY_HEADERS = [
    ('Content-Security-Policy', "default-src 'self' 'unsafe-inline' 'unsafe-eval' data: blob:; frame-ancestors 'self'"),
    ('X-Content-Type-Options', 'nosniff'),
    ('Referrer-Policy', 'same-origin'),
]


def healthy():
    from ivre.db import db  # pylint: disable=import-outside-toplevel

    db.view.db.command('ping')


class Front:
    def __init__(self, app):
        self.app = app

    def __call__(self, environ, start_response):
        if environ.get('PATH_INFO') == '/healthz':
            try:
                healthy()
            except Exception:  # pylint: disable=broad-exception-caught
                logging.getLogger('ivre.web').exception('database unreachable')
                return sso.refuse(start_response, '503 Service Unavailable', 'database unreachable')
            return sso.refuse(start_response, '200 OK', 'ok')

        def respond(status, headers, exc_info=None):
            names = {name.lower() for name, _ in headers}
            headers = headers + [(name, value) for name, value in SECURITY_HEADERS if name.lower() not in names]
            return start_response(status, headers, exc_info)

        return self.app(environ, respond)


def build():
    static = default_app()
    try:  # bottle 0.13 mounts WSGI applications this way.
        static._mount_wsgi('/cgi/', webapp.application)  # pylint: disable=protected-access
    except AttributeError:
        static.mount('/cgi/', webapp.application)
    auth = sso.JWTAuth() if sso.enabled() else None
    return Front(sso.Middleware(static, auth))


application = build()
