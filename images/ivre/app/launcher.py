#!/usr/bin/python3
"""Entry point of the image.

    launcher.py web             web interface, on port 8080 (IVRE_WEB_BIND, IVRE_WEB_WORKERS)
    launcher.py init            create the missing indexes; never deletes data
    launcher.py import          import the new scan results, see importer.py
    launcher.py ivre <args>     any command of IVRE
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PURPOSES = ('nmap', 'view', 'passive', 'auth')


def web():
    workers = os.environ.get('IVRE_WEB_WORKERS') or '2'
    bind = os.environ.get('IVRE_WEB_BIND') or '0.0.0.0:8080'  # nosec B104: the container only holds this service
    os.execv(sys.executable, [  # nosec B606: fixed command
        sys.executable, '-m', 'gunicorn',
        '--chdir', HERE,
        '--bind', bind,
        '--workers', workers,
        '--worker-class', 'gthread',
        '--threads', '4',
        '--worker-tmp-dir', '/dev/shm',  # nosec B108: recommended by gunicorn in containers
        '--timeout', '120',
        '--max-requests', '2000',
        '--max-requests-jitter', '100',
        '--access-logfile', '-',
        'web:application',
    ])


def init():
    from ivre.db import db  # pylint: disable=import-outside-toplevel

    for purpose in PURPOSES:
        backend = getattr(db, purpose, None)
        if backend is None or not hasattr(backend, 'ensure_indexes'):
            continue
        backend.ensure_indexes()
        print(f'{purpose}: indexes ready', flush=True)


def ivre(args):
    from ivre.cli import main  # pylint: disable=import-outside-toplevel

    sys.argv = ['ivre', *args]
    main()


def main():
    command = sys.argv[1] if len(sys.argv) > 1 else ''
    if command == 'web':
        web()
    elif command == 'init':
        init()
    elif command == 'import':
        import importer  # pylint: disable=import-outside-toplevel

        sys.exit(importer.main(sys.argv[2:]))
    elif command == 'ivre':
        ivre(sys.argv[2:])
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    main()
