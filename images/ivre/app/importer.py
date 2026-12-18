"""Import the scan results left in a bucket, or in a directory, into IVRE.

A scanner writes one run under runs/<run>/ and ends with manifest.json:

    {"version": 1, "run": "20260101T000000Z", "source": "scanner", "categories": ["lab"],
     "files": [{"name": "nmap.xml", "sha256": "...", "size": 1234}]}

A run without manifest is not finished and is left alone. The bucket is only
read: the imported runs are remembered in the database.

Settings:
    S3_*                see s3.py
    IVRE_IMPORT_DIR     read this directory instead of a bucket
    IVRE_VIEW_RUNS      number of last runs of each source shown in the view, 1 by default
    IVRE_KEEP_DAYS      days of scan history kept, 90 by default, 0 to keep everything
"""

import datetime
import hashlib
import json
import logging
import os
import re
import subprocess  # nosec B404: fixed command, no shell
import sys
import tempfile

import s3

PREFIX = 'runs/'
MANIFEST = 'manifest.json'
REGEX_RUN = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')
REGEX_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')
REGEX_LABEL = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,63}')
COLLECTION = 'platform_imports'

logger = logging.getLogger('ivre.import')


class InvalidRun(Exception):
    pass


class Directory:
    """Same layout as the bucket, on disk."""

    def __init__(self, root):
        self.root = os.path.realpath(root)

    def list(self, prefix=''):
        keys = []
        for folder, _, names in os.walk(self.root):
            for name in names:
                key = os.path.relpath(os.path.join(folder, name), self.root)
                if key.startswith(prefix):
                    keys.append(key)
        return sorted(keys)

    def get(self, key):
        path = os.path.realpath(os.path.join(self.root, key))
        if not path.startswith(self.root + os.sep):
            raise InvalidRun(f'path outside of the directory: {key}')
        with open(path, 'rb') as handle:
            return handle.read()


def ivre(*args):
    """Run a command of IVRE."""
    command = [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'launcher.py'), 'ivre', *args]
    result = subprocess.run(command, check=False, capture_output=True, text=True)  # nosec B603
    if result.returncode:
        raise RuntimeError(f'ivre {args[0]}: {result.stderr.strip()[-2000:]}')
    return result.stderr.strip().splitlines()[-1:] or ['']


def read_manifest(store, run):
    if not REGEX_RUN.fullmatch(run):
        raise InvalidRun('invalid run name')
    try:
        manifest = json.loads(store.get(f'{PREFIX}{run}/{MANIFEST}'))
    except ValueError as error:
        raise InvalidRun(f'manifest: {error}') from None
    if not isinstance(manifest, dict) or manifest.get('version') != 1 or manifest.get('run') != run:
        raise InvalidRun('manifest: unknown version or wrong run')
    source = manifest.get('source')
    categories = manifest.get('categories') or []
    if not isinstance(source, str) or not REGEX_LABEL.fullmatch(source):
        raise InvalidRun('manifest: invalid source')
    if not isinstance(categories, list) or not all(isinstance(c, str) and REGEX_LABEL.fullmatch(c) for c in categories):
        raise InvalidRun('manifest: invalid categories')
    files = manifest.get('files')
    if not isinstance(files, list):
        raise InvalidRun('manifest: no file list')
    for entry in files:
        if not isinstance(entry, dict) or not isinstance(entry.get('name'), str) \
                or not REGEX_NAME.fullmatch(entry['name']) or entry['name'] == MANIFEST \
                or not re.fullmatch(r'[0-9a-f]{64}', str(entry.get('sha256'))):
            raise InvalidRun('manifest: invalid file entry')
    return manifest


def import_run(store, run):
    manifest = read_manifest(store, run)
    categories = ','.join([*manifest['categories'], f'run-{run}'])
    imported = 0
    with tempfile.TemporaryDirectory() as folder:
        for entry in manifest['files']:
            content = store.get(f'{PREFIX}{run}/{entry["name"]}')
            if hashlib.sha256(content).hexdigest() != entry['sha256']:
                raise InvalidRun(f'{entry["name"]}: wrong checksum')
            if not content.strip():
                continue
            path = os.path.join(folder, entry['name'])
            with open(path, 'wb') as handle:
                handle.write(content)
            message = ivre('scan2db', '-c', categories, '-s', manifest['source'], path)[0]
            logger.info('%s/%s: %s', run, entry['name'], message)
            imported += 1
    return imported, manifest['source']


def rebuild_view(collection, count):
    from ivre.db import db  # pylint: disable=import-outside-toplevel

    # The last runs of each source: a daily scan does not hide a weekly one.
    kept = {}
    for doc in collection.find({'files': {'$gt': 0}}).sort('_id', -1):
        last = kept.setdefault(doc.get('source'), [])
        if len(last) < count:
            last.append(doc['_id'])
    runs = sorted((run for last in kept.values() for run in last), reverse=True)
    db.view.init()
    for run in reversed(runs):
        ivre('db2view', 'nmap', '--category', f'run-{run}')
    logger.info('view rebuilt from %d run(s): %s', len(runs), ', '.join(reversed(runs)) or 'none')


def purge(collection, days):
    if days <= 0:
        return
    ivre('scancli', '--no-timeago', str(days * 86400), '--delete')
    limit = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)
    collection.delete_many({'imported': {'$lt': limit}, 'kept': {'$ne': True}})


def main(args):
    from ivre.db import db  # pylint: disable=import-outside-toplevel

    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(name)s %(levelname)s %(message)s')
    store = Directory(os.environ['IVRE_IMPORT_DIR']) if os.environ.get('IVRE_IMPORT_DIR') else s3.Bucket()
    view_runs = max(1, int(os.environ.get('IVRE_VIEW_RUNS') or 1))
    keep_days = int(os.environ.get('IVRE_KEEP_DAYS') or 90)
    collection = db.nmap.db[COLLECTION]

    finished = sorted(key[len(PREFIX):-len(MANIFEST) - 1] for key in store.list(PREFIX)
                      if key.endswith('/' + MANIFEST) and key.count('/') == 2)
    known = {doc['_id'] for doc in collection.find({}, {'_id': 1})}
    failed = 0
    changed = '--rebuild' in args
    for run in finished:
        if run in known:
            continue
        try:
            files, source = import_run(store, run)
        except InvalidRun as error:
            # Recorded, so that a broken run is reported once and not retried forever.
            logger.error('%s: refused: %s', run, error)
            collection.insert_one({'_id': run, 'imported': datetime.datetime.now(datetime.timezone.utc),
                                   'files': 0, 'error': str(error)})
            failed += 1
            continue
        collection.insert_one({'_id': run, 'imported': datetime.datetime.now(datetime.timezone.utc), 'files': files,
                               'source': source})
        logger.info('%s: %d file(s) imported', run, files)
        changed = changed or files > 0
    if changed:
        rebuild_view(collection, view_runs)
        purge(collection, keep_days)
    else:
        logger.info('nothing new')
    return 1 if failed else 0
