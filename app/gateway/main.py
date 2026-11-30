import argparse
import getpass
import hashlib
import os
import re
import secrets
import sqlite3
import time
import warnings
from contextlib import contextmanager
from uuid import uuid4

import grpc
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError

import dcsm_pb2 as pb
import dcsm_pb2_grpc as rpc
from app.common import DATA_DIR, LIMIT, audit, channel, db, peer, serve

ROLES = ('Reader', 'Contributor')
LABELS = {'Public': 0, 'Confidential': 1, 'Secret': 2}
SESSION_HEADER = 'x-dcsm-session'
SESSION_TTL = 8 * 60 * 60
OPERATION_HEADER = 'x-dcsm-operation'
OBJECT_ID = re.compile(r'[0-9a-f]{32}')
SESSION_TOKEN = re.compile(r'[A-Za-z0-9_-]{43}')
PASSWORDS = PasswordHasher(type=Type.ID, memory_cost=19 * 1024, time_cost=2, parallelism=1)
STATUS = grpc.StatusCode


def init_accounts():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    path = DATA_DIR / 'accounts.sqlite3'
    with db(path) as conn:
        conn.execute('PRAGMA journal_mode=WAL')
        conn.executescript('''
            CREATE TABLE IF NOT EXISTS accounts (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('Reader', 'Contributor')),
                clearance TEXT NOT NULL CHECK (clearance IN ('Public', 'Confidential', 'Secret')),
                active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1))
            );
            CREATE TABLE IF NOT EXISTS sessions (
                digest BLOB PRIMARY KEY NOT NULL,
                account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                expires_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS session_expiry ON sessions(expires_at);
        ''')
    return path


def valid_text(value, max_bytes):
    return bool(value.strip()) and value.isprintable() and len(value.encode()) <= max_bytes


def valid_password(value):
    return 0 < len(value.encode()) <= 1024


def decision(action, subject, target, allowed, reason=None):
    fields = {'action': action, 'subject': subject, 'target': target,
              'decision': 'ALLOW' if allowed else 'DENY'}
    if reason is not None:
        fields['reason'] = reason
    audit('authorization', **fields)


def deny(context, action, subject, target, reason, code=STATUS.PERMISSION_DENIED,
         message='operation not authorized'):
    decision(action, subject, target, False, reason)
    context.abort(code, message)


def check_web(context, action):
    try:
        peer(context, 'web')
    except Exception:
        decision(action, None, None, False, 'workload_not_authorized')
        raise


def readable(account, meta):
    return not meta.deleted and LABELS.get(meta.label, len(LABELS)) <= LABELS[account['clearance']]


class Gateway(rpc.GatewayServicer):
    def __init__(self, path, storage):
        self.path = path
        self.storage = storage
        # Unknown and inactive accounts still take an Argon2id verification path.
        self.dummy_hash = PASSWORDS.hash(secrets.token_urlsafe(32))

    @contextmanager
    def _accounts(self, context, action):
        try:
            with db(self.path) as conn:
                yield conn
        except sqlite3.Error:
            audit('account_store_error', action=action)
            context.abort(STATUS.UNAVAILABLE, 'account service unavailable')

    def _session(self, context, action):
        check_web(context, action)
        tokens = [value for key, value in context.invocation_metadata() if key == SESSION_HEADER]
        account = None
        digest = None
        reason = 'invalid_session_header'
        if len(tokens) == 1 and SESSION_TOKEN.fullmatch(tokens[0]):
            digest = hashlib.sha256(tokens[0].encode('ascii')).digest()
            with self._accounts(context, action) as conn:
                account = conn.execute('''
                    SELECT a.username, a.role, a.clearance, a.active, s.expires_at
                    FROM sessions s JOIN accounts a ON a.id = s.account_id
                    WHERE s.digest = ?
                ''', (digest,)).fetchone()
            if account is None:
                reason = 'unknown_session'
            elif not account['active']:
                reason = 'inactive_account'
            elif account['expires_at'] <= int(time.time()):
                reason = 'expired_session'
            else:
                return account, digest
        deny(context, action, account['username'] if account else None, None, reason,
             STATUS.UNAUTHENTICATED, 'valid session required')

    def Login(self, request, context):
        action = 'Login'
        check_web(context, action)
        account = None
        if valid_text(request.username, 128) and valid_password(request.password):
            with self._accounts(context, action) as conn:
                account = conn.execute(
                    'SELECT id, username, password_hash, active FROM accounts WHERE username = ?',
                    (request.username,),
                ).fetchone()
            try:
                valid = PASSWORDS.verify(account['password_hash'] if account else self.dummy_hash,
                                         request.password)
            except (VerificationError, InvalidHashError):
                valid = False
        else:
            valid = False
        if account is None or not account['active'] or not valid:
            reason = 'inactive_account' if account is not None and not account['active'] else 'invalid_credentials'
            deny(context, action, account['username'] if account else None, None, reason,
                 STATUS.UNAUTHENTICATED, 'invalid credentials')
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        with self._accounts(context, action) as conn:
            conn.execute('DELETE FROM sessions WHERE expires_at <= ?', (now,))
            conn.execute('INSERT INTO sessions (digest, account_id, expires_at) VALUES (?, ?, ?)',
                         (hashlib.sha256(token.encode('ascii')).digest(), account['id'], now + SESSION_TTL))
        decision(action, account['username'], None, True)
        return pb.Session(token=token)

    def Logout(self, request, context):
        action = 'Logout'
        account, digest = self._session(context, action)
        with self._accounts(context, action) as conn:
            revoked = conn.execute('DELETE FROM sessions WHERE digest = ?', (digest,)).rowcount
        if not revoked:
            deny(context, action, account['username'], None, 'unknown_session',
                 STATUS.UNAUTHENTICATED, 'valid session required')
        decision(action, account['username'], None, True)
        return pb.Empty()

    def WhoAmI(self, request, context):
        account, _ = self._session(context, 'WhoAmI')
        decision('WhoAmI', account['username'], None, True)
        return pb.Identity(username=account['username'], role=account['role'], clearance=account['clearance'])

    def _storage_call(self, context, method, request, account, *, target=None, operation=None):
        details = {'action': method, 'subject': account['username'], 'target': target}
        options = {'timeout': 3}
        if operation is not None:
            details['operation'] = operation
            options = {'timeout': 6, 'metadata': ((OPERATION_HEADER, operation),)}
        try:
            result = getattr(self.storage, method)(request, **options)
        except grpc.RpcError as exc:
            code = exc.code()
            audit('storage_result', **details, status=code.name)
            if code == STATUS.NOT_FOUND:
                context.abort(STATUS.NOT_FOUND, 'object not found')
            if code == STATUS.DATA_LOSS:
                context.abort(STATUS.DATA_LOSS, 'stored object failed integrity verification')
            if code == STATUS.INVALID_ARGUMENT and method == 'Upload':
                context.abort(STATUS.INVALID_ARGUMENT, 'invalid upload')
            if code == STATUS.RESOURCE_EXHAUSTED and method == 'Upload':
                context.abort(STATUS.RESOURCE_EXHAUSTED, 'file exceeds size limit')
            if operation is not None and code in (
                STATUS.CANCELLED, STATUS.DEADLINE_EXCEEDED, STATUS.UNAVAILABLE, STATUS.UNKNOWN, STATUS.INTERNAL,
            ) and ('x-dcsm-not-committed', '1') not in (exc.trailing_metadata() or ()):
                context.abort(STATUS.DEADLINE_EXCEEDED, 'operation outcome unknown; do not retry automatically')
            context.abort(STATUS.UNAVAILABLE, 'storage unavailable')
        audit('storage_result', **details, status='OK')
        return result

    def List(self, request, context):
        account, _ = self._session(context, 'List')
        decision('List', account['username'], None, True)
        catalog = self._storage_call(context, 'List', pb.Empty(), account)
        return pb.Catalog(objects=[meta for meta in catalog.objects if readable(account, meta)])

    def Upload(self, request, context):
        action = 'Upload'
        account, _ = self._session(context, action)
        subject = account['username']
        if account['role'] != 'Contributor':
            deny(context, action, subject, None, 'role')
        if request.label not in LABELS:
            deny(context, action, subject, None, 'invalid_label', STATUS.INVALID_ARGUMENT, 'invalid upload label')
        if request.label != account['clearance']:
            deny(context, action, subject, None, 'clearance')
        data = request.data
        if max(request.size, len(data)) > LIMIT:
            deny(context, action, subject, None, 'size_limit', STATUS.RESOURCE_EXHAUSTED, 'file exceeds size limit')
        if not valid_text(request.name, 255) or request.size != len(data):
            deny(context, action, subject, None, 'invalid_metadata', STATUS.INVALID_ARGUMENT, 'invalid upload metadata')
        checksum = hashlib.sha256(data).hexdigest()
        if request.sha256.lower() != checksum:
            deny(context, action, subject, None, 'checksum_mismatch', STATUS.INVALID_ARGUMENT, 'invalid upload checksum')
        object_id, operation = uuid4().hex, uuid4().hex
        meta = pb.Metadata(id=object_id, name=request.name, label=request.label, owner=subject,
                           size=request.size, sha256=checksum, version=1, operation=operation)
        decision(action, subject, object_id, True)
        return self._storage_call(context, action, pb.ObjectData(meta=meta, data=data), account,
                                  target=object_id, operation=operation)

    def _readable_object(self, context, action, request, account):
        subject = account['username']
        if not OBJECT_ID.fullmatch(request.id):
            deny(context, action, subject, None, 'invalid_id', STATUS.NOT_FOUND, 'object not found')
        # Stat is read-only and object metadata stays inside the gateway until authorized.
        try:
            meta = self.storage.Stat(request, timeout=3)
        except grpc.RpcError as exc:
            code = exc.code()
            audit('storage_result', action='Stat', subject=subject, target=request.id, status=code.name)
            if code == STATUS.NOT_FOUND:
                deny(context, action, subject, request.id, 'missing', STATUS.NOT_FOUND, 'object not found')
            context.abort(STATUS.UNAVAILABLE, 'storage unavailable')
        if not readable(account, meta):
            deny(context, action, subject, request.id, 'not_readable', STATUS.NOT_FOUND, 'object not found')
        return meta

    def Download(self, request, context):
        action = 'Download'
        account, _ = self._session(context, action)
        self._readable_object(context, action, request, account)
        decision(action, account['username'], request.id, True)
        return self._storage_call(context, action, request, account, target=request.id)

    def Delete(self, request, context):
        action = 'Delete'
        account, _ = self._session(context, action)
        subject = account['username']
        if account['role'] != 'Contributor':
            deny(context, action, subject, None, 'role')
        meta = self._readable_object(context, action, request, account)
        if meta.label != account['clearance']:
            deny(context, action, subject, request.id, 'clearance')
        if meta.owner != subject:
            deny(context, action, subject, request.id, 'ownership')
        decision(action, subject, request.id, True)
        return self._storage_call(context, action, request, account, target=request.id, operation=uuid4().hex)


def main():
    parser = argparse.ArgumentParser(description='Serve the mTLS gateway or provision an account on its data volume.')
    commands = parser.add_subparsers(dest='command')
    account = commands.add_parser('account', help='create an account with a password entered without echo')
    account.add_argument('username', metavar='USER')
    account.add_argument('role', choices=ROLES)
    account.add_argument('clearance', choices=LABELS)
    args = parser.parse_args()
    if args.command is None:
        path = init_accounts()
        target = os.environ.get('STORAGE_TARGET', 'storage-a:8443')
        with channel(target) as connection:
            serve(rpc.add_GatewayServicer_to_server, Gateway(path, rpc.StorageStub(connection)))
        return
    if not valid_text(args.username, 128):
        account.error('USER must be nonblank, printable, and at most 128 UTF-8 bytes')
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            password = getpass.getpass('Password: ')
    except (EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        account.exit(1, 'Password input cancelled or echo suppression unavailable; use an interactive terminal.\n')
    if not valid_password(password):
        account.error('password must contain 1 to 1024 UTF-8 bytes')
    password_hash = PASSWORDS.hash(password)
    del password
    try:
        with db(init_accounts()) as conn:
            result = conn.execute('''
                INSERT INTO accounts (username, password_hash, role, clearance) VALUES (?, ?, ?, ?)
                ON CONFLICT(username) DO NOTHING
            ''', (args.username, password_hash, args.role, args.clearance))
    except (OSError, sqlite3.Error):
        account.exit(1, 'Account store unavailable; check the gateway data volume.\n')
    if result.rowcount == 0:
        audit('account_provision', subject=None, action='create', target=args.username, decision='DENY',
              reason='username_exists')
        account.exit(1, 'Account already exists; choose a different username.\n')
    audit('account_provision', subject=None, action='create', target=args.username, decision='ALLOW',
          role=args.role, clearance=args.clearance)


if __name__ == '__main__':
    main()
