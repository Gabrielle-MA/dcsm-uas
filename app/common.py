import json
import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import grpc

LIMIT = int(os.environ.get('FILE_LIMIT', str(16 * 1024 * 1024)))
DATA_DIR = Path(os.environ.get('DATA_DIR', '/data'))
TLS_DIR = Path(os.environ.get('TLS_DIR', '/tls'))
OPTIONS = (
    ('grpc.max_receive_message_length', LIMIT + 65536),
    ('grpc.max_send_message_length', LIMIT + 65536),
    ('grpc.enable_retries', 0),
)


def tls():
    return tuple((TLS_DIR / path).read_bytes() for path in ('ca.crt', 'tls.crt', 'tls.key'))


def channel(target):
    ca, certificate, key = tls()
    return grpc.secure_channel(target, grpc.ssl_channel_credentials(ca, key, certificate), OPTIONS)


def serve(register, service):
    ca, certificate, key = tls()
    server = grpc.server(ThreadPoolExecutor(max_workers=4), options=OPTIONS, maximum_concurrent_rpcs=4)
    register(service, server)
    credentials = grpc.ssl_server_credentials(((key, certificate),), ca, require_client_auth=True)
    if server.add_secure_port('[::]:8443', credentials) != 8443:
        raise RuntimeError('gRPC port 8443 unavailable')
    server.start()
    server.wait_for_termination()


def peer(context, *allowed):
    names = context.auth_context().get('x509_common_name', ())
    if len(names) != 1 or not any(names[0] == name.encode() for name in allowed):
        context.abort(grpc.StatusCode.PERMISSION_DENIED, 'workload identity not authorized')
    return names[0].decode()


def audit(event, **fields):
    print(json.dumps({'time': datetime.now(timezone.utc).isoformat(), 'event': event, **fields}), flush=True)


@contextmanager
def db(path):
    conn = sqlite3.connect(path, timeout=5)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute('PRAGMA foreign_keys=ON')
        conn.execute('PRAGMA synchronous=FULL')
        with conn:
            yield conn
    finally:
        conn.close()
