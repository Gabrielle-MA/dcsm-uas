import hashlib
import os
import re
import sqlite3
import time
from contextlib import contextmanager
from functools import wraps
from pathlib import Path
from queue import Empty, Queue
from threading import BoundedSemaphore, Event, Lock, Thread
from uuid import uuid4

import grpc

import dcsm_pb2 as pb
import dcsm_pb2_grpc as rpc
from app.common import LIMIT, audit, channel, db, peer, serve

PRIMARY = "storage-a"
BACKUPS = {"storage-b", "storage-c"}
LABELS = {"Public", "Confidential", "Secret"}
ACK_TIMEOUT = 2
SYNC_INTERVAL = 3
STAGE_CAPACITY = 16
MAX_VERSION = (1 << 63) - 1
UUID_HEX = re.compile(r"[0-9a-f]{32}")
SHA256_HEX = re.compile(r"[0-9a-f]{64}")
OPERATION_HEADER = "x-dcsm-operation"

META_FIELDS = ("id", "name", "label", "owner", "size", "sha256", "version", "operation", "deleted")
META_SQL = ", ".join(META_FIELDS)
IDENTITY_FIELDS = ("name", "label", "owner", "size", "sha256")
SCHEMA = """
CREATE TABLE IF NOT EXISTS journal (
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    label TEXT NOT NULL,
    owner TEXT NOT NULL,
    size INTEGER NOT NULL CHECK (size >= 0),
    sha256 TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version > 0),
    operation TEXT NOT NULL UNIQUE,
    deleted INTEGER NOT NULL CHECK (deleted IN (0, 1)),
    data BLOB NOT NULL,
    committed INTEGER NOT NULL CHECK (committed IN (0, 1)),
    PRIMARY KEY (id, version)
);
CREATE INDEX IF NOT EXISTS committed_head ON journal(id, version DESC) WHERE committed = 1;
CREATE TABLE IF NOT EXISTS pending (
    replica TEXT NOT NULL,
    id TEXT NOT NULL,
    version INTEGER NOT NULL,
    PRIMARY KEY (replica, id)
);
"""


class Rejected(Exception):
    def __init__(self, code, reason, meta=None):
        super().__init__(reason)
        self.code = code
        self.meta = meta


def _metadata(row):
    return pb.Metadata(**{key: bool(row[key]) if key == "deleted" else row[key] for key in META_FIELDS})


def _reference(meta):
    return {"object_id": meta.id, "version": meta.version, "operation": meta.operation}


def _fields(meta):
    return tuple(getattr(meta, key) for key in META_FIELDS)


def _operation(context, field=""):
    headers = [value for key, value in context.invocation_metadata() if key == OPERATION_HEADER]
    if not headers:
        return field or uuid4().hex
    if len(headers) != 1 or not UUID_HEX.fullmatch(headers[0]) or field not in ("", headers[0]):
        raise Rejected(grpc.StatusCode.INVALID_ARGUMENT, "invalid operation ID")
    return headers[0]


def _valid_bytes(meta, data):
    if meta.deleted:
        return not data
    return len(data) == meta.size and hashlib.sha256(data).hexdigest() == meta.sha256


def _validate(meta, data):
    if len(data) > LIMIT or (not meta.deleted and meta.size > LIMIT):
        raise Rejected(grpc.StatusCode.RESOURCE_EXHAUSTED, "file exceeds size limit")
    if not (
        UUID_HEX.fullmatch(meta.id)
        and UUID_HEX.fullmatch(meta.operation)
        and meta.name.strip()
        and meta.owner
        and meta.label in LABELS
        and SHA256_HEX.fullmatch(meta.sha256)
        and meta.size <= MAX_VERSION
        and (1 < meta.version <= MAX_VERSION if meta.deleted else meta.version == 1)
    ):
        raise Rejected(grpc.StatusCode.INVALID_ARGUMENT, "invalid object metadata")
    if not _valid_bytes(meta, data):
        raise Rejected(grpc.StatusCode.INVALID_ARGUMENT, "size or checksum mismatch", meta)


def _object_id(request):
    if not UUID_HEX.fullmatch(request.id):
        raise Rejected(grpc.StatusCode.NOT_FOUND, "object not found")
    return request.id


def _head(conn, object_id, *, committed=True, data=False):
    columns = META_SQL + ", committed" + (", data" if data else "")
    condition = " AND committed = 1" if committed else ""
    return conn.execute(
        f"SELECT {columns} FROM journal WHERE id = ?{condition} ORDER BY version DESC LIMIT 1",
        (object_id,),
    ).fetchone()


def _active(row):
    if row is None or row["deleted"]:
        raise Rejected(grpc.StatusCode.NOT_FOUND, "object not found")
    return row


def _insert(conn, meta, data, *, committed=False):
    if conn.execute("SELECT 1 FROM journal WHERE operation = ?", (meta.operation,)).fetchone():
        raise Rejected(grpc.StatusCode.ALREADY_EXISTS, "operation ID reused", meta)
    conn.execute(
        f"INSERT INTO journal ({META_SQL}, data, committed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (*_fields(meta), data, committed),
    )


def _commit(conn, meta):
    result = conn.execute(
        "UPDATE journal SET committed = 1 WHERE id = ? AND version = ? AND operation = ? AND committed = 0",
        (meta.id, meta.version, meta.operation),
    )
    if result.rowcount != 1:
        raise sqlite3.DatabaseError("expected one staged journal row")


def _access(*, replication=False):
    def decorate(method):
        @wraps(method)
        def handler(self, request, context):
            subject = PRIMARY if replication else "gateway"
            try:
                if self.primary == replication:
                    context.abort(grpc.StatusCode.PERMISSION_DENIED, "method unavailable on this node")
                peer(context, subject)
            except Exception:
                audit("storage_access_denied", node=self.node, action=method.__name__, subject="unverified", decision="DENY")
                raise
            try:
                return method(self, request, context)
            except Rejected as error:
                audit(
                    "storage_rejected", node=self.node, action=method.__name__, subject=subject,
                    status=error.code.name, reason=str(error),
                    **(_reference(error.meta) if error.meta is not None else {}),
                )
                if error.code == grpc.StatusCode.UNAVAILABLE:
                    context.set_trailing_metadata((("x-dcsm-not-committed", "1"),))
                context.abort(error.code, str(error))
            except sqlite3.Error as error:
                audit("storage_database_error", node=self.node, action=method.__name__, error=type(error).__name__)
                context.abort(grpc.StatusCode.UNAVAILABLE, "storage unavailable")
        return handler
    return decorate


class Replica:
    def __init__(self, target):
        self.channel = channel(target)
        self.stub = rpc.StorageStub(self.channel)
        self.slots = BoundedSemaphore(STAGE_CAPACITY)
        self.wake = Event()


class Storage(rpc.StorageServicer):
    def __init__(self, node, directory, targets):
        if node != PRIMARY and node not in BACKUPS:
            raise ValueError("unknown storage node")
        if len(targets) > 2 or len(set(targets)) != len(targets) or (node != PRIMARY and targets):
            raise ValueError("replica targets must be distinct and configured only on storage-a")
        self.node = node
        self.primary = node == PRIMARY
        directory.mkdir(parents=True, exist_ok=True)
        self.path = str(directory / "storage.sqlite3")
        self.locks = tuple(Lock() for _ in range(64))
        self.replicas = {target: Replica(target) for target in targets}
        with db(self.path) as conn:
            mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()[0]
            if mode != "wal":
                raise RuntimeError("storage journal must use WAL")
            conn.executescript(SCHEMA)
        if self.replicas:
            # Recheck each committed head on primary startup, including newly configured peers.
            with self._write() as conn:
                conn.execute("DELETE FROM pending")
                conn.executemany(
                    "INSERT INTO pending SELECT ?, id, MAX(version) FROM journal WHERE committed = 1 GROUP BY id",
                    ((target,) for target in self.replicas),
                )
            for target, replica in self.replicas.items():
                replica.wake.set()
                Thread(target=self._sync, args=(target, replica), daemon=True).start()

    @contextmanager
    def _write(self):
        # db() commits with synchronous=FULL; the ACK follows this context's exit.
        with db(self.path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            yield conn

    def _lock(self, object_id):
        return self.locks[int(object_id[:2], 16) % len(self.locks)]

    @_access()
    def List(self, request, context):
        with db(self.path) as conn:
            rows = conn.execute(f"""
                SELECT {META_SQL} FROM journal AS current
                WHERE committed = 1 AND deleted = 0 AND NOT EXISTS (
                    SELECT 1 FROM journal AS newer WHERE newer.id = current.id
                    AND newer.version > current.version AND newer.committed = 1
                ) ORDER BY id
            """)
            return pb.Catalog(objects=map(_metadata, rows))

    @_access()
    def Stat(self, request, context):
        with db(self.path) as conn:
            return _metadata(_active(_head(conn, _object_id(request))))

    @_access()
    def Download(self, request, context):
        with db(self.path) as conn:
            row = _active(_head(conn, _object_id(request), data=True))
        meta, data = _metadata(row), row["data"]
        if meta.size > LIMIT or len(data) > LIMIT:
            raise Rejected(grpc.StatusCode.RESOURCE_EXHAUSTED, "file exceeds size limit", meta)
        if not _valid_bytes(meta, data):
            raise Rejected(grpc.StatusCode.DATA_LOSS, "stored file integrity check failed", meta)
        return pb.ObjectData(meta=meta, data=data)

    @_access()
    def Upload(self, request, context):
        meta, data = request.meta, request.data
        if not meta.id:
            meta.id = uuid4().hex
        if not meta.version:
            meta.version = 1
        meta.operation = _operation(context, meta.operation)
        if meta.deleted:
            raise Rejected(grpc.StatusCode.INVALID_ARGUMENT, "upload cannot be a tombstone")
        _validate(meta, data)
        with self._lock(meta.id):
            with self._write() as conn:
                if _head(conn, meta.id, committed=False) is not None:
                    raise Rejected(grpc.StatusCode.ALREADY_EXISTS, "object ID reused", meta)
                _insert(conn, meta, data)
            self._publish(request)
        return meta

    @_access()
    def Delete(self, request, context):
        object_id = _object_id(request)
        operation = _operation(context)
        with self._lock(object_id):
            with self._write() as conn:
                meta = _metadata(_active(_head(conn, object_id)))
                version = _head(conn, object_id, committed=False)["version"]
                if version == MAX_VERSION:
                    raise Rejected(grpc.StatusCode.RESOURCE_EXHAUSTED, "object version exhausted", meta)
                # Do not reuse a version left staged by an unacknowledged delete.
                meta.version = version + 1
                meta.operation = operation
                meta.deleted = True
                _insert(conn, meta, b"")
            self._publish(pb.ObjectData(meta=meta))
        return meta

    def _publish(self, payload):
        meta = payload.meta
        ref = _reference(meta)
        audit("storage_staged", node=self.node, **ref)
        ack = self._first_ack(payload, ref)
        if ack is None:
            raise Rejected(grpc.StatusCode.UNAVAILABLE, "no durable replica acknowledgement", meta)
        with self._write() as conn:
            _commit(conn, meta)
            conn.executemany(
                """INSERT INTO pending(replica, id, version) VALUES (?, ?, ?)
                   ON CONFLICT(replica, id) DO UPDATE SET version = excluded.version""",
                ((target, meta.id, meta.version) for target in self.replicas),
            )
        audit("storage_committed", node=self.node, replica=ack, **ref)
        for replica in self.replicas.values():
            replica.wake.set()

    def _first_ack(self, payload, ref):
        results = Queue()
        deadline = time.monotonic() + ACK_TIMEOUT
        started = 0

        def complete(call, target, slots):
            slots.release()
            status = call.code()
            results.put((target, status))
            if status != grpc.StatusCode.OK:
                audit("storage_stage_failed", node=self.node, replica=target, status=status.name, **ref)

        for target, replica in self.replicas.items():
            if not replica.slots.acquire(blocking=False):
                audit("storage_stage_failed", node=self.node, replica=target, status="RESOURCE_EXHAUSTED", **ref)
                continue
            try:
                call = replica.stub.Stage.future(payload, timeout=max(0, deadline - time.monotonic()))
            except Exception:
                replica.slots.release()
                raise
            call.add_done_callback(lambda done, target=target, slots=replica.slots: complete(done, target, slots))
            started += 1
        for _ in range(started):
            try:
                target, status = results.get(timeout=max(0, deadline - time.monotonic()))
            except Empty:
                break
            if status == grpc.StatusCode.OK:
                # Let the other bounded call finish; it may persist a second replica.
                return target
        return None

    @_access(replication=True)
    def Stage(self, request, context):
        self._receive(request, commit=False)
        return pb.Empty()

    @_access(replication=True)
    def Commit(self, request, context):
        self._receive(request, commit=True)
        return pb.Empty()

    def _receive(self, payload, *, commit):
        meta, data = payload.meta, payload.data
        _validate(meta, data)
        with self._write() as conn:
            latest = _head(conn, meta.id, committed=False)
            if latest is None:
                _insert(conn, meta, data, committed=commit)
                return
            head = latest if latest["committed"] else _head(conn, meta.id)
            # A newer abandoned stage cannot block repair of the last real commit.
            floor = head if commit else latest
            if floor is not None and floor["version"] > meta.version:
                raise Rejected(grpc.StatusCode.FAILED_PRECONDITION, "stale object version", meta)
            if head is not None and head["deleted"] and head["version"] < meta.version:
                raise Rejected(grpc.StatusCode.FAILED_PRECONDITION, "object is tombstoned", meta)
            existing = conn.execute(
                f"SELECT {META_SQL}, committed, data = ? AS same_data FROM journal WHERE id = ? AND version = ?",
                (data, meta.id, meta.version),
            ).fetchone()
            if existing is not None:
                if tuple(existing[key] for key in META_FIELDS) != _fields(meta):
                    raise Rejected(grpc.StatusCode.ALREADY_EXISTS, "object version conflicts", meta)
                if not existing["same_data"]:
                    raise Rejected(grpc.StatusCode.DATA_LOSS, "stored replica bytes differ", meta)
                if commit and not existing["committed"]:
                    _commit(conn, meta)
                return
            if any(latest[key] != getattr(meta, key) for key in IDENTITY_FIELDS):
                raise Rejected(grpc.StatusCode.ALREADY_EXISTS, "object metadata conflicts", meta)
            # A can commit on a different replica and send the full record here later.
            _insert(conn, meta, data, committed=commit)

    def _sync(self, target, replica):
        while True:
            replica.wake.wait(SYNC_INTERVAL)
            replica.wake.clear()
            try:
                self._replay(target, replica)
            except sqlite3.Error as error:
                audit("storage_database_error", node=self.node, action="resync", replica=target, error=type(error).__name__)

    def _replay(self, target, replica):
        after = ""
        delivered = False
        while True:
            with db(self.path) as conn:
                row = conn.execute("""
                    SELECT j.* FROM pending AS p JOIN journal AS j ON j.id = p.id AND j.version = p.version
                    WHERE p.replica = ? AND p.id > ? AND j.committed = 1 ORDER BY p.id LIMIT 1
                """, (target, after)).fetchone()
            if row is None:
                break
            meta, data = _metadata(row), row["data"]
            after = meta.id
            if not _valid_bytes(meta, data):
                audit("storage_integrity_failed", node=self.node, action="resync", **_reference(meta))
                continue
            try:
                replica.stub.Commit(pb.ObjectData(meta=meta, data=data), timeout=ACK_TIMEOUT)
            except grpc.RpcError as error:
                status = error.code()
                audit("storage_resync_failed", node=self.node, replica=target, status=status.name, **_reference(meta))
                if status in (grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.DEADLINE_EXCEEDED):
                    return
                continue
            with self._write() as conn:
                # An ACK for an old snapshot cannot consume a newer tombstone.
                conn.execute("DELETE FROM pending WHERE replica = ? AND id = ? AND version = ?", (target, meta.id, meta.version))
            delivered = True
            audit("storage_replica_commit_ack", node=self.node, replica=target, **_reference(meta))
        if delivered:
            with db(self.path) as conn:
                pending = conn.execute("SELECT 1 FROM pending WHERE replica = ? LIMIT 1", (target,)).fetchone()
            if pending is None:
                audit("storage_replica_synced", node=self.node, replica=target)


def main():
    node = os.environ.get("NODE", PRIMARY)
    default_targets = "storage-b:8443,storage-c:8443" if node == PRIMARY else ""
    targets = tuple(target.strip() for target in os.environ.get("REPLICAS", default_targets).split(",") if target.strip())
    storage = Storage(node, Path(os.environ.get("DATA_DIR", "/data")), targets)
    serve(rpc.add_StorageServicer_to_server, storage)


if __name__ == "__main__":
    main()
