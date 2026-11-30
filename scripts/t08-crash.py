"""Run only in a disposable lab container; exit A at a verified commit boundary."""
import hashlib
import inspect
import os
import sys
import threading

import grpc
import dcsm_pb2 as pb
import dcsm_pb2_grpc as rpc
from app.common import channel
from app.storage import main as storage


def fault(point):
    assert os.environ.get('DCSM_DISPOSABLE_FAULT_TEST') == 'yes'
    method = storage.Storage._publish
    lines, first = inspect.getsourcelines(method)
    anchor = {'before': 'with self._write() as conn:', 'after': 'audit("storage_committed"'}[point]
    positions = [first + i for i, line in enumerate(lines) if anchor in line]
    assert len(positions) == 1

    def trace(frame, event, arg):
        if frame.f_code is not method.__code__:
            return None
        if event == 'line' and frame.f_lineno == positions[0]:
            assert frame.f_locals['ack'] is not None
            print(f'T08 crash {point}; real ACK from {frame.f_locals["ack"]}', flush=True)
            os._exit(81 if point == 'before' else 82)
        return trace

    threading.settrace(trace)
    storage.main()


def client(mode, oid):
    data = b'T08 deterministic crash fixture'
    digest = hashlib.sha256(data).hexdigest()
    with channel('storage-a:8443') as conn:
        service = rpc.StorageStub(conn)
        if mode == 'write':
            q = pb.ObjectData(meta=pb.Metadata(id=oid, name='t08-fault.txt', label='Confidential', owner='dummy',
                                               size=len(data), sha256=digest, version=1), data=data)
            try:
                service.Upload(q, timeout=10)
            except grpc.RpcError as error:
                assert error.code() == grpc.StatusCode.UNAVAILABLE, error.code()
                print('client received no successful response')
            else:
                raise AssertionError('expected crash before response')
        else:
            matching = [x.id for x in service.List(pb.Empty(), timeout=8).objects if x.id == oid]
            assert matching == ([oid] if mode == 'present' else []), matching
            try:
                result = service.Download(pb.ObjectId(id=oid), timeout=8)
            except grpc.RpcError as error:
                assert mode == 'absent' and error.code() == grpc.StatusCode.NOT_FOUND, error.code()
            else:
                assert mode == 'present' and result.data == data and result.meta.version == 1
            print(f'after restart: object {mode}')


if __name__ == '__main__':
    if sys.argv[1] in ('before', 'after'):
        fault(sys.argv[1])
    else:
        client(*sys.argv[1:])
