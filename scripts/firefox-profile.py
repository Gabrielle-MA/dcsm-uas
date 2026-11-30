"""Initialize only a new Firefox profile with a fingerprint-verified lab CA."""
import argparse
import ctypes as c
import hashlib
import os
import ssl
from pathlib import Path


class Item(c.Structure):
    _fields_ = [('type', c.c_int), ('data', c.POINTER(c.c_ubyte)), ('length', c.c_uint)]


class Trust(c.Structure):
    _fields_ = [('ssl', c.c_uint), ('email', c.c_uint), ('object_signing', c.c_uint)]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('ca', type=Path)
    p.add_argument('sha256')
    p.add_argument('profile', type=Path)
    p.add_argument('--firefox', type=Path, default=Path(os.environ['ProgramFiles']) / 'Mozilla Firefox')
    a = p.parse_args()
    der = ssl.PEM_cert_to_DER_cert(a.ca.read_text(encoding='ascii'))
    if hashlib.sha256(der).hexdigest() != a.sha256.replace(':', '').lower():
        p.error('CA fingerprint mismatch')
    profile = a.profile.resolve()
    with os.add_dll_directory(str(a.firefox)):
        nss = c.CDLL(str(a.firefox / 'nss3.dll'))

        def bind(name, result, *args):
            f = getattr(nss, name)
            f.restype, f.argtypes = result, args
            return f

        void, integer, string = c.c_void_p, c.c_int, c.c_char_p
        init = bind('NSS_InitReadWrite', integer, string)
        getdb = bind('CERT_GetDefaultCertDB', void)
        getslot = bind('PK11_GetInternalKeySlot', void)
        need_pin = bind('PK11_NeedUserInit', integer, void)
        init_pin = bind('PK11_InitPin', integer, void, string, string)
        import_cert = bind('PK11_ImportCert', integer, void, void, c.c_ulong, string, integer)
        free_slot = bind('PK11_FreeSlot', None, void)
        newcert = bind('CERT_NewTempCertificate', void, void, c.POINTER(Item), string, integer, integer)
        decode = bind('CERT_DecodeTrustString', integer, c.POINTER(Trust), string)
        change = bind('CERT_ChangeCertTrust', integer, void, void, c.POINTER(Trust))
        destroy = bind('CERT_DestroyCertificate', None, void)
        shutdown = bind('NSS_Shutdown', integer)
        error = bind('PORT_GetError', integer)

        def check(ok, operation):
            if not ok:
                raise RuntimeError(f'{operation} failed (NSS {error()})')

        profile.mkdir(parents=True)
        check(init(('sql:' + str(profile)).encode('utf-8')) == 0, 'NSS_InitReadWrite')
        try:
            data = (c.c_ubyte * len(der)).from_buffer_copy(der)
            item = Item(0, data, len(der))
            db = getdb()
            cert = newcert(db, c.byref(item), b'DCSM Lab CA', 0, 1)
            check(cert, 'CERT_NewTempCertificate')
            try:
                slot = getslot()
                check(slot, 'PK11_GetInternalKeySlot')
                try:
                    if need_pin(slot):
                        check(init_pin(slot, None, b'') == 0, 'PK11_InitPin')
                    check(import_cert(slot, cert, 0, b'DCSM Lab CA', 0) == 0, 'PK11_ImportCert')
                finally:
                    free_slot(slot)
                trust = Trust()
                check(decode(c.byref(trust), b'C,,') == 0, 'CERT_DecodeTrustString')
                check(change(db, cert, c.byref(trust)) == 0, 'CERT_ChangeCertTrust')
            finally:
                destroy(cert)
        finally:
            check(shutdown() == 0, 'NSS_Shutdown')
    print(profile)


if __name__ == '__main__':
    main()
