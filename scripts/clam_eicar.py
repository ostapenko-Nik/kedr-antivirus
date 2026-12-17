"""Optional standalone test, for official ClamAV 1.5.5 x64. Reads only the standard EICAR test buffer."""
import ctypes as c
import hashlib
import os
from pathlib import Path
import sys
import urllib.request

with urllib.request.urlopen("https://secure.eicar.org/eicar.com.txt", timeout=20) as f:
    data = f.read(1024)
if hashlib.sha256(data).hexdigest() != "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f":
    raise ValueError("Unexpected EICAR download")

root, db = (Path(arg).resolve(strict=True) for arg in sys.argv[1:])
with os.add_dll_directory(str(root)):
    lib = c.CDLL(str(root / "libclamav.dll"))
    def check(code):
        if code:
            raise RuntimeError("libclamav returned %d" % code)
    check(lib.cl_init(0))
    lib.cl_engine_new.restype = lib.cl_fmap_open_memory.restype = c.c_void_p
    engine = c.c_void_p(lib.cl_engine_new())
    if not engine:
        raise MemoryError()
    try:
        count = c.c_uint()
        # CL_ENGINE_CVDCERTSDIR, from the 1.5.5 public header
        check(lib.cl_engine_set_str(engine, 37, str(root / "certs").encode()))
        check(lib.cl_load(str(db).encode(), engine, c.byref(count), 0x200A))
        check(lib.cl_engine_compile(engine))
        fmap = c.c_void_p(lib.cl_fmap_open_memory(data, c.c_size_t(len(data))))
        if not fmap:
            raise MemoryError()
        try:
            name = c.c_char_p()
            verdict = c.c_int()
            size = c.c_uint64()
            options = (c.c_uint32 * 5)(4, 0xffffffff, 0, 0, 0)
            code = lib.cl_scanmap_ex(fmap, b"eicar.com.txt", c.byref(verdict), c.byref(name),
                                     c.byref(size), engine, options, None, None, None, None, None, None)
            if code != 1:  # CL_VIRUS
                check(code)
            print("ClamAV signatures", count.value, "EICAR verdict", verdict.value, name.value)
        finally:
            lib.cl_fmap_close(fmap)
    finally:
        lib.cl_engine_free(engine)
