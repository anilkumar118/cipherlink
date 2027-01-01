"""Two protections that Windows offers. On other systems they do nothing.

mark_downloaded  tags a file as "came from another computer", as web browsers do, so that
                 Windows warns before running it and Office opens it in Protected View.
seal / unseal    Windows Data Protection (DPAPI) locks a secret to this Windows account, so
                 a copied key file is useless elsewhere. It cannot stop a harmful program
                 that is already running as you.
"""
import os

WINDOWS = os.name == "nt"
NO_WINDOW = 0x1  # DPAPI must never stop to ask the user something


def mark_downloaded(path):
    if not WINDOWS:
        return
    try:
        with open(str(path) + ":Zone.Identifier", "w", encoding="ascii", newline="\r\n") as mark:
            mark.write("[ZoneTransfer]\nZoneId=3\n")
    except OSError:
        pass  # some drives, such as FAT32 USB sticks, cannot hold the mark


def _dpapi(data, protect):
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.c_void_p)]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    function = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    function.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p,
                         ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
    function.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    buffer = ctypes.create_string_buffer(data, len(data))
    source = Blob(len(data), ctypes.cast(buffer, ctypes.c_void_p))
    result = Blob()
    if not function(ctypes.byref(source), None, None, None, None, NO_WINDOW,
                    ctypes.byref(result)):
        raise OSError("Windows could not open or protect the key (error %d)"
                      % ctypes.get_last_error())
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        kernel32.LocalFree(result.data)


def seal(data):
    return _dpapi(data, True)


def unseal(blob):
    return _dpapi(blob, False)
