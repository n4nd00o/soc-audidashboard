"""ctypes bindings for the AppContainer backend: profile, SIDs and folder grants (Windows only)."""

from __future__ import annotations

import sys

# Reason: a platform guard, not a check; it lets mypy skip this module on other systems.
assert sys.platform == "win32"  # noqa: S101  # nosec B101

import ctypes
from ctypes import wintypes
from pathlib import Path

from audidash_core.sandbox import SandboxError

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
userenv = ctypes.WinDLL("userenv", use_last_error=True)

PSID = ctypes.c_void_p
_HRESULT_ALREADY_EXISTS = -2147024713  # HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)
_SE_FILE_OBJECT = 1
_DACL_SECURITY_INFORMATION = 4
_GRANT_ACCESS = 1
_SUB_CONTAINERS_AND_OBJECTS_INHERIT = 3
_TRUSTEE_IS_SID = 0
_TRUSTEE_IS_WELL_KNOWN_GROUP = 5
_SECURITY_MAX_SID_SIZE = 68

GENERIC_READ_EXECUTE = 0x80000000 | 0x20000000
GENERIC_ALL = 0x10000000
SE_GROUP_ENABLED = 0x4
CAPABILITY_INTERNET_CLIENT = 86  # WinCapabilityInternetClientSid
CAPABILITY_PRIVATE_NETWORK = 88  # WinCapabilityPrivateNetworkClientServerSid


class SID_AND_ATTRIBUTES(ctypes.Structure):  # noqa: N801 - Win32 name
    _fields_ = [("Sid", PSID), ("Attributes", wintypes.DWORD)]


class _Trustee(ctypes.Structure):
    _fields_ = [
        ("pMultipleTrustee", ctypes.c_void_p),
        ("MultipleTrusteeOperation", ctypes.c_int),
        ("TrusteeForm", ctypes.c_int),
        ("TrusteeType", ctypes.c_int),
        ("ptstrName", ctypes.c_void_p),
    ]


class _ExplicitAccess(ctypes.Structure):
    _fields_ = [
        ("grfAccessPermissions", wintypes.DWORD),
        ("grfAccessMode", ctypes.c_int),
        ("grfInheritance", wintypes.DWORD),
        ("Trustee", _Trustee),
    ]


def _declare() -> None:
    userenv.CreateAppContainerProfile.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(PSID),
    ]
    userenv.CreateAppContainerProfile.restype = ctypes.c_long
    userenv.DeriveAppContainerSidFromAppContainerName.argtypes = [
        wintypes.LPCWSTR,
        ctypes.POINTER(PSID),
    ]
    userenv.DeriveAppContainerSidFromAppContainerName.restype = ctypes.c_long
    advapi32.FreeSid.argtypes = [PSID]
    advapi32.FreeSid.restype = PSID
    advapi32.ConvertSidToStringSidW.argtypes = [PSID, ctypes.POINTER(wintypes.LPWSTR)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi32.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(PSID)]
    advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL
    advapi32.CreateWellKnownSid.argtypes = [
        ctypes.c_int,
        PSID,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.CreateWellKnownSid.restype = wintypes.BOOL
    advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_int,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.SetEntriesInAclW.argtypes = [
        wintypes.ULONG,
        ctypes.POINTER(_ExplicitAccess),
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.SetEntriesInAclW.restype = wintypes.DWORD
    advapi32.SetNamedSecurityInfoW.argtypes = [
        wintypes.LPWSTR,
        ctypes.c_int,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p


_declare()


def profile_sid(name: str) -> str:
    """The string SID of the AppContainer profile ``name``, creating the profile if needed."""
    sid = PSID()
    hr = userenv.CreateAppContainerProfile(name, name, name, None, 0, ctypes.byref(sid))
    if hr == _HRESULT_ALREADY_EXISTS:
        hr = userenv.DeriveAppContainerSidFromAppContainerName(name, ctypes.byref(sid))
    if hr != 0 or not sid.value:
        raise SandboxError(f"AppContainer profile unavailable (HRESULT {hr & 0xFFFFFFFF:#x})")
    try:
        text = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise SandboxError("cannot read the AppContainer SID")
        try:
            return str(text.value)
        finally:
            kernel32.LocalFree(text)
    finally:
        advapi32.FreeSid(sid)


class OwnedSid:
    """A binary SID parsed from its string form, freed by :meth:`free`."""

    def __init__(self, text: str) -> None:
        self.ptr = PSID()
        if not advapi32.ConvertStringSidToSidW(text, ctypes.byref(self.ptr)):
            raise SandboxError("invalid SID")

    def free(self) -> None:
        if self.ptr.value:
            kernel32.LocalFree(self.ptr)
            self.ptr = PSID()


def capability_sids(
    kinds: tuple[int, ...],
) -> tuple[ctypes.Array[SID_AND_ATTRIBUTES], list[object]]:
    """``SID_AND_ATTRIBUTES`` for well-known capabilities, and the buffers that back them."""
    array = (SID_AND_ATTRIBUTES * len(kinds))()
    buffers: list[object] = []
    for index, kind in enumerate(kinds):
        buffer = ctypes.create_string_buffer(_SECURITY_MAX_SID_SIZE)
        size = wintypes.DWORD(_SECURITY_MAX_SID_SIZE)
        if not advapi32.CreateWellKnownSid(kind, None, buffer, ctypes.byref(size)):
            raise SandboxError(f"capability SID {kind} unavailable")
        array[index].Sid = ctypes.cast(buffer, PSID)
        array[index].Attributes = SE_GROUP_ENABLED
        buffers.append(buffer)
    return array, buffers


def grant(path: Path, sid_text: str, access: int) -> None:
    """Add an inheritable allow ACE for ``sid_text`` to ``path`` (and everything below it)."""
    sid = OwnedSid(sid_text)
    old_dacl = ctypes.c_void_p()
    descriptor = ctypes.c_void_p()
    new_dacl = ctypes.c_void_p()
    try:
        error = advapi32.GetNamedSecurityInfoW(
            str(path),
            _SE_FILE_OBJECT,
            _DACL_SECURITY_INFORMATION,
            None,
            None,
            ctypes.byref(old_dacl),
            None,
            ctypes.byref(descriptor),
        )
        if error:
            raise SandboxError(f"cannot read the permissions of {path} (error {error})")
        entry = _ExplicitAccess(
            access,
            _GRANT_ACCESS,
            _SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            _Trustee(None, 0, _TRUSTEE_IS_SID, _TRUSTEE_IS_WELL_KNOWN_GROUP, sid.ptr),
        )
        error = advapi32.SetEntriesInAclW(1, ctypes.byref(entry), old_dacl, ctypes.byref(new_dacl))
        if error:
            raise SandboxError(f"cannot build the permissions of {path} (error {error})")
        error = advapi32.SetNamedSecurityInfoW(
            str(path), _SE_FILE_OBJECT, _DACL_SECURITY_INFORMATION, None, None, new_dacl, None
        )
        if error:
            raise SandboxError(f"cannot change the permissions of {path} (error {error})")
    finally:
        for pointer in (new_dacl, descriptor):
            if pointer.value:
                kernel32.LocalFree(pointer)
        sid.free()


def system_directory() -> Path:
    """``C:\\Windows\\System32`` from the API, not from the (inheritable) environment."""
    kernel32.GetSystemDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    kernel32.GetSystemDirectoryW.restype = wintypes.UINT
    buffer = ctypes.create_unicode_buffer(260)
    length = kernel32.GetSystemDirectoryW(buffer, len(buffer))
    if not 0 < length < len(buffer):
        raise SandboxError("cannot locate the system directory")
    return Path(buffer.value)
