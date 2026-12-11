"""Start a process inside an AppContainer with stdio pipes (Windows only).

``subprocess.Popen`` cannot pass ``SECURITY_CAPABILITIES``, so the process is created here with
``CreateProcessW`` and wrapped in :class:`ContainedProcess`, which offers the part of the Popen
interface the runner uses. Only the three pipe ends are inherited (an explicit handle list), and
the process starts inside the caller's kill-on-close Job object when one is given.
"""

import sys

# Reason: a platform guard, not a check; it lets mypy skip this module on other systems.
assert sys.platform == "win32"  # noqa: S101  # nosec B101

import _winapi
import contextlib
import ctypes
import msvcrt
import os

# Reason: list2cmdline and TimeoutExpired only; nothing is spawned through subprocess here.
import subprocess  # nosec B404
from collections.abc import Mapping, Sequence
from ctypes import wintypes
from pathlib import Path
from typing import IO

from audidash_core.sandbox import SandboxError
from audidash_core.sandbox._win32 import (
    CAPABILITY_INTERNET_CLIENT,
    CAPABILITY_PRIVATE_NETWORK,
    PSID,
    SID_AND_ATTRIBUTES,
    OwnedSid,
    capability_sids,
    kernel32,
)

_EXTENDED_STARTUPINFO_PRESENT = 0x00080000
_CREATE_NEW_PROCESS_GROUP = 0x00000200
_CREATE_UNICODE_ENVIRONMENT = 0x00000400
_STARTF_USESTDHANDLES = 0x00000100
_ATTR_HANDLE_LIST = 0x00020002
_ATTR_SECURITY_CAPABILITIES = 0x00020009
_ATTR_JOB_LIST = 0x0002000D
_WAIT_OBJECT_0 = 0
_WAIT_TIMEOUT = 0x102
_INFINITE = 0xFFFFFFFF
_STILL_ACTIVE = 259


class _SecurityCapabilities(ctypes.Structure):
    _fields_ = [
        ("AppContainerSid", PSID),
        ("Capabilities", ctypes.POINTER(SID_AND_ATTRIBUTES)),
        ("CapabilityCount", wintypes.DWORD),
        ("Reserved", wintypes.DWORD),
    ]


class _StartupInfo(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class _StartupInfoEx(ctypes.Structure):
    _fields_ = [("StartupInfo", _StartupInfo), ("lpAttributeList", ctypes.c_void_p)]


class _ProcessInformation(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


def _declare() -> None:
    kernel32.InitializeProcThreadAttributeList.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.InitializeProcThreadAttributeList.restype = wintypes.BOOL
    kernel32.UpdateProcThreadAttribute.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    kernel32.UpdateProcThreadAttribute.restype = wintypes.BOOL
    kernel32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
    kernel32.DeleteProcThreadAttributeList.restype = None
    kernel32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.BOOL,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    kernel32.CreateProcessW.restype = wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL


_declare()


class ContainedProcess:
    """A running AppContainer process: the subset of ``subprocess.Popen`` the runner uses."""

    def __init__(
        self,
        args: Sequence[str],
        info: _ProcessInformation,
        stdio: tuple[IO[bytes], IO[bytes], IO[bytes]],
    ) -> None:
        self.args = list(args)
        self._handle: int | None = int(info.hProcess)
        self._pid = int(info.dwProcessId)
        self._returncode: int | None = None
        self.stdin: IO[bytes] | None = stdio[0]
        self.stdout: IO[bytes] | None = stdio[1]
        self.stderr: IO[bytes] | None = stdio[2]

    @property
    def pid(self) -> int:
        return self._pid

    @property
    def returncode(self) -> int | None:
        return self._returncode

    def _reap(self) -> int:
        code = wintypes.DWORD()
        if self._handle is None or not kernel32.GetExitCodeProcess(
            self._handle, ctypes.byref(code)
        ):
            raise OSError(ctypes.get_last_error(), "GetExitCodeProcess failed")
        self._returncode = int(code.value)
        self._close_handle()
        return self._returncode

    def poll(self) -> int | None:
        if self._returncode is not None or self._handle is None:
            return self._returncode
        if kernel32.WaitForSingleObject(self._handle, 0) == _WAIT_OBJECT_0:
            return self._reap()
        return None

    def wait(self, timeout: float | None = None) -> int:
        if self._returncode is not None or self._handle is None:
            return self._returncode if self._returncode is not None else -1
        millis = _INFINITE if timeout is None else max(0, int(timeout * 1000))
        outcome = kernel32.WaitForSingleObject(self._handle, millis)
        if outcome == _WAIT_TIMEOUT:
            raise subprocess.TimeoutExpired(self.args, timeout or 0)
        if outcome != _WAIT_OBJECT_0:
            raise OSError(ctypes.get_last_error(), "WaitForSingleObject failed")
        return self._reap()

    def kill(self) -> None:
        if self._returncode is None and self._handle is not None:
            kernel32.TerminateProcess(self._handle, 1)

    def _close_handle(self) -> None:
        if self._handle is not None:
            kernel32.CloseHandle(self._handle)
            self._handle = None

    def __del__(self) -> None:
        self._close_handle()


def _environment_block(env: Mapping[str, str]) -> ctypes.Array[ctypes.c_wchar]:
    for key, value in env.items():
        if not key or "=" in key or "\0" in key or "\0" in value:
            raise SandboxError(f"invalid environment variable {key!r}")
    pairs = sorted(env.items(), key=lambda item: item[0].upper())
    return ctypes.create_unicode_buffer("".join(f"{k}={v}\0" for k, v in pairs) + "\0")


class _Pipes:
    """Three anonymous pipes; the child ends are inheritable, the parent ends become files."""

    def __init__(self) -> None:
        self.child: list[int] = []
        self.parent: list[int] = []
        try:
            for child_reads in (True, False, False):  # stdin, stdout, stderr
                read, write = _winapi.CreatePipe(None, 0)
                child, parent = (read, write) if child_reads else (write, read)
                os.set_handle_inheritable(child, True)
                self.child.append(child)
                self.parent.append(parent)
        except OSError:
            self.close_all()
            raise

    def close_child(self) -> None:
        for handle in self.child:
            with contextlib.suppress(OSError):
                _winapi.CloseHandle(handle)
        self.child = []

    def close_all(self) -> None:
        self.close_child()
        for handle in self.parent:
            with contextlib.suppress(OSError):
                _winapi.CloseHandle(handle)
        self.parent = []

    def files(self) -> tuple[IO[bytes], IO[bytes], IO[bytes]]:
        stdin, stdout, stderr = self.parent
        self.parent = []
        return (
            open(msvcrt.open_osfhandle(stdin, 0), "wb"),  # noqa: SIM115 - owned by the process
            open(msvcrt.open_osfhandle(stdout, os.O_RDONLY), "rb"),  # noqa: SIM115
            open(msvcrt.open_osfhandle(stderr, os.O_RDONLY), "rb"),  # noqa: SIM115
        )


class _Attributes:
    """A ``PROC_THREAD_ATTRIBUTE_LIST`` that keeps the buffers it points to alive."""

    def __init__(self, count: int) -> None:
        size = ctypes.c_size_t()
        kernel32.InitializeProcThreadAttributeList(None, count, 0, ctypes.byref(size))
        self.buffer = ctypes.create_string_buffer(size.value)
        if not kernel32.InitializeProcThreadAttributeList(
            self.buffer, count, 0, ctypes.byref(size)
        ):
            raise OSError(ctypes.get_last_error(), "InitializeProcThreadAttributeList failed")
        self._keep: list[object] = []

    def add(self, attribute: int, value: ctypes._CData, size: int) -> None:
        self._keep.append(value)
        if not kernel32.UpdateProcThreadAttribute(
            self.buffer, 0, attribute, ctypes.byref(value), size, None, None
        ):
            raise OSError(ctypes.get_last_error(), "UpdateProcThreadAttribute failed")

    def delete(self) -> None:
        kernel32.DeleteProcThreadAttributeList(self.buffer)


def _create(
    argv: Sequence[str],
    sid: OwnedSid,
    pipes: _Pipes,
    cwd: Path,
    env: Mapping[str, str],
    job: int | None,
) -> _ProcessInformation:
    caps, cap_buffers = capability_sids((CAPABILITY_INTERNET_CLIENT, CAPABILITY_PRIVATE_NETWORK))
    security = _SecurityCapabilities(sid.ptr, caps, len(caps), 0)
    handles = (wintypes.HANDLE * 3)(*pipes.child)
    attributes = _Attributes(3 if job is not None else 2)
    try:
        attributes.add(_ATTR_SECURITY_CAPABILITIES, security, ctypes.sizeof(security))
        attributes.add(_ATTR_HANDLE_LIST, handles, ctypes.sizeof(handles))
        if job is not None:
            jobs = (wintypes.HANDLE * 1)(job)
            attributes.add(_ATTR_JOB_LIST, jobs, ctypes.sizeof(jobs))
        startup = _StartupInfoEx()
        startup.StartupInfo.cb = ctypes.sizeof(startup)
        startup.StartupInfo.dwFlags = _STARTF_USESTDHANDLES
        startup.StartupInfo.hStdInput, startup.StartupInfo.hStdOutput = pipes.child[:2]
        startup.StartupInfo.hStdError = pipes.child[2]
        startup.lpAttributeList = ctypes.cast(attributes.buffer, ctypes.c_void_p)
        info = _ProcessInformation()
        flags = (
            _EXTENDED_STARTUPINFO_PRESENT | _CREATE_NEW_PROCESS_GROUP | _CREATE_UNICODE_ENVIRONMENT
        )
        command = ctypes.create_unicode_buffer(subprocess.list2cmdline(argv))
        block = _environment_block(env)
        if not kernel32.CreateProcessW(
            argv[0], command, None, None, True, flags, block, str(cwd),
            ctypes.byref(startup), ctypes.byref(info),
        ):  # fmt: skip
            raise OSError(ctypes.get_last_error(), "CreateProcessW failed")
    finally:
        attributes.delete()
        del cap_buffers
    return info


def start(
    argv: Sequence[str], sid_text: str, cwd: Path, env: Mapping[str, str], job: int | None
) -> ContainedProcess:
    """Start ``argv`` in the AppContainer ``sid_text``; stdio are pipes to this process."""
    if not argv:
        raise ValueError("empty command line")
    sid = OwnedSid(sid_text)
    pipes = _Pipes()
    try:
        info = _create(argv, sid, pipes, cwd, env, job)
    except BaseException:
        pipes.close_all()
        raise
    finally:
        sid.free()
    pipes.close_child()
    kernel32.CloseHandle(info.hThread)
    return ContainedProcess(argv, info, pipes.files())
