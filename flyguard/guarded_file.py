"""Handle-bound, finite file buffering for explicitly registered local roots.

The resolved path is an advisory lookup, not the release boundary. Windows
opens and holds every directory without following reparse points and without
delete/write sharing, then checks the actual file handle before reading it.
POSIX traverses canonical components using dir_fd/O_NOFOLLOW. This is SDK I/O,
not an OS filter, immutable-content store or filesystem-administrator defense.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import stat
import sys


class FileAccessRefused(ValueError):
    def __init__(self, audit_event_id=None):
        self._audit_event_id = audit_event_id
        super().__init__('Registered file could not be safely buffered')

    @property
    def audit_event_id(self):
        return self._audit_event_id


def valid_limit(value):
    return type(value) is int and 1 <= value < sys.maxsize


def _regular(info):
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1


def _stable(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


if os.name == 'nt':
    import ctypes
    from ctypes import wintypes
    import msvcrt

    class _FileInfo(ctypes.Structure):
        _fields_ = [('attributes', wintypes.DWORD),
            ('creation', wintypes.FILETIME), ('access', wintypes.FILETIME),
            ('write', wintypes.FILETIME), ('volume', wintypes.DWORD),
            ('size_high', wintypes.DWORD), ('size_low', wintypes.DWORD),
            ('links', wintypes.DWORD), ('index_high', wintypes.DWORD), ('index_low', wintypes.DWORD)]

    _kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    _create = _kernel.CreateFileW
    _create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
        wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    _create.restype = wintypes.HANDLE
    _close = _kernel.CloseHandle
    _close.argtypes, _close.restype = [wintypes.HANDLE], wintypes.BOOL
    _information = _kernel.GetFileInformationByHandle
    _information.argtypes, _information.restype = [wintypes.HANDLE, ctypes.POINTER(_FileInfo)], wintypes.BOOL
    _final_name = _kernel.GetFinalPathNameByHandleW
    _final_name.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    _final_name.restype = wintypes.DWORD
    _file_type = _kernel.GetFileType
    _file_type.argtypes, _file_type.restype = [wintypes.HANDLE], wintypes.DWORD
    _drive_type = _kernel.GetDriveTypeW
    _drive_type.argtypes, _drive_type.restype = [wintypes.LPCWSTR], wintypes.UINT
    _INVALID = ctypes.c_void_p(-1).value

    def _win_info(handle):
        result = _FileInfo()
        if not _information(handle, ctypes.byref(result)):
            raise OSError('File handle information is unavailable')
        return result

    def _win_identity(info):
        if not (info.index_high or info.index_low):
            raise ValueError
        return (info.volume, info.index_high, info.index_low)

    def _win_name(handle):
        buffer = ctypes.create_unicode_buffer(32768)
        size = _final_name(handle, buffer, len(buffer), 0)
        if not 0 < size < len(buffer):
            raise OSError('File handle path is unavailable')
        value = buffer.value
        if value.startswith('\\\\?\\UNC\\'):
            raise ValueError
        if value.startswith('\\\\?\\'):
            value = value[4:]
        return Path(value)

    def _win_open(path, *, directory):
        # OPEN_EXISTING, FILE_SHARE_READ only. Holding ancestors prevents their
        # rename/reparse replacement while a descendant is opened and buffered.
        handle = _create(str(path), 0x80 if directory else 0x80000000,
            1, None, 3, 0x00200000 | 0x02000000, None)
        if handle == _INVALID:
            raise OSError('Registered handle could not be opened')
        return handle

    @contextmanager
    def _win_root(root):
        if (len(root.drive) != 2 or root.drive[1] != ':'
                or _drive_type(root.anchor) != 3):
            raise ValueError
        with ExitStack() as stack:
            current = Path(root.anchor)
            paths = [current]
            for component in root.parts[1:]:
                current = current / component
                paths.append(current)
            for path in paths:
                handle = _win_open(path, directory=True)
                stack.callback(_close, handle)
                info = _win_info(handle)
                if not info.attributes & 0x10 or info.attributes & 0x400 or _file_type(handle) != 1:
                    raise ValueError
                if _win_name(handle) != path:
                    raise ValueError
            yield handle, _win_identity(info)

    @contextmanager
    def _win_source(root, identity, relative):
        with _win_root(root) as (_root_handle, actual), ExitStack() as stack:
            if actual != identity:
                raise ValueError
            current = root
            for component in relative.parts[:-1]:
                current = current / component
                handle = _win_open(current, directory=True)
                stack.callback(_close, handle)
                info = _win_info(handle)
                if (not info.attributes & 0x10 or info.attributes & 0x400
                        or _file_type(handle) != 1 or _win_name(handle) != current):
                    raise ValueError
            target = current / relative.name
            handle = _win_open(target, directory=False)
            try:
                info = _win_info(handle)
                if info.attributes & (0x10 | 0x400) or info.links != 1 or _file_type(handle) != 1:
                    raise ValueError
                if _win_name(handle) != target:
                    raise ValueError
                descriptor = msvcrt.open_osfhandle(int(handle), os.O_RDONLY | os.O_BINARY)
            except BaseException:
                _close(handle)
                raise
            # open_osfhandle transfers ownership; fdopen owns it from here.
            try:
                source = os.fdopen(descriptor, 'rb')
            except BaseException:
                os.close(descriptor)
                raise
            with source:
                yield source


@contextmanager
def _posix_root(root):
    if (os.name != 'posix' or os.open not in os.supports_dir_fd
            or not all(hasattr(os, name) for name in ('O_DIRECTORY', 'O_NOFOLLOW', 'O_CLOEXEC', 'O_NONBLOCK'))):
        raise ValueError
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    with ExitStack() as stack:
        descriptor = os.open(root.anchor, flags)
        stack.callback(os.close, descriptor)
        for component in root.parts[1:]:
            descriptor = os.open(component, flags, dir_fd=descriptor)
            stack.callback(os.close, descriptor)
        info = os.fstat(descriptor)
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError
        yield descriptor, (info.st_dev, info.st_ino)


@contextmanager
def _posix_source(root, identity, relative):
    with _posix_root(root) as (descriptor, actual), ExitStack() as stack:
        if actual != identity:
            raise ValueError
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        for component in relative.parts[:-1]:
            descriptor = os.open(component, flags, dir_fd=descriptor)
            stack.callback(os.close, descriptor)
        descriptor = os.open(relative.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
            dir_fd=descriptor)
        try:
            source = os.fdopen(descriptor, 'rb')
        except BaseException:
            os.close(descriptor)
            raise
        with source:
            yield source


class RegisteredFileRoot:
    """Canonical root identity captured by trusted host registration."""
    def __init__(self, root):
        failed = False
        try:
            canonical = Path(root).resolve(strict=True)
            context = _win_root(canonical) if os.name == 'nt' else _posix_root(canonical)
            with context as (_handle, identity):
                self._root, self._identity = canonical, identity
        except (OSError, ValueError, TypeError):
            failed = True
        if failed:
            raise FileAccessRefused() from None

    @property
    def root(self):
        return self._root

    def read(self, relative_path, limit):
        failed, payload = False, None
        try:
            if (type(relative_path) is not str or not relative_path or len(relative_path) > 4096
                    or '\x00' in relative_path or not valid_limit(limit)):
                raise ValueError
            requested = Path(relative_path)
            if requested.is_absolute() or requested.drive or (os.name == 'nt' and ':' in relative_path):
                raise ValueError
            # Keep canonical in-root aliases usable, but never trust this check
            # instead of the subsequent ancestor/actual-handle verification.
            path = (self._root / requested).resolve(strict=True)
            if not path.is_relative_to(self._root):
                raise ValueError
            relative = path.relative_to(self._root)
            if not 1 <= len(relative.parts) <= 64:
                raise ValueError
            context = (_win_source(self._root, self._identity, relative) if os.name == 'nt'
                else _posix_source(self._root, self._identity, relative))
            with context as source:
                before = os.fstat(source.fileno())
                if not _regular(before) or before.st_size > limit:
                    raise ValueError
                payload = source.read(limit + 1)
                after = os.fstat(source.fileno())
                if len(payload) > limit or _stable(before) != _stable(after):
                    raise ValueError
        except (OSError, ValueError, TypeError, OverflowError):
            failed = True
        if failed:
            raise FileAccessRefused() from None
        return payload
