"""Native Windows vault directory ACL gate for an operator-trusted parent.

The directory is created with an explicit protected DACL, never repaired
or replaced silently. Same-user malware and a writable ancestor are out
of scope. This is not a complete handle-based filesystem sandbox.
"""
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import re
import stat


class DirectorySecurityError(Exception):
    """Sanitized directory security failure."""


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [("nLength", wintypes.DWORD),
                ("lpSecurityDescriptor", ctypes.c_void_p),
                ("bInheritHandle", wintypes.BOOL)]


class _AclSize(ctypes.Structure):
    _fields_ = [("AceCount", wintypes.DWORD),
                ("AclBytesInUse", wintypes.DWORD),
                ("AclBytesFree", wintypes.DWORD)]


class _AceHeader(ctypes.Structure):
    _fields_ = [("AceType", ctypes.c_ubyte),
                ("AceFlags", ctypes.c_ubyte),
                ("AceSize", wintypes.WORD)]


def _checked_path(path, *, existing=True):
    try:
        path = Path(path)
        if (not path.is_absolute() or re.fullmatch(r"[A-Za-z]:", path.drive) is None
                or ".." in path.parts or path == path.parent
                or any(part.endswith((" ", ".")) or ":" in part
                       for part in path.parts[1:])
                or path.is_reserved()):
            raise DirectorySecurityError("Absolute local Windows directory required")
        for part in reversed((path, *path.parents) if existing else tuple(path.parents)):
            info = part.lstat()
            if (not stat.S_ISDIR(info.st_mode)
                    or getattr(info, "st_file_attributes", 0) & 0x400):
                raise DirectorySecurityError("Reparse or non-directory path refused")
        return path
    except (OSError, ValueError, TypeError):
        raise DirectorySecurityError("Cannot verify directory path") from None


class PrivateDirectory:
    def __init__(self):
        if os.name != "nt":
            raise DirectorySecurityError("Windows directory security required")
        try:
            self.adv = ctypes.WinDLL("advapi32.dll", use_last_error=True)
            self.kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True)
            ptr = ctypes.c_void_p
            pptr = ctypes.POINTER(ptr)
            dword = wintypes.DWORD
            pdword = ctypes.POINTER(dword)
            boolean = wintypes.BOOL
            word = wintypes.WORD
            self._bind(self.kernel, "GetCurrentProcess", [], ptr)
            self._bind(self.kernel, "CloseHandle", [ptr], boolean)
            self._bind(self.kernel, "LocalFree", [ptr], ptr)
            self._bind(self.kernel, "CreateDirectoryW",
                       [wintypes.LPCWSTR, ctypes.POINTER(_SecurityAttributes)], boolean)
            self._bind(self.adv, "OpenProcessToken", [ptr, dword, pptr], boolean)
            self._bind(self.adv, "GetTokenInformation", [ptr, ctypes.c_int, ptr, dword, pdword], boolean)
            self._bind(self.adv, "ConvertSidToStringSidW", [ptr, pptr], boolean)
            self._bind(self.adv, "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                       [wintypes.LPCWSTR, dword, pptr, pdword], boolean)
            self._bind(self.adv, "GetNamedSecurityInfoW",
                       [wintypes.LPWSTR, ctypes.c_int, dword, pptr, pptr, pptr, pptr, pptr], dword)
            self._bind(self.adv, "GetSecurityDescriptorControl",
                       [ptr, ctypes.POINTER(word), pdword], boolean)
            self._bind(self.adv, "GetAclInformation", [ptr, ptr, dword, ctypes.c_int], boolean)
            self._bind(self.adv, "GetAce", [ptr, dword, pptr], boolean)
            self.sid = self._current_sid()
        except (OSError, AttributeError):
            raise DirectorySecurityError("Windows directory security unavailable") from None

    @staticmethod
    def _bind(dll, name, args, result):
        fn = getattr(dll, name)
        fn.argtypes = args
        fn.restype = result

    def _sid_string(self, sid):
        result = ctypes.c_void_p()
        if not sid or not self.adv.ConvertSidToStringSidW(sid, ctypes.byref(result)):
            raise DirectorySecurityError("Cannot read Windows identity")
        try:
            return ctypes.wstring_at(result.value)
        finally:
            self.kernel.LocalFree(result)

    def _current_sid(self):
        token = ctypes.c_void_p()
        if not self.adv.OpenProcessToken(self.kernel.GetCurrentProcess(), 8, ctypes.byref(token)):
            raise DirectorySecurityError("Cannot inspect process identity")
        try:
            size = wintypes.DWORD()
            self.adv.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
            if not 1 <= size.value <= 65536:
                raise DirectorySecurityError("Cannot inspect process identity")
            buffer = ctypes.create_string_buffer(size.value)
            if not self.adv.GetTokenInformation(token, 1, buffer, size, ctypes.byref(size)):
                raise DirectorySecurityError("Cannot inspect process identity")
            sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
            text = self._sid_string(sid)
            if re.fullmatch(r"S-1-[0-9]+(?:-[0-9]+)+", text) is None or text == "S-1-5-18":
                raise DirectorySecurityError("Ordinary Windows user identity required")
            return text
        finally:
            self.kernel.CloseHandle(token)

    def create(self, directory):
        """Create a new child in a trusted existing parent; do not adopt it silently."""
        path = _checked_path(directory, existing=False)
        descriptor = ctypes.c_void_p()
        sddl = f"O:{self.sid}D:P(A;OICI;FA;;;{self.sid})(A;OICI;FA;;;SY)"
        if not self.adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, 1, ctypes.byref(descriptor), None):
            raise DirectorySecurityError("Cannot construct private directory ACL")
        try:
            attrs = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor.value, False)
            if not self.kernel.CreateDirectoryW(str(path), ctypes.byref(attrs)):
                raise DirectorySecurityError("Cannot create new private vault directory")
        finally:
            self.kernel.LocalFree(descriptor)
        return self.verify(path)

    def verify(self, directory):
        path = _checked_path(directory)
        owner, dacl, descriptor = (ctypes.c_void_p() for _ in range(3))
        status = self.adv.GetNamedSecurityInfoW(
            str(path), 1, 5, ctypes.byref(owner), None,
            ctypes.byref(dacl), None, ctypes.byref(descriptor))
        try:
            if status != 0 or not descriptor or not dacl or self._sid_string(owner) != self.sid:
                raise DirectorySecurityError("Unexpected vault owner or missing DACL")
            control, revision = wintypes.WORD(), wintypes.DWORD()
            if (not self.adv.GetSecurityDescriptorControl(
                    descriptor, ctypes.byref(control), ctypes.byref(revision))
                    or not control.value & 0x1000):
                raise DirectorySecurityError("Vault DACL must be protected from inheritance")
            info = _AclSize()
            if (not self.adv.GetAclInformation(dacl, ctypes.byref(info), ctypes.sizeof(info), 2)
                    or info.AceCount != 2):
                raise DirectorySecurityError("Unexpected vault access entries")
            identities = set()
            for index in range(info.AceCount):
                address = ctypes.c_void_p()
                if not self.adv.GetAce(dacl, index, ctypes.byref(address)) or not address:
                    raise DirectorySecurityError("Cannot inspect vault access entry")
                header = _AceHeader.from_address(address.value)
                # ACCESS_ALLOWED_ACE: exact object/container inheritance,
                # FILE_ALL_ACCESS, and an inline SID after header and mask.
                if (header.AceType != 0 or header.AceFlags != 3 or header.AceSize < 20
                        or wintypes.DWORD.from_address(address.value + 4).value != 0x1F01FF):
                    raise DirectorySecurityError("Unexpected vault access entry")
                identities.add(self._sid_string(address.value + 8))
            if identities != {self.sid, "S-1-5-18"}:
                raise DirectorySecurityError("Unexpected vault access identities")
            return path
        finally:
            if descriptor:
                self.kernel.LocalFree(descriptor)
