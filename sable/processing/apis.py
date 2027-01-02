"""プログラムがWindowsのライブラリの関数を呼んだ記録を読む。形式は runtime/patch/apis.hpp と一致させる。

関数を呼ぶ前と、戻った後が別の行になる。戻った行のないものは、結果を見ない関数か、戻る前に終わったもので、成否は分からない。
失敗した関数が書くはずだった引数は中身が不定なので、捨てる。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MAX_CALLS = 20000
MAX_HELD = 8192
SHORT = 0xFFFFFFFF

GROUPS: dict[tuple[str, str], str] = {
    ("process", "process"):
        "CreateProcess* CreateProcessAsUser* CreateProcessWithLogonW CreateProcessWithTokenW WinExec ShellExecute* "
        "ShellExecuteEx* system _wsystem OpenProcess TerminateProcess ExitProcess CreateToolhelp32Snapshot "
        "Process32First Process32FirstW Process32Next Process32NextW Module32First Module32FirstW Thread32First "
        "K32EnumProcesses WTSEnumerateProcesses*",
    ("process", "misc"):
        "OpenProcessToken LookupPrivilegeValue* AdjustTokenPrivileges LogonUser* IsUserAnAdmin CheckTokenMembership",
    ("thread", "threading"):
        "CreateThread CreateRemoteThread CreateRemoteThreadEx QueueUserAPC SuspendThread ResumeThread "
        "GetThreadContext SetThreadContext CreateTimerQueueTimer",
    ("system", "system"):
        "SetErrorMode Sleep SleepEx InitiateSystemShutdown* InitiateSystemShutdownEx* ExitWindowsEx LoadLibrary* "
        "LoadLibraryEx* LdrLoadDll LdrGetDllHandle LdrGetProcedureAddress GetModuleHandle* GetProcAddress "
        "IsDebuggerPresent CheckRemoteDebuggerPresent OutputDebugString* SetUnhandledExceptionFilter "
        "RtlAddVectoredExceptionHandler",
    ("memory", "process"):
        "VirtualAlloc VirtualAllocEx VirtualProtect VirtualProtectEx VirtualFree VirtualFreeEx WriteProcessMemory "
        "ReadProcessMemory CreateFileMapping* OpenFileMapping* MapViewOfFile",
    ("system", "misc"):
        "RtlDecompressBuffer FindResource* FindResourceEx* LoadResource SizeofResource GetComputerName* "
        "GetComputerNameEx* GetUserName* GetUserNameEx* GetSystemInfo GetNativeSystemInfo GlobalMemoryStatus "
        "GlobalMemoryStatusEx GetVersionEx* GetSystemMetrics GetSystemFirmwareTable EnumSystemFirmwareTables "
        "GetSystemDefaultLangID GetUserDefaultLangID GetSystemDefaultUILanguage GetUserDefaultUILanguage "
        "GetUserDefaultLCID GetKeyboardLayout GetEnvironmentVariable* SetEnvironmentVariable* GetModuleFileName* "
        "GetSystemDirectory* GetWindowsDirectory* CredEnumerate* CredRead* SystemParametersInfo*",
    ("ipc", "synchronization"):
        "CreateMutex* CreateMutexEx* OpenMutexW OpenMutexA CreateEvent* OpenEvent*",
    ("ipc", "filesystem"): "CreateNamedPipe* CallNamedPipe* WaitNamedPipe*",
    ("file", "filesystem"):
        "CreateFile* CreateFile2 ReadFile WriteFile DeleteFile* CopyFile* CopyFileEx* MoveFile* MoveFileEx* "
        "MoveFileWithProgress* ReplaceFile* CreateDirectory* RemoveDirectory* FindFirstFile* FindFirstFileEx* "
        "SetFileAttributes* GetFileAttributes* SetFileTime GetTempPath* GetTempFileName* DeviceIoControl "
        "GetDriveType* GetLogicalDriveStrings* GetVolumeInformation* GetDiskFreeSpace* GetDiskFreeSpaceEx* "
        "SHGetFolderPath* SHGetSpecialFolderPath* SHGetKnownFolderPath SHFileOperation*",
    ("registry", "registry"):
        "RegOpenKey* RegOpenKeyEx* RegCreateKey* RegCreateKeyEx* RegSetValue* RegSetValueEx* RegSetKeyValue* "
        "RegQueryValueEx* RegGetValue* RegDeleteValue* RegDeleteKey* RegDeleteKeyEx* RegDeleteTree* RegEnumKey* "
        "RegEnumKeyEx* RegEnumValue* RegConnectRegistry* RegSaveKey*",
    ("system", "services"):
        "OpenSCManager* CreateService* OpenService* StartService* ControlService DeleteService ChangeServiceConfig* "
        "EnumServicesStatusEx*",
    ("network", "network"):
        "WSAStartup socket WSASocket* connect WSAConnect WSAConnectByNameW bind listen accept send sendto recv "
        "recvfrom WSASend WSASendTo WSARecv getaddrinfo GetAddrInfoW GetAddrInfoEx* gethostbyname gethostname "
        "DnsQuery_A DnsQuery_UTF8 DnsQuery_W GetAdaptersInfo GetAdaptersAddresses IcmpSendEcho InternetOpen* "
        "InternetConnect* InternetOpenUrl* InternetCrackUrl* InternetReadFile InternetWriteFile InternetSetOption* "
        "InternetGetConnectedState InternetCloseHandle HttpOpenRequest* HttpAddRequestHeaders* HttpSendRequest* "
        "FtpPutFile* FtpGetFile* DeleteUrlCacheEntry* WinHttpOpen WinHttpConnect WinHttpOpenRequest "
        "WinHttpSendRequest WinHttpReceiveResponse WinHttpReadData WinHttpSetOption WinHttpSetTimeouts "
        "WinHttpCrackUrl WinHttpGetIEProxyConfigForCurrentUser URLDownloadToFile* URLDownloadToCacheFile* "
        "ObtainUserAgentString",
    ("system", "crypto"):
        "CryptAcquireContext* CryptCreateHash CryptHashData CryptDeriveKey CryptGenKey CryptImportKey "
        "CryptExportKey CryptEncrypt CryptDecrypt CryptGenRandom CryptProtectData CryptUnprotectData "
        "CryptStringToBinary* CryptBinaryToString* BCryptOpenAlgorithmProvider BCryptGenerateSymmetricKey "
        "BCryptImportKey BCryptImportKeyPair BCryptHashData BCryptEncrypt BCryptDecrypt BCryptGenRandom",
    ("system", "netapi32"):
        "NetUserAdd NetUserDel NetUserEnum NetUserGetInfo NetLocalGroupAddMembers NetShareEnum "
        "NetGetJoinInformation WNetAddConnection2*",
    ("system", "windows"):
        "FindWindow* FindWindowEx* GetForegroundWindow GetWindowText* CreateWindowEx* MessageBox* MessageBoxEx* "
        "GetDesktopWindow BitBlt CreateCompatibleBitmap BlockInput SendInput OpenClipboard GetClipboardData "
        "SetClipboardData",
    ("system", "hooking"):
        "SetWindowsHookEx* GetAsyncKeyState GetKeyState GetKeyboardState RegisterHotKey RegisterRawInputDevices "
        "GetCursorPos GetLastInputInfo",
    ("system", "com"): "CoCreateInstance CoCreateInstanceEx CoGetClassObject CoGetObject CLSIDFromProgID",
}  # fmt: skip
"""(SABLEでの分類, CAPEでの分類) と関数。*はAとWの両方。"""


def _names(text: str) -> list[str]:
    return [n for stem in text.split() for n in ([stem[:-1] + "A", stem[:-1] + "W"] if stem[-1] == "*" else [stem])]


CALLS = {n: kind for kind, text in GROUPS.items() for n in _names(text)}

ARGUMENTS = frozenset((
    "Access AccessType Action Address Agent AlgId Algid AllocationType ApcRoutine ApplicationName BackupFileName "
    "BaseAddress BaseData BinaryPathName BlobType Block Buffer BufferLength BytesRead Callback Caption Class "
    "ClassName ClsContext CmdLine CmdShow Command CommandLine CompressedBuffer CompressedBufferLength "
    "CompressionFormat ComputerName ConnectTimeout ConnectionHandle Container ControlCode CopyFlags Count "
    "CreateDisposition CreationFlags CryptHash CryptKey CurrentDirectory Data DatabaseName Description "
    "DesiredAccess DeviceHandle Directory DirectoryName Disposition Domain DueTime Entropy EventName ExStyle "
    "ExceptionFilter ExistingFileName ExitCode FailIfExists FileAttributes FileHandle FileName FilePath Filter "
    "Final First Flags Folder FolderID ForceAppsClosed Format FreeType FunctionName GroupName HandleName Handler "
    "HashHandle Headers Height HookIdentifier HostName IV Id Implementation InBuffer Index InitialOwner Input "
    "InternetHandle IoControlCode KeyBlob KeyCode Language Length Level LocalFile LogonFlags LogonType MachineName "
    "Message Milliseconds Mode Modifiers Module ModuleAddress ModuleHandle ModuleName MutexName Name NameFormat "
    "NameType NewFile NewFileName NodeName ObjectName OldProtection OpenMode Operation Option Optional Options "
    "Output OutputString Parameter Parameters Password Path PathName Period PipeMode PipeName PostData Prefix "
    "PrivilegeName ProcedureAddress ProcessHandle ProcessId ProcessIdentifier ProcessName ProgID Protection "
    "Provider ProxyBypass ProxyName Reason RebootAfterShutdown ReceiveTimeout Referrer Registry RemoteFile "
    "ReplacedFileName ReplacementFileName RequestData RequestHandle ResolveTimeout ResourceInfo RootPathName Rop "
    "SectionHandle SendTimeout Server ServerName ServerPort Service ServiceControlManager ServiceHandle ServiceName "
    "ServiceType SessionHandle ShareAccess Show Size Socket StartRoutine StartType String Style SubKey "
    "SystemMetricIndex SystemName Table TargetName Text ThreadHandle ThreadId Timeout TokenHandle Type URL "
    "UncompressedBuffer UncompressedBufferLength Url UserAgent UserName Username Value ValueName Verb Version "
    "VersionRequested VolumeName VolumeSerial Width WindowHandle WindowName af buffer dwSize hProcess ip lpAddress "
    "port protocol rclsid riid socket type uiParam "
        "DisplayName ErrorControl ServiceControlHandle ServiceStartName"
).split())  # fmt: skip
"""記録する引数の名前。番地と番号に分ける `=n` などの無名の項目は含まない。"""

ZERO = (
    "Reg", "DnsQuery", "BCrypt", "Net", "WNet", "SHGetFolderPath", "SHGetKnownFolderPath", "SHFileOperation",
    "getaddrinfo", "GetAddrInfo", "URLDownload", "ObtainUserAgentString", "GetAdapters", "CLSIDFromProgID",
    "RtlDecompressBuffer", "WSAStartup", "WSAConnect", "WSASend", "WSARecv", "gethostname",
)  # fmt: skip
"""0が成功。"""
ZERO_NAMES = frozenset({"connect", "bind", "listen"})
NOT_ZERO = frozenset({"WSAConnectByNameW", "RegisterHotKey", "RegisterRawInputDevices"})
MINUS = (
    "CreateFile2",
    "FindFirstFile",
    "GetFileAttributes",
    "CreateToolhelp32Snapshot",
    "CreateNamedPipe",
    "WSASocket",
)
"""-1が失敗。"""
MINUS_NAMES = frozenset({"CreateFileA", "CreateFileW", "socket", "accept", "send", "sendto", "recv", "recvfrom"})
SHELL = frozenset({"ShellExecuteA", "ShellExecuteW", "WinExec"})
ANSWERS = ("IsDebuggerPresent", "IsUserAnAdmin", "GetSystemMetrics", "GetDriveType", "GetSystemDefault",
           "GetUserDefault", "GetKeyboardLayout", "InternetGetConnectedState")  # fmt: skip
"""失敗を表す値がなく、戻り値が答えそのもの。"""
WIDE = ("VirtualAlloc", "MapViewOfFile", "Create", "Open", "Internet", "Http", "WinHttp", "FindResource", "FindWindow")
"""番地やハンドルを返すもの。上の32ビットも見る。"""


def read_paths() -> list[Path]:
    return []


def outcome(name: str, result: int) -> str:
    low = result & SHORT
    if name.startswith(ANSWERS):
        return "success"
    if name in ZERO_NAMES or (name.startswith(ZERO) and name not in NOT_ZERO):
        return "success" if low == 0 else "denied" if name.startswith("Reg") and low == 5 else "failed"
    if name in MINUS_NAMES or name.startswith(MINUS):
        return "failed" if low == SHORT else "success"
    if name in SHELL:
        return "success" if low > 31 else "failed"
    return "success" if (result if name.startswith(WIDE) else low) else "failed"


def printable(raw: bytes) -> str:
    """読めない文字だけを \\x00 の形にする。CAPEの記録と同じ書き方。"""
    return "".join(chr(b) if 0x20 <= b < 0x7F or b in (9, 10, 13) else f"\\x{b:02x}" for b in raw)


def _value(name: str, arguments: dict[str, Any], raw: bytes) -> str:
    """レジストリの文字列は、関数の文字の種類に合わせて読む。"""
    kind = arguments.get("Type")
    if name.startswith("Reg") and kind in ("1", "2", "7") and raw:
        text = raw.decode("utf-16-le" if name.endswith("W") else "latin-1", "replace").rstrip("\0")
        if "\ufffd" not in text:
            return text.replace("\0", "\n")
    return printable(raw)


def _arguments(name: str, given: dict[str, Any]) -> dict[str, str]:
    out = {k: str(v)[:4000] for k, v in given.items() if not k.startswith("~")}
    for k, v in given.items():
        if k.startswith("~"):
            out[k[1:]] = _value(name, out, bytes.fromhex(v))[:4000]
    return out


def run(data: bytes, _: list[str]) -> dict[str, Any]:
    calls: list[dict[str, Any]] = []
    open_calls: dict[tuple[int, int], dict[str, Any]] = {}
    processes: dict[int, dict[str, Any]] = {}
    numbers: dict[int, set[int]] = {}
    malformed = omitted = kept = at = 0
    for line in data.split(b"\n"):
        start, at = at, at + len(line) + 1
        if not line:
            continue
        try:
            row = json.loads(line.decode("utf-8", "replace"))
            n, pid, tid, ns = int(row["n"]), int(row["p"]), int(row["h"]), int(row["t"])
            if min(n, pid, tid, ns) < 0 or max(pid, tid) > SHORT:
                raise ValueError("範囲外")
            p = processes.setdefault(
                pid, {"ended": False, "gone": 0, "left": [], "limited": [], "held": [], "width": 8}
            )
            if "api" in row:
                name = str(row["api"])
                if name not in CALLS:
                    raise ValueError("表にない関数")
                given = _arguments(name, row["v"])
                call = {
                    "ns": ns, "pid": pid, "tid": tid, "api": name, "at": [start, len(line)],
                    "dll": str(row["dll"])[:64], "from": str(row["from"])[:20],
                    "memory": "memory" in row, "outcome": "unobserved", "arguments": given,
                }  # fmt: skip
                if "last" in row:
                    p["limited"].append(name)
                open_calls[pid, n] = call
                if len(calls) < MAX_CALLS:
                    calls.append(call)
                else:
                    omitted += 1
            elif "back" in row:
                result = int(row["r"], 16)
                back = open_calls.pop((pid, int(row["back"])), None)
                if back is None:
                    raise ValueError("呼出しのない戻り")
                back["outcome"] = outcome(back["api"], result)
                back["return"], back["elapsed"] = f"0x{result:x}", max(ns - back["ns"], 0)
                if back["outcome"] == "success":
                    back["arguments"] |= _arguments(back["api"], row["v"])
            elif "held" in row:
                p["width"] = 4 if int(row["width"]) == 4 else 8
                for where, library, function in row["held"]:
                    if kept < MAX_HELD:
                        kept += 1
                        p["held"].append([int(where, 16), str(library)[:64], str(function)[:256]])
            elif "held_limit" in row:
                p["limited"].append("関数の番地の照合")
            elif "end" in row:
                p |= {"ended": True, "gone": int(row["gone"]), "left": str(row["left"]).split()[:64]}
            else:
                raise ValueError("対応していない行")
            numbers.setdefault(pid, set()).add(n)
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            malformed += 1
    calls.sort(key=lambda c: c["ns"])
    for p in processes.values():
        p["held"].sort()
    missing = sum(max(n) + 1 - len(n) for n in numbers.values())
    return {"calls": calls, "processes": {str(k): v for k, v in processes.items()}, "malformed": malformed,
            "missing": missing, "omitted": omitted}  # fmt: skip
