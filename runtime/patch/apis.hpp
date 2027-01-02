// SABLE: the calls that a program makes to Windows' libraries, and which of their functions it holds the addresses of. GPL-3.0.
// A part of observe.cpp, which includes it once.
//
// An int 3 stands at the start of each function of the table. Who comes from the program's own code is written down with the arguments;
// who comes from Windows itself is not. The first instruction then runs from a copy, so the int 3 stays and no other thread slips by.
#pragma once

namespace pn {
namespace {

// Arguments: name=<type><which, from 0>[:<where its size is>], with > before what is read when the function is back.
//   i h q  number, in hex, of the size of a pointer    p  address or handle     d P  the number, the address that it points to
//   s u t  text, empty for none: ANSI, UTF-16, as the last letter of the function's name says    A U  the same as ANSI_STRING, UNICODE_STRING    c  GUID    n  SOCKADDR (ip and port)
//   b B    bytes, whose count is an argument, is where one points to    r  bytes, as many as were returned    v  WSABUFs    G  DATA_BLOB
//   k f o w  the key, file, process, module that a handle stands for    x  SHELLEXECUTEINFO    g  PROCESS_INFORMATION    e  PROCESSENTRY32
// A star in a function's name stands for both A and W.
struct Api {
    const char* name;
    bool result;  // read also when it is back. Not for those that look at who called them, or that call the program
    const char* arguments;
    u32 most = 256;  // lines, of one process
};

constexpr Api kApis[] = {
    // processes and threads
    {"CreateProcess*", true, "ApplicationName=t0 CommandLine=t1 CreationFlags=h5 CurrentDirectory=t7 >=g9"},
    {"CreateProcessAsUser*", true, "ApplicationName=t1 CommandLine=t2 CreationFlags=h6 CurrentDirectory=t8 >=g10"},
    {"CreateProcessWithLogonW", true, "Username=u0 Domain=u1 Password=u2 LogonFlags=h3 ApplicationName=u4 CommandLine=u5 CreationFlags=h6 >=g10"},
    {"CreateProcessWithTokenW", true, "LogonFlags=h1 ApplicationName=u2 CommandLine=u3 CreationFlags=h4 >=g8"},
    {"WinExec", true, "CmdLine=s0 CmdShow=i1"},
    {"ShellExecute*", true, "Operation=t1 FilePath=t2 Parameters=t3 Directory=t4 Show=i5"},
    {"ShellExecuteEx*", true, "=x0"},
    {"system", false, "Command=s0"},
    {"_wsystem", false, "Command=u0"},
    {"OpenProcess", true, "DesiredAccess=h0 ProcessIdentifier=i2"},
    {"TerminateProcess", false, "ProcessHandle=p0 ProcessId=o0 ExitCode=h1"},
    {"ExitProcess", false, "ExitCode=h0"},
    {"CreateThread", true, "StartRoutine=p2 Parameter=p3 CreationFlags=h4"},
    {"CreateRemoteThread", true, "ProcessHandle=p0 ProcessId=o0 StartRoutine=p3 Parameter=p4 CreationFlags=h5"},
    {"CreateRemoteThreadEx", true, "ProcessHandle=p0 ProcessId=o0 StartRoutine=p3 Parameter=p4 CreationFlags=h5"},
    {"QueueUserAPC", true, "ApcRoutine=p0 ThreadHandle=p1 Parameter=p2"},
    {"SuspendThread", false, "ThreadHandle=p0"},
    {"ResumeThread", false, "ThreadHandle=p0"},
    {"GetThreadContext", true, "ThreadHandle=p0"},
    {"SetThreadContext", true, "ThreadHandle=p0"},
    {"CreateToolhelp32Snapshot", true, "Flags=h0 ProcessId=i1"},
    {"Process32First", true, ">=e1"},
    {"Process32FirstW", true, ">=e1"},
    {"Process32Next", true, ">=e1"},
    {"Process32NextW", true, ">=e1"},
    {"Module32First", false, ""},
    {"Module32FirstW", false, ""},
    {"Thread32First", false, ""},
    {"K32EnumProcesses", true, ""},
    {"OpenProcessToken", true, "ProcessHandle=p0 ProcessId=o0 DesiredAccess=h1"},
    {"LookupPrivilegeValue*", true, "SystemName=t0 PrivilegeName=t1"},
    {"AdjustTokenPrivileges", true, "TokenHandle=p0"},
    {"LogonUser*", true, "Username=t0 Domain=t1 Password=t2 LogonType=i3"},
    {"WTSEnumerateProcesses*", true, ""},
    {"IsUserAnAdmin", true, ""},
    {"CheckTokenMembership", true, ""},
    {"SetErrorMode", false, "Mode=h0"},
    {"Sleep", false, "Milliseconds=i0"},
    {"SleepEx", false, "Milliseconds=i0"},
    {"CreateTimerQueueTimer", true, "Callback=p2 Parameter=p3 DueTime=i4 Period=i5"},
    {"InitiateSystemShutdown*", true, "MachineName=t0 Message=t1 Timeout=i2 ForceAppsClosed=i3 RebootAfterShutdown=i4"},
    {"InitiateSystemShutdownEx*", true, "MachineName=t0 Message=t1 Timeout=i2 ForceAppsClosed=i3 RebootAfterShutdown=i4 Reason=h5"},
    {"ExitWindowsEx", true, "Flags=h0 Reason=h1"},
    // memory
    {"VirtualAlloc", true, "lpAddress=p0 dwSize=q1 AllocationType=h2 Protection=h3"},
    {"VirtualAllocEx", true, "hProcess=p0 ProcessId=o0 lpAddress=p1 dwSize=q2 AllocationType=h3 Protection=h4"},
    {"VirtualProtect", true, "Address=p0 Size=q1 Protection=h2 >OldProtection=P3"},
    {"VirtualProtectEx", true, "ProcessHandle=p0 ProcessId=o0 Address=p1 Size=q2 Protection=h3 >OldProtection=P4"},
    {"VirtualFree", false, "lpAddress=p0 dwSize=q1 FreeType=h2"},
    {"VirtualFreeEx", false, "ProcessHandle=p0 ProcessId=o0 Address=p1 Size=q2 FreeType=h3"},
    {"WriteProcessMemory", true, "ProcessHandle=p0 ProcessId=o0 BaseAddress=p1 Buffer=b2:3 BufferLength=q3"},
    {"ReadProcessMemory", true, "ProcessHandle=p0 ProcessId=o0 BaseAddress=p1 Size=q3 >Buffer=b2:3"},
    {"CreateFileMapping*", true, "FileHandle=p0 HandleName=f0 Protection=h2 Name=t5"},
    {"OpenFileMapping*", true, "DesiredAccess=h0 Name=t2"},
    {"MapViewOfFile", true, "SectionHandle=p0 DesiredAccess=h1 Size=q4"},
    {"RtlDecompressBuffer", true, "CompressionFormat=h0 UncompressedBufferLength=i2 CompressedBuffer=b3:4 CompressedBufferLength=i4 >UncompressedBuffer=B1:5"},
    // libraries
    {"LoadLibrary*", false, "FileName=t0", 512},
    {"LoadLibraryEx*", false, "FileName=t0 Flags=h2", 512},
    {"LdrLoadDll", false, "FileName=U2", 512},
    {"LdrGetDllHandle", false, "FileName=U2"},
    {"LdrGetProcedureAddress", false, "ModuleName=w0 ModuleHandle=p0 FunctionName=A1", 1024},
    {"GetModuleHandle*", false, "FileName=t0"},
    {"GetProcAddress", false, "ModuleName=w0 ModuleHandle=p0 FunctionName=s1", 1024},
    {"FindResource*", true, "Module=p0 Name=t1 Type=t2"},
    {"FindResourceEx*", true, "Module=p0 Type=t1 Name=t2 Language=h3"},
    {"LoadResource", false, "Module=p0 ResourceInfo=p1"},
    {"SizeofResource", true, "ModuleHandle=p0 ResourceInfo=p1"},
    // debugging
    {"IsDebuggerPresent", true, ""},
    {"CheckRemoteDebuggerPresent", true, "ProcessHandle=p0 ProcessId=o0"},
    {"OutputDebugString*", false, "OutputString=t0"},
    {"SetUnhandledExceptionFilter", false, "ExceptionFilter=p0"},
    {"RtlAddVectoredExceptionHandler", false, "First=i0 Handler=p1"},
    // names shared between programs
    {"CreateMutex*", true, "InitialOwner=i1 MutexName=t2"},
    {"CreateMutexEx*", true, "MutexName=t1 Flags=h2"},
    {"OpenMutexW", true, "DesiredAccess=h0 MutexName=t2"},
    {"OpenMutexA", true, "DesiredAccess=h0 MutexName=t2"},
    {"CreateEvent*", true, "EventName=t3"},
    {"OpenEvent*", true, "DesiredAccess=h0 EventName=t2"},
    {"CreateNamedPipe*", true, "PipeName=t0 OpenMode=h1 PipeMode=h2"},
    {"CallNamedPipe*", true, "PipeName=t0 Buffer=b1:2"},
    {"WaitNamedPipe*", true, "PipeName=t0 Timeout=i1"},
    // files
    {"CreateFile*", true, "FileName=t0 DesiredAccess=h1 ShareAccess=h2 CreateDisposition=i4 FileAttributes=h5"},
    {"CreateFile2", true, "FileName=u0 DesiredAccess=h1 ShareAccess=h2 CreateDisposition=i3"},
    {"ReadFile", false, "FileHandle=p0 HandleName=f0 Length=i2"},
    {"WriteFile", false, "FileHandle=p0 HandleName=f0 Buffer=b1:2 Length=i2"},
    {"DeleteFile*", true, "FileName=t0"},
    {"CopyFile*", true, "ExistingFileName=t0 NewFileName=t1 FailIfExists=i2"},
    {"CopyFileEx*", true, "ExistingFileName=t0 NewFileName=t1 CopyFlags=h5"},
    {"MoveFile*", true, "ExistingFileName=t0 NewFileName=t1"},
    {"MoveFileEx*", true, "ExistingFileName=t0 NewFileName=t1 Flags=h2"},
    {"MoveFileWithProgress*", true, "ExistingFileName=t0 NewFileName=t1 Flags=h4"},
    {"ReplaceFile*", true, "ReplacedFileName=t0 ReplacementFileName=t1 BackupFileName=t2"},
    {"CreateDirectory*", true, "DirectoryName=t0"},
    {"RemoveDirectory*", true, "DirectoryName=t0"},
    {"FindFirstFile*", true, "FileName=t0"},
    {"FindFirstFileEx*", true, "FileName=t0"},
    {"SetFileAttributes*", true, "FileName=t0 FileAttributes=h1"},
    {"GetFileAttributes*", true, "FileName=t0"},
    {"SetFileTime", true, "FileHandle=p0 HandleName=f0"},
    {"GetTempPath*", true, ">Path=t1"},
    {"GetTempFileName*", true, "PathName=t0 Prefix=t1 >FileName=t3"},
    {"DeviceIoControl", true, "DeviceHandle=p0 IoControlCode=h1 InBuffer=b2:3"},
    {"GetDriveType*", true, "RootPathName=t0"},
    {"GetLogicalDriveStrings*", true, ""},
    {"GetVolumeInformation*", true, "RootPathName=t0 >VolumeName=t1 >VolumeSerial=P3"},
    {"GetDiskFreeSpace*", true, "RootPathName=t0"},
    {"GetDiskFreeSpaceEx*", true, "DirectoryName=t0"},
    {"SHGetFolderPath*", true, "Folder=h1 >Path=t4"},
    {"SHGetSpecialFolderPath*", true, "Folder=h2 >Path=t1"},
    {"SHGetKnownFolderPath", true, "FolderID=c0 Flags=h1"},
    {"SHFileOperation*", true, ""},
    // the registry
    {"RegOpenKey*", true, "Registry=k0 SubKey=t1"},
    {"RegOpenKeyEx*", true, "Registry=k0 SubKey=t1 DesiredAccess=h3"},
    {"RegCreateKey*", true, "Registry=k0 SubKey=t1"},
    {"RegCreateKeyEx*", true, "Registry=k0 SubKey=t1 Class=t3 Access=h5 >Disposition=d8"},
    {"RegSetValue*", true, "Registry=k0 SubKey=t1 Type=i2 Buffer=t3"},
    {"RegSetValueEx*", true, "Registry=k0 ValueName=t1 Type=i3 Buffer=b4:5 BufferLength=i5"},
    {"RegSetKeyValue*", true, "Registry=k0 SubKey=t1 ValueName=t2 Type=i3 Buffer=b4:5 BufferLength=i5"},
    {"RegQueryValueEx*", true, "Registry=k0 ValueName=t1 >Type=d3 >Data=B4:5"},
    {"RegGetValue*", true, "Registry=k0 SubKey=t1 ValueName=t2 Flags=h3 >Type=d4 >Data=B5:6"},
    {"RegDeleteValue*", true, "Registry=k0 ValueName=t1"},
    {"RegDeleteKey*", true, "Registry=k0 SubKey=t1"},
    {"RegDeleteKeyEx*", true, "Registry=k0 SubKey=t1 Access=h2"},
    {"RegDeleteTree*", true, "Registry=k0 SubKey=t1"},
    {"RegEnumKey*", true, "Registry=k0 Index=i1 >Name=t2"},
    {"RegEnumKeyEx*", true, "Registry=k0 Index=i1 >Name=t2"},
    {"RegEnumValue*", true, "Registry=k0 Index=i1 >ValueName=t2"},
    {"RegConnectRegistry*", true, "MachineName=t0 Registry=k1"},
    {"RegSaveKey*", true, "Registry=k0 FileName=t1"},
    // services
    {"OpenSCManager*", true, "MachineName=t0 DatabaseName=t1 DesiredAccess=h2"},
    {"CreateService*", true,
     "ServiceControlHandle=p0 ServiceName=t1 DisplayName=t2 DesiredAccess=h3 ServiceType=i4 StartType=i5 ErrorControl=i6 BinaryPathName=t7 "
     "ServiceStartName=t11 Password=t12"},
    {"OpenService*", true, "ServiceControlManager=p0 ServiceName=t1 DesiredAccess=h2"},
    {"StartService*", true, "ServiceHandle=p0"},
    {"ControlService", true, "ServiceHandle=p0 ControlCode=i1"},
    {"DeleteService", true, "ServiceHandle=p0"},
    {"ChangeServiceConfig*", true, "ServiceHandle=p0 ServiceType=i1 StartType=i2 BinaryPathName=t4"},
    {"EnumServicesStatusEx*", true, ""},
    // sockets and names
    {"WSAStartup", true, "VersionRequested=h0"},
    {"socket", true, "af=i0 type=i1 protocol=i2"},
    {"WSASocket*", true, "af=i0 type=i1 protocol=i2"},
    {"connect", true, "socket=i0 =n1:2"},
    {"WSAConnect", true, "socket=i0 =n1:2"},
    {"WSAConnectByNameW", true, "NodeName=u1 ServiceName=u2"},
    {"bind", true, "socket=i0 =n1:2"},
    {"listen", true, "socket=i0"},
    {"accept", true, "socket=i0"},
    {"send", true, "socket=i0 buffer=b1:2"},
    {"sendto", true, "socket=i0 buffer=b1:2 =n4:5"},
    {"recv", true, "socket=i0 >buffer=r1"},
    {"recvfrom", true, "socket=i0 >buffer=r1"},
    {"WSASend", true, "Socket=i0 Buffer=v1:2"},
    {"WSASendTo", true, "socket=i0 Buffer=v1:2 =n5:6"},
    {"WSARecv", true, "socket=i0"},
    {"getaddrinfo", true, "NodeName=s0 ServiceName=s1"},
    {"GetAddrInfoW", true, "NodeName=u0 ServiceName=u1"},
    {"GetAddrInfoEx*", true, "Name=t0 ServiceName=t1"},
    {"gethostbyname", true, "Name=s0"},
    {"gethostname", true, ">HostName=s0"},
    {"DnsQuery_A", true, "Name=s0 Type=i1 Options=h2"},
    {"DnsQuery_UTF8", true, "Name=s0 Type=i1 Options=h2"},
    {"DnsQuery_W", true, "Name=u0 Type=i1 Options=h2"},
    {"GetAdaptersInfo", true, ""},
    {"GetAdaptersAddresses", true, ""},
    {"IcmpSendEcho", true, "RequestData=b2:3"},
    // HTTP
    {"InternetOpen*", true, "Agent=t0 AccessType=h1 ProxyName=t2 ProxyBypass=t3 Flags=h4"},
    {"InternetConnect*", true, "InternetHandle=p0 ServerName=t1 ServerPort=i2 Username=t3 Password=t4 Service=i5 Flags=h6"},
    {"InternetOpenUrl*", true, "ConnectionHandle=p0 URL=t1 Headers=t2 Flags=h4"},
    {"InternetCrackUrl*", true, "Url=t0"},
    {"InternetReadFile", true, "InternetHandle=p0 >Buffer=B1:3 >BytesRead=d3"},
    {"InternetWriteFile", true, "InternetHandle=p0 Buffer=b1:2"},
    {"InternetSetOption*", true, "InternetHandle=p0 Option=h1 Buffer=b2:3"},
    {"InternetGetConnectedState", true, ""},
    {"InternetCloseHandle", false, "InternetHandle=p0"},
    {"HttpOpenRequest*", true, "InternetHandle=p0 Verb=t1 Path=t2 Referrer=t4 Flags=h6"},
    {"HttpAddRequestHeaders*", true, "RequestHandle=p0 Headers=t1 Modifiers=h3"},
    {"HttpSendRequest*", true, "RequestHandle=p0 Headers=t1 PostData=b3:4"},
    {"FtpPutFile*", true, "InternetHandle=p0 LocalFile=t1 RemoteFile=t2"},
    {"FtpGetFile*", true, "InternetHandle=p0 RemoteFile=t1 NewFile=t2"},
    {"DeleteUrlCacheEntry*", true, "URL=t0"},
    {"WinHttpOpen", true, "UserAgent=u0 AccessType=h1 ProxyName=u2 ProxyBypass=u3 Flags=h4"},
    {"WinHttpConnect", true, "SessionHandle=p0 ServerName=u1 ServerPort=i2"},
    {"WinHttpOpenRequest", true, "InternetHandle=p0 Verb=u1 ObjectName=u2 Version=u3 Referrer=u4 Flags=h6"},
    {"WinHttpSendRequest", true, "InternetHandle=p0 Headers=u1 Optional=b3:4"},
    {"WinHttpReceiveResponse", true, "InternetHandle=p0"},
    {"WinHttpReadData", true, "InternetHandle=p0 >Buffer=B1:3"},
    {"WinHttpSetOption", true, "InternetHandle=p0 Option=h1 Buffer=b2:3"},
    {"WinHttpSetTimeouts", true, "InternetHandle=p0 ResolveTimeout=i1 ConnectTimeout=i2 SendTimeout=i3 ReceiveTimeout=i4"},
    {"WinHttpCrackUrl", true, "Url=u0"},
    {"WinHttpGetIEProxyConfigForCurrentUser", true, ""},
    {"URLDownloadToFile*", true, "URL=t1 FileName=t2"},
    {"URLDownloadToCacheFile*", true, "URL=t1"},
    {"ObtainUserAgentString", true, ""},
    // encryption
    {"CryptAcquireContext*", true, "Container=t1 Provider=t2 Flags=h4"},
    {"CryptCreateHash", true, "Algid=h1 CryptKey=p2"},
    {"CryptHashData", true, "CryptHash=p0 Buffer=b1:2 Length=i2"},
    {"CryptDeriveKey", true, "Algid=h1 BaseData=p2 Flags=h3"},
    {"CryptGenKey", true, "Algid=h1 Flags=h2"},
    {"CryptImportKey", true, "KeyBlob=b1:2 Flags=h4 Length=i2"},
    {"CryptExportKey", true, "CryptKey=p0 BlobType=h2 >Buffer=B4:5"},
    {"CryptEncrypt", true, "CryptKey=p0 CryptHash=p1 Final=i2 Buffer=B4:5"},
    {"CryptDecrypt", true, "CryptKey=p0 CryptHash=p1 Final=i2 >Buffer=B4:5"},
    {"CryptGenRandom", true, "Length=i1"},
    {"CryptProtectData", true, "Buffer=G0 Description=u1"},
    {"CryptUnprotectData", true, "Entropy=G2 >Buffer=G6"},
    {"CryptStringToBinary*", true, "String=t0 Flags=h2"},
    {"CryptBinaryToString*", true, "Buffer=b0:1 Flags=h2"},
    {"BCryptOpenAlgorithmProvider", true, "AlgId=u1 Implementation=u2"},
    {"BCryptGenerateSymmetricKey", true, "KeyBlob=b4:5"},
    {"BCryptImportKey", true, "BlobType=u2 KeyBlob=b6:7"},
    {"BCryptImportKeyPair", true, "BlobType=u2 KeyBlob=b4:5"},
    {"BCryptHashData", true, "HashHandle=p0 Buffer=b1:2"},
    {"BCryptEncrypt", true, "CryptKey=p0 Input=b1:2 IV=b4:5 Flags=h9 Length=i2"},
    {"BCryptDecrypt", true, "CryptKey=p0 IV=b4:5 Flags=h9 >Output=B6:8"},
    {"BCryptGenRandom", true, "Length=i2"},
    {"CredEnumerate*", true, "Filter=t0"},
    {"CredRead*", true, "TargetName=t0 Type=i1"},
    // what machine this is
    {"GetComputerName*", true, ">ComputerName=t0"},
    {"GetComputerNameEx*", true, "NameType=i0 >ComputerName=t1"},
    {"GetUserName*", true, ">Name=t0"},
    {"GetUserNameEx*", true, "NameFormat=i0 >Name=t1"},
    {"GetSystemInfo", false, ""},
    {"GetNativeSystemInfo", false, ""},
    {"GlobalMemoryStatus", false, ""},
    {"GlobalMemoryStatusEx", false, ""},
    {"GetVersionEx*", true, ""},
    {"GetSystemMetrics", true, "SystemMetricIndex=i0"},
    {"GetSystemFirmwareTable", true, "Provider=h0 Table=h1"},
    {"EnumSystemFirmwareTables", true, "Provider=h0"},
    {"GetSystemDefaultLangID", true, ""},
    {"GetUserDefaultLangID", true, ""},
    {"GetSystemDefaultUILanguage", true, ""},
    {"GetUserDefaultUILanguage", true, ""},
    {"GetUserDefaultLCID", true, ""},
    {"GetKeyboardLayout", true, ""},
    {"GetEnvironmentVariable*", true, "Name=t0 >Value=t1"},
    {"SetEnvironmentVariable*", true, "Name=t0 Value=t1"},
    {"GetModuleFileName*", true, "ModuleHandle=p0 >FileName=t1"},
    {"GetSystemDirectory*", true, ""},
    {"GetWindowsDirectory*", true, ""},
    {"NetUserAdd", true, "ServerName=u0 Level=i1"},
    {"NetUserDel", true, "ServerName=u0 UserName=u1"},
    {"NetUserEnum", true, "ServerName=u0 Level=i1"},
    {"NetUserGetInfo", true, "ServerName=u0 UserName=u1 Level=i2"},
    {"NetLocalGroupAddMembers", true, "ServerName=u0 GroupName=u1 Level=i2"},
    {"NetShareEnum", true, "ServerName=u0 Level=i1"},
    {"NetGetJoinInformation", true, "Server=u0"},
    {"WNetAddConnection2*", true, "Password=t1 UserName=t2"},
    // windows, keys and the screen
    {"FindWindow*", true, "ClassName=t0 WindowName=t1"},
    {"FindWindowEx*", true, "ClassName=t2 WindowName=t3"},
    {"GetForegroundWindow", false, ""},
    {"GetWindowText*", true, "WindowHandle=p0 >Text=t1"},
    {"CreateWindowEx*", false, "ExStyle=h0 ClassName=t1 WindowName=t2 Style=h3"},
    {"MessageBox*", false, "Text=t1 Caption=t2 Type=h3"},
    {"MessageBoxEx*", false, "Text=t1 Caption=t2 Type=h3"},
    {"SetWindowsHookEx*", true, "HookIdentifier=i0 ProcedureAddress=p1 ModuleAddress=p2 ThreadId=i3"},
    {"GetAsyncKeyState", false, "KeyCode=i0"},
    {"GetKeyState", false, "KeyCode=i0"},
    {"GetKeyboardState", false, ""},
    {"RegisterHotKey", true, "Id=i1 Modifiers=h2 KeyCode=i3"},
    {"RegisterRawInputDevices", true, "Count=i1"},
    {"OpenClipboard", true, ""},
    {"GetClipboardData", true, "Format=i0"},
    {"SetClipboardData", true, "Format=i0"},
    {"GetCursorPos", false, ""},
    {"GetLastInputInfo", true, ""},
    {"SystemParametersInfo*", true, "Action=h0 uiParam=h1"},
    {"BlockInput", true, "Block=i0"},
    {"SendInput", false, "Count=i0"},
    {"GetDesktopWindow", false, ""},
    {"BitBlt", true, "Width=i3 Height=i4 Rop=h8"},
    {"CreateCompatibleBitmap", true, "Width=i1 Height=i2"},
    // components
    {"CoCreateInstance", false, "rclsid=c0 ClsContext=h2 riid=c3"},
    {"CoCreateInstanceEx", false, "rclsid=c0 ClsContext=h2"},
    {"CoGetClassObject", false, "rclsid=c0 ClsContext=h1 riid=c3"},
    {"CoGetObject", false, "Name=u0"},
    {"CLSIDFromProgID", true, "ProgID=u0"},
};

// Where they are. The rest of the names that are found there only lead to one of these, or to win32u.
constexpr std::string_view kLibraries[] = {
    "ntdll", "kernel32", "kernelbase", "advapi32", "sechost", "user32", "gdi32", "gdi32full", "ws2_32", "wininet", "winhttp", "urlmon",
    "shell32", "windows.storage", "ole32", "combase", "crypt32", "cryptsp", "cryptbase", "dpapi", "bcrypt", "bcryptprimitives", "dnsapi",
    "iphlpapi", "netapi32", "samcli", "srvcli", "wkscli", "mpr", "wtsapi32", "msvcrt", "ucrtbase", "sspicli", "secur32", "credui"};

class Apis {
public:
    static Apis& get() {
        static Apis* a = new Apis;
        return *a;
    }

    bool mine(u64 at) const { return region_ && at >= region_ && at < region_ + kRegion; }

    void mapped(const std::string& path, u64 base) {
        if (!std::getenv("SABLE_APIS")) return;
        std::lock_guard lk(mu_);
        const u64 header = base + *gp<u32>(base + 0x3C), end = base + *gp<u32>(header + 0x50);
        std::erase_if(places_, [&](auto& p) { return p.first >= base && p.first < end; });
        ends_[base] = end;
        const bool narrow_mode = *gp<u16>(header + 4) == 0x14C;
#ifdef __x86_64__
        if (!narrow_mode && *gp<u16>(header + 4) != 0x8664) return;
#else
        return;
#endif
        const std::string file = base_name(path);
        if (path != "ntdll.dll" && !windows(path)) return;
        const auto library = std::find(std::begin(kLibraries), std::end(kLibraries), std::string_view(file).substr(0, file.rfind('.')));
        if (library == std::end(kLibraries) || !prepare()) return;
        const bool leads_on = *library == "user32" || *library == "gdi32";
        std::map<u64, std::pair<u32, bool>> found;
        pe_exports(base, [&](const char* name, u64 at) {
            if (const auto it = names_.find(name); it != names_.end() && at > base && at < end) found.emplace(at, it->second);
        });
        for (const auto& [at, which] : found) {
            u8 code[24] = {};
            if (!peek(code, at, std::min<u64>(sizeof code, end - at))) continue;
            static constexpr u8 kLead32[] = {0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x5D, 0xFF, 0x25};
            const u32 jump = code[0] == 0x48 && !narrow_mode ? 1 : 0;
            const bool leads = (code[jump] == 0xFF && code[jump + 1] == 0x25) || (narrow_mode && !std::memcmp(code, kLead32, sizeof kLead32));
            if (leads && !leads_on) continue;
            Place p{which.first, which.second, *library, code[0]};
            if (code[jump] == 0xFF && code[jump + 1] == 0x25) {
                i32 to;
                std::memcpy(&to, code + jump + 2, 4);
                p.through = narrow_mode ? static_cast<u32>(to) : at + jump + 6 + static_cast<i64>(to);
            } else if (code[0] == 0xE9) {
                i32 to;
                std::memcpy(&to, code + 1, 4);
                p.resume = at + 5 + static_cast<i64>(to);
                if (narrow_mode) p.resume &= 0xFFFFFFFF;
            } else if (const u32 size = length(code, narrow_mode); size && copies_ < kCopies) {
                p.resume = region_ + kPads + copies_++ * kCopy;
                u8 copy[kCopy] = {};
                std::memcpy(copy, code, size);
                const u64 next = at + size;
                if (narrow_mode) {
                    const u32 off = static_cast<u32>(next - (p.resume + size + 5));
                    copy[size] = 0xE9, std::memcpy(copy + size + 1, &off, 4);
                } else {
                    copy[size] = 0xFF, copy[size + 1] = 0x25, std::memcpy(copy + size + 6, &next, 8);
                }
                if (!poke(p.resume, copy, sizeof copy)) continue;
            } else {
                left_out_.insert(kApis[which.first].name);
                continue;
            }
            if (set(at, 0xCC)) places_[at] = p;
        }
    }

    // A library that goes takes its places with it: nobody has removed those.
    void unmapped(u64 base) {
        std::lock_guard lk(mu_);
        const auto it = ends_.find(base);
        if (it == ends_.end()) return;
        std::erase_if(places_, [&](auto& p) { return p.first >= base && p.first < it->second; });
        ends_.erase(it);
    }

#ifdef __x86_64__
    bool call(ucontext_t* uc) {
        const u64 at = uc_pc(uc) - 1;
        if (mine(at) && at < region_ + kPads) return back(uc, static_cast<u32>(at - region_));
        u64 resume, through;
        u32 which, place_lines;
        bool wide, more = false;
        std::string_view library;
        const bool narrow_mode = static_cast<u16>(greg(uc, REG_CSGSFS)) == 0x23;
        const u64 sp = uc_sp(uc), slot = narrow_mode ? 4 : 8;
        u64 from = 0;
        peek(&from, sp, slot);
        const int whose = from && !mine(from) ? origin(from) : 0;
        {
            std::lock_guard lk(mu_);
            const auto it = places_.find(at);
            if (it == places_.end()) return false;
            Place& p = it->second;
            resume = p.resume, through = p.through, which = p.which, wide = p.wide, library = p.library;
            const bool line = whose && lines_ < kMostLines;
            if (line) ++p.lines, ++lines_;
            more = line && (p.lines >= kApis[which].most || lines_ == kMostLines);
            place_lines = line ? p.lines : 0;
            // Enough of it, or Windows itself needs it all the time: it is as it was from here on.
            if (more || ++p.times > kMostTimes) {
                if (!more) left_out_.insert(kApis[which].name);
                set(at, p.was);
                places_.erase(it);
            }
        }
        // One that leads to another of the same name
        static thread_local u64 last_sp = 0, last_at = 0;
        static thread_local u32 last_which = ~0u;
        const bool again = last_sp == sp && last_which == which && last_at != at && last_from_ == from;
        last_sp = sp, last_which = which, last_at = at, last_from_ = from;
        if (place_lines && !again) {
            Frame f{which, wide, narrow_mode, sp, {}};
            for (u32 i = 0; i < 4; ++i) f.registers[i] = greg(uc, (const int[]){REG_RCX, REG_RDX, REG_R8, REG_R9}[i]);
            const u64 number = enter(f, library, from, whose, more);
            if (kApis[which].result && writing()) wait(f, number, from);
        }
        if (through) peek(&resume, through, slot);
        uc_pc(uc) = resume;
        return true;
    }
#endif

    // At the end: which functions' addresses stand in what the program has, and whether it took places away.
    void finish() {
        std::lock_guard lk(mu_);
        if (!writing()) return;
        u32 gone = 0;
        for (auto& [at, p] : places_) {
            u8 there = 0xCC;
            if (peek(&there, at, 1) && there != 0xCC) ++gone;
        }
        Observed o;
        o.number("gone", gone), o.number("places", places_.size());
        std::string names;
        for (const char* n : left_out_) names += (names.empty() ? "" : " ") + std::string(n);
        o.text("left", names);
        put(",\"end\":1" + o.fields);
    }

    // Addresses of Windows' functions within a page that is being kept. Aligned, as a table of them is.
    void addresses(u64 page, const char* body, size_t size, u64 allocation) {
        if (!writing() || held_ >= kMostHeld) return;
        if (exports_.empty()) collect();
        const size_t slot = g_wow ? 4 : 8;
        std::string found;
        u32 count = 0;
        auto flush = [&] {
            if (!count) return;
            put(",\"base\":\"" + hex(allocation) + "\",\"width\":" + std::to_string(slot) + ",\"held\":[" + found.substr(1) + "]");
            found.clear(), count = 0;
        };
        for (size_t i = 0; i + slot <= size && held_ < kMostHeld; i += slot) {
            u64 v = 0;
            std::memcpy(&v, body + i, slot);
            if (v < lowest_ || v > highest_) continue;
            const auto it = exports_.find(v);
            if (it == exports_.end()) continue;
            found += ",[\"" + hex(page + i) + "\",\"" + modules_[it->second.first] + "\",\"" + it->second.second + "\"]";
            ++held_;
            if (++count == 32) flush();
        }
        flush();
        if (held_ >= kMostHeld) put(",\"held_limit\":1");
    }

private:
    static constexpr u32 kPads = 1024, kCopies = 960, kCopy = 32, kRegion = 32768;
    static_assert(kPads + kCopies * kCopy <= kRegion);
    static constexpr u32 kMostLines = 8000, kMostTimes = 50000, kMostHeld = 4096, kBytes = 512;

    struct Place {
        u32 which;
        bool wide;
        std::string_view library;
        u8 was;
        u64 resume = 0, through = 0;  // where it goes on, or where that is written
        u32 lines = 0, times = 0;
    };
    struct Frame {
        u32 which;
        bool wide, narrow_mode;
        u64 sp, registers[4];
        u64 slot() const { return narrow_mode ? 4 : 8; }
        u64 argument(u32 i) const {
            if (!narrow_mode && i < 4) return registers[i];
            u64 v = 0;
            peek(&v, sp + slot() * (i + 1), slot());
            return v;
        }
    };
    struct Waiting {
        Frame frame{};
        u64 number = 0, from = 0;
        pid_t thread = 0;  // 0: free
    };

    static std::string base_name(const std::string& path) {
        std::string name = path.substr(path.find_last_of("\\/") + 1);
        for (char& ch : name) ch = ch >= 'A' && ch <= 'Z' ? static_cast<char>(ch + 32) : ch;
        return name;
    }
    static bool windows(const std::string& path) {
        static constexpr std::string_view kWindows = "\\??\\c:\\windows\\";
        if (path.size() <= kWindows.size()) return false;
        for (size_t i = 0; i < kWindows.size(); ++i)
            if ((path[i] >= 'A' && path[i] <= 'Z' ? path[i] + 32 : path[i]) != kWindows[i]) return false;
        return true;
    }
    // Whose code it is: 0 of Windows, 1 of a file that is the program or came with it, 2 of memory without a file.
    static int origin(u64 at) {
        const auto s = AddressSpace::get().section_at(at);
        if (!s || !s->image) return 2;
        if (s->nt_path == process().image_path) return 1;
        const std::string path = narrow(s->nt_path);
        return path.size() < 4 || path.compare(0, 4, "\\??\\") || windows(path) ? 0 : 1;
    }

    // The length of an instruction that means the same at another place, 0 for all others.
    static u32 length(const u8* c, bool narrow_mode) {
        u32 i = 0;
        bool big = false;
        if (c[i] == 0x64 || c[i] == 0x65) ++i;
        const bool word = c[i] == 0x66;
        if (word) ++i;
        if (!narrow_mode && (c[i] & 0xF0) == 0x40) big = c[i++] & 8;
        else if (narrow_mode && (c[i] & 0xF0) == 0x40) return i + 1;
        const u8 op = c[i++];
        auto operand = [&]() -> u32 {
            const u8 m = c[i], mod = m >> 6, rm = m & 7;
            if (mod == 3) return 1;
            if (mod == 0 && rm == 5) return narrow_mode ? 5 : 0;
            const u32 more = mod == 1 ? 1 : mod == 2 ? 4 : 0;
            if (rm != 4) return 1 + more;
            return 2 + (mod == 0 && (c[i + 1] & 7) == 5 ? 4 : more);
        };
        auto with = [&](u32 immediate) {
            const u32 n = operand();
            return n ? i + n + immediate : 0;
        };
        if (op >= 0x50 && op <= 0x5F) return i;
        if (op == 0x6A) return i + 1;
        if (op == 0x68) return i + (word ? 2 : 4);
        if (op >= 0xB8 && op <= 0xBF) return i + (big ? 8 : word ? 2 : 4);
        if (narrow_mode && op >= 0xA0 && op <= 0xA3) return i + 4;
        switch (op) {
            case 0x03: case 0x23: case 0x2B: case 0x30: case 0x31: case 0x32: case 0x33: case 0x38: case 0x39: case 0x3A: case 0x3B:
            case 0x63: case 0x84: case 0x85: case 0x88: case 0x89: case 0x8A: case 0x8B: case 0x8D: return with(0);
            case 0x80: case 0x83: case 0xC6: return with(1);
            case 0x81: case 0xC7: return with(word ? 2 : 4);
            case 0xF6: return (c[i] >> 3 & 7) < 2 ? with(1) : with(0);
            case 0x0F:
                switch (c[i++]) {
                    case 0x10: case 0x11: case 0x1F: case 0x28: case 0x29: case 0x57: case 0xB6: case 0xB7: case 0xBE: case 0xBF: return with(0);
                    default: return 0;
                }
            default: return 0;
        }
    }

    bool prepare() {
        if (region_) return true;
        u64 base = 0, size = kRegion;
        if (!nt_success(AddressSpace::get().allocate(base, size, 0x3000, 0x40))) return false;
        region_ = base;
        std::memset(gp<void>(base), 0xCC, kPads);
        for (u32 i = 0; i < std::size(kApis); ++i) {
            const std::string name = kApis[i].name;
            if (name.back() != '*') {
                names_[name] = {i, name.back() == 'W'};
                continue;
            }
            const std::string stem = name.substr(0, name.size() - 1);
            names_[stem + "A"] = {i, false}, names_[stem + "W"] = {i, true};
        }
        return true;
    }

    static bool set(u64 at, u8 byte) {
        if (mprotect(gp<void>(at & ~0xFFFull), 4096, PROT_READ | PROT_WRITE | PROT_EXEC)) return false;
        *gp<u8>(at) = byte;
        return true;
    }

    bool writing() {
        static const int fd = [] {
            const char* path = std::getenv("SABLE_APIS");
            const int f = path ? ::open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600) : -1;
            if (f < 0) return -1;
            const int high = ::fcntl(f, F_DUPFD_CLOEXEC, 400);
            if (high < 0) return f;
            ::close(f);
            return high;
        }();
        file_ = fd;
        return fd >= 0;
    }
    u64 put(const std::string& rest) {
        static std::atomic<u64> sequence{0};
        const u64 n = sequence.fetch_add(1);
        std::string line = "{\"n\":" + std::to_string(n) + ",\"t\":" + std::to_string(now()) + ",\"p\":" + std::to_string(process().pid) +
                           ",\"h\":" + std::to_string(t_self ? t_self->tid : 0) + rest + "}\n";
        [[maybe_unused]] const ssize_t written = ::write(file_, line.data(), line.size());
        return n;
    }

    u64 enter(const Frame& f, std::string_view library, u64 from, int whose, bool more) {
        if (!writing()) return 0;
        std::string name = kApis[f.which].name;
        if (name.back() == '*') name.back() = f.wide ? 'W' : 'A';
        Observed o;
        arguments(f, false, 0, o);
        std::string line = ",\"api\":\"" + name + "\",\"dll\":\"" + std::string(library) + "\",\"from\":\"" + hex(from) + "\"";
        if (whose == 2) line += ",\"memory\":1";
        if (more) line += ",\"last\":1";
        return put(line + ",\"v\":{" + (o.fields.empty() ? "" : o.fields.substr(1)) + "}");
    }

    // The function goes back to a place of ours, which says which call it was. What is left of calls that never came back, as their
    // thread went on further up, is free again.
    void wait(const Frame& f, u64 number, u64 from) {
        const pid_t me = gettid();
        std::lock_guard lk(mu_);
        u32 pad = kPads;
        for (u32 i = 0; i < kPads; ++i) {
            if (waiting_[i].thread == me && waiting_[i].frame.narrow_mode == f.narrow_mode && waiting_[i].frame.sp <= f.sp) waiting_[i].thread = 0;
            if (!waiting_[i].thread && pad == kPads) pad = i;
        }
        if (pad == kPads) return;
        const u64 to = region_ + pad;
        if (!poke(f.sp, &to, f.slot())) return;
        waiting_[pad] = {f, number, from, me};
    }
#ifdef __x86_64__
    bool back(ucontext_t* uc, u32 pad) {
        Waiting w;
        {
            std::lock_guard lk(mu_);
            w = waiting_[pad];
            waiting_[pad].thread = 0;
        }
        if (!w.thread) return false;
        u64 result = uc_result(uc);
        if (w.frame.narrow_mode) result = static_cast<u32>(result);
        uc_pc(uc) = w.from;
        Observed o;
        arguments(w.frame, true, result, o);
        put(",\"back\":" + std::to_string(w.number) + ",\"r\":\"" + hex(result) + "\",\"v\":{" + (o.fields.empty() ? "" : o.fields.substr(1)) + "}");
        return true;
    }
#endif

    static std::string string(u64 at, bool wide) {
        if (!at) return {};
        if (at < 0x10000) return "#" + std::to_string(at);  // a number where a name could be
        const u64 unit = wide ? 2 : 1;
        std::string raw;
        char part[512];
        while (raw.size() < kText * unit) {
            const u64 from = at + raw.size(), size = std::min<u64>(sizeof part, 4096 - (from & 4095));
            if (size < unit || !peek(part, from, size)) break;
            u64 n = 0;
            while (n + unit <= size && (part[n] || (wide && part[n + 1]))) n += unit;
            raw.append(part, n);
            if (n + unit <= size) break;
        }
        raw.resize(std::min<u64>(raw.size(), kText * unit));
        if (wide) {
            std::u16string text(raw.size() / 2, u'\0');
            std::memcpy(text.data(), raw.data(), text.size() * 2);
            return narrow(text);
        }
        std::string text;
        for (const char ch : raw) {
            const u8 b = static_cast<u8>(ch);
            if (b < 0x80) text += ch;
            else text += static_cast<char>(0xC0 | b >> 6), text += static_cast<char>(0x80 | (b & 63));
        }
        return text;
    }
    static std::string raw(u64 at, u64 size) {
        std::string body(std::min<u64>(size, kBytes), 0);
        if (!at || body.empty() || !peek(body.data(), at, body.size())) return {};
        return bytes(reinterpret_cast<u64>(body.data()), body.size(), kBytes);
    }
    template <typename T>
    static T at(u64 from) {
        T v{};
        peek(&v, from, sizeof v);
        return v;
    }
    static std::string key(u64 handle) {
        static constexpr const char* kRoots[] = {"HKEY_CLASSES_ROOT", "HKEY_CURRENT_USER", "HKEY_LOCAL_MACHINE", "HKEY_USERS",
                                                 "HKEY_PERFORMANCE_DATA", "HKEY_CURRENT_CONFIG", "HKEY_DYN_DATA"};
        if (const u32 root = static_cast<u32>(handle) - 0x80000000u; root < std::size(kRoots)) return kRoots[root];
        const auto o = handles().get(handle & ~3ull);
        return o && o->type == ObjType::Key ? narrow(o->name) : std::string();
    }

    void arguments(const Frame& f, bool after, u64 result, Observed& o) {
        for (const char* p = kApis[f.which].arguments; *p;) {
            const char* to = std::strchr(p, ' ');
            std::string one = to ? std::string(p, to) : std::string(p);
            p = to ? to + 1 : p + one.size();
            const bool late = one[0] == '>';
            if (late) one.erase(0, 1);
            if (late != after) continue;
            const size_t is = one.find('='), colon = one.find(':');
            const std::string name = one.substr(0, is);
            const char type = one[is + 1];
            const u32 nth = static_cast<u32>(std::strtoul(one.c_str() + is + 2, nullptr, 10));
            const u64 v = f.argument(nth), extra = colon == std::string::npos ? 0 : f.argument(static_cast<u32>(std::strtoul(one.c_str() + colon + 1, nullptr, 10)));
            argument(f, name.c_str(), type, v, extra, result, o);
        }
    }

    void argument(const Frame& f, const char* name, char type, u64 v, u64 extra, u64 result, Observed& o) {
        const bool big = !f.narrow_mode;
        auto pointer = [&](u64 from) { return big ? at<u64>(from) : at<u32>(from); };
        switch (type) {
            case 'i': o.text(name, std::to_string(static_cast<u32>(v))); break;
            case 'h': o.text(name, hex(static_cast<u32>(v))); break;
            case 'q': o.text(name, std::to_string(v)); break;
            case 'p': o.text(name, hex(v)); break;
            case 'd': if (v) o.text(name, std::to_string(at<u32>(v))); break;
            case 'P': if (v) o.text(name, hex(at<u32>(v))); break;
            case 's': o.text(name, string(v, false)); break;
            case 'u': o.text(name, string(v, true)); break;
            case 't': o.text(name, string(v, f.wide)); break;
            case 'A': case 'U': if (v) o.text(name, string(pointer(v + (big ? 8 : 4)), type == 'U')); break;
            case 'b': if (v) o.text((std::string("~") + name).c_str(), raw(v, static_cast<u32>(extra))); break;
            case 'B': if (v && extra) o.text((std::string("~") + name).c_str(), raw(v, at<u32>(extra))); break;
            case 'r': if (v && static_cast<i32>(result) > 0) o.text((std::string("~") + name).c_str(), raw(v, static_cast<u32>(result))); break;
            case 'G': if (v) o.text((std::string("~") + name).c_str(), raw(pointer(v + (big ? 8 : 4)), at<u32>(v))); break;
            case 'v': {
                std::string all;
                for (u32 i = 0; v && i < std::min<u64>(extra, 8) && all.size() < 2 * kBytes; ++i) {
                    const u64 one = v + i * (big ? 16 : 8);
                    all += raw(pointer(one + (big ? 8 : 4)), at<u32>(one));
                }
                all.resize(std::min<size_t>(all.size(), 2 * kBytes));
                o.text((std::string("~") + name).c_str(), all);
                break;
            }
            case 'c': {
                if (!v) break;
                const auto g = at<std::array<u8, 16>>(v);
                char text[40];
                std::snprintf(text, sizeof text, "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X", g[3], g[2], g[1], g[0], g[5],
                              g[4], g[7], g[6], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
                o.text(name, text);
                break;
            }
            case 'n': {
                u8 body[28] = {};
                const u32 room = static_cast<u32>(std::min<u64>(static_cast<u32>(extra), sizeof body));
                if (!v || room < 16 || !peek(body, v, room)) break;
                const std::string text = address(reinterpret_cast<u64>(body), room);
                const size_t colon = text.rfind(':');
                if (colon == std::string::npos) break;
                o.text("ip", text[0] == '[' ? text.substr(1, colon - 2) : text.substr(0, colon)), o.text("port", text.substr(colon + 1));
                break;
            }
            case 'k': o.text(name, key(v)); break;
            case 'f': {
                const auto file = handles().get(v);
                if (file && file->type == ObjType::File) o.text(name, narrow(static_cast<File&>(*file).nt_path));
                break;
            }
            case 'o': {
                const u64 self = big ? ~0ull : 0xFFFFFFFF;
                const u64 other = v == self ? 0 : another(v);
                o.text(name, std::to_string(other ? other : process().pid));
                break;
            }
            case 'w': {
                const auto s = v ? AddressSpace::get().section_at(v) : nullptr;
                if (s) o.text(name, base_name(narrow(s->nt_path)));
                break;
            }
            case 'x': {
                if (!v) break;
                const u32 size = big ? 8 : 4, first = big ? 16 : 12;
                static constexpr const char* kFields[] = {"Operation", "FilePath", "Parameters", "Directory"};
                for (u32 i = 0; i < 4; ++i)
                    if (const u64 text = pointer(v + first + i * size)) o.text(kFields[i], string(text, f.wide));
                o.text("Show", std::to_string(at<u32>(v + first + 4 * size)));
                break;
            }
            case 'g':
                if (!v || !result) break;
                o.text("ProcessId", std::to_string(at<u32>(v + (big ? 16 : 8))));
                o.text("ThreadId", std::to_string(at<u32>(v + (big ? 20 : 12))));
                break;
            case 'e':
                if (!v || !result) break;
                o.text("ProcessName", string(v + (big ? 44 : 36), f.wide));
                o.text("ProcessId", std::to_string(at<u32>(v + 8)));
                break;
            default: break;
        }
    }

    void collect() {
        auto& as = AddressSpace::get();
        MemInfo m;
        lowest_ = ~0ull, highest_ = 0;
        for (u64 a = 0x10000; a < as.limit() && as.query(a, m) && m.RegionSize; a = m.BaseAddress + m.RegionSize) {
            if (m.Type != 0x1000000 || m.AllocationBase != m.BaseAddress || m.State != 0x1000) continue;
            const auto s = as.section_at(a);
            if (!s || !s->image || origin(a)) continue;
            const std::string file = base_name(narrow(s->nt_path));
            if (file.size() < 5 || file.find_first_of("\"\\") != std::string::npos || file.compare(file.size() - 4, 4, ".exe") == 0) continue;
            const u32 module = static_cast<u32>(modules_.size());
            modules_.push_back(file);
            pe_exports(m.AllocationBase, [&](const char* name, u64 at) {
                const size_t size = strnlen(name, 256);
                if (size == 256 || std::any_of(name, name + size, [](char c) { return c < 0x21 || c > 0x7E || c == '"' || c == '\\'; })) return;
                exports_.emplace(at, std::pair(module, name));
                lowest_ = std::min(lowest_, at), highest_ = std::max(highest_, at);
            });
        }
    }

    std::mutex mu_;
    std::map<u64, Place> places_;
    std::map<u64, u64> ends_;
    std::unordered_map<std::string, std::pair<u32, bool>> names_;
    std::set<const char*> left_out_;
    std::array<Waiting, kPads> waiting_{};
    std::unordered_map<u64, std::pair<u32, const char*>> exports_;
    std::vector<std::string> modules_;
    u64 region_ = 0, lowest_ = 0, highest_ = 0;
    u32 copies_ = 0, lines_ = 0, held_ = 0;
    int file_ = -1;
    static inline thread_local u64 last_from_ = 0;
};

}  // namespace
}  // namespace pn
