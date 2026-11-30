"""Windows OpenSSL verification, an AppContainer sandbox and a kill-on-close job, with no third party Python modules."""
import base64
import ctypes as C
from ctypes import wintypes as W
from pathlib import Path
import subprocess
import sys
import time
import json
import os
import re
import shutil


def signed(body, signature, pem):
    der = base64.b64decode(''.join(line for line in pem.splitlines() if not line.startswith('---')), validate=True)
    if len(der) != 44 or der[:12] != bytes.fromhex('302a300506032b6570032100'):
        return False
    sig = base64.b64decode(signature, validate=True)
    if len(sig) != 64:
        return False
    dll = C.CDLL(str(Path(sys.executable).with_name('libcrypto-3.dll')))
    dll.EVP_PKEY_new_raw_public_key_ex.argtypes = [C.c_void_p, C.c_char_p, C.c_char_p, C.c_char_p, C.c_size_t]
    dll.EVP_PKEY_new_raw_public_key_ex.restype = C.c_void_p
    dll.EVP_MD_CTX_new.restype = C.c_void_p
    dll.EVP_DigestVerifyInit.argtypes = [C.c_void_p, C.c_void_p, C.c_void_p, C.c_void_p, C.c_void_p]
    dll.EVP_DigestVerify.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t]
    dll.EVP_MD_CTX_free.argtypes = [C.c_void_p]
    dll.EVP_PKEY_free.argtypes = [C.c_void_p]
    key = dll.EVP_PKEY_new_raw_public_key_ex(None, b'ED25519', None, der[12:], 32)
    context = dll.EVP_MD_CTX_new()
    try:
        return bool(key and context and dll.EVP_DigestVerifyInit(context, None, None, None, key) == 1
                    and dll.EVP_DigestVerify(context, sig, len(sig), body, len(body)) == 1)
    finally:
        if context:
            dll.EVP_MD_CTX_free(context)
        if key:
            dll.EVP_PKEY_free(key)


class BasicLimits(C.Structure):
    _fields_ = [('ProcessTime', C.c_longlong), ('JobTime', C.c_longlong), ('Flags', W.DWORD),
                ('MinWorking', C.c_size_t), ('MaxWorking', C.c_size_t), ('ActiveLimit', W.DWORD),
                ('Affinity', C.c_size_t), ('Priority', W.DWORD), ('Scheduling', W.DWORD)]


class IO(C.Structure):
    _fields_ = [(name, C.c_ulonglong) for name in ('ReadOps', 'WriteOps', 'OtherOps', 'ReadBytes', 'WriteBytes', 'OtherBytes')]


class ExtendedLimits(C.Structure):
    _fields_ = [('Basic', BasicLimits), ('IO', IO), ('ProcessMemory', C.c_size_t),
                ('JobMemory', C.c_size_t), ('PeakProcess', C.c_size_t), ('PeakJob', C.c_size_t)]


class Accounting(C.Structure):
    _fields_ = [('User', C.c_longlong), ('Kernel', C.c_longlong), ('PeriodUser', C.c_longlong),
                ('PeriodKernel', C.c_longlong), ('Faults', W.DWORD), ('Total', W.DWORD),
                ('Active', W.DWORD), ('Terminated', W.DWORD)]


class SessionInfo(C.Structure):
    _fields_ = [('id', W.DWORD), ('station', W.LPWSTR), ('state', C.c_int)]


class Startup(C.Structure):
    _fields_ = [('cb', W.DWORD), ('reserved', W.LPWSTR), ('desktop', W.LPWSTR), ('title', W.LPWSTR),
                *[(n, W.DWORD) for n in ('x', 'y', 'xs', 'ys', 'xc', 'yc', 'fill', 'flags')],
                ('show', W.WORD), ('reserved_size', W.WORD), ('reserved_bytes', C.c_void_p),
                ('stdin', W.HANDLE), ('stdout', W.HANDLE), ('stderr', W.HANDLE)]


class StartupEx(C.Structure):
    _fields_ = [('startup', Startup), ('attributes', C.c_void_p)]


class ProcessInfo(C.Structure):
    _fields_ = [('process', W.HANDLE), ('thread', W.HANDLE), ('pid', W.DWORD), ('tid', W.DWORD)]


class SidAndAttributes(C.Structure):
    _fields_ = [('sid', C.c_void_p), ('attributes', W.DWORD)]


class SecurityCapabilities(C.Structure):
    _fields_ = [('container', C.c_void_p), ('capabilities', C.c_void_p), ('count', W.DWORD), ('reserved', W.DWORD)]


# 직원 프로필의 위치 값만 물려준다. 이게 없으면 Java·Python 서버가 설정·임시 폴더를 못 정해 죽는다
# 직원이 바꿀 수 있는 실행 경로·옵션(PATH, PYTHON*, JAVA_TOOL_OPTIONS 등)은
# 승인한 코드 밖을 실행하게 하므로 넣지 않는다.
PROFILE_KEYS = {k.upper() for k in (
    'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'TEMP', 'TMP', 'HOMEDRIVE', 'HOMEPATH', 'USERNAME', 'USERDOMAIN',
    'COMPUTERNAME', 'ProgramData', 'ALLUSERSPROFILE', 'PUBLIC', 'SystemDrive', 'windir', 'ProgramFiles',
    'ProgramFiles(x86)', 'ProgramW6432', 'CommonProgramFiles', 'CommonProgramFiles(x86)', 'CommonProgramW6432',
    'PROCESSOR_ARCHITECTURE', 'NUMBER_OF_PROCESSORS', 'OS')}


# 서버마다 AppContainer를 만든다. 직원의 문서·바탕화면·다른 앱 데이터에는 권한이 없고, 아래 목록의 폴더만 접근한다.
# 격리를 만들거나 권한을 주지 못하면 서버를 시작하지 않는다. 직원 권한 그대로 실행하는 대체 경로는 없다.
INTERNET_CLIENT = 'S-1-15-3-1'
ALREADY_EXISTS = 0x800700B7
MODES = {'RX': '(OI)(CI)(RX)', 'M': '(OI)(CI)(M)'}
# 직원 프로필 위치를 알려 주는 값은 서버에 넘기지 않고 서버 전용 작업 폴더로 바꾼다.
PERSONAL_KEYS = {'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'TEMP', 'TMP', 'HOMEDRIVE', 'HOMEPATH', 'USERNAME', 'USERDOMAIN'}


class SandboxUnavailable(OSError):
    refusal = '격리 실행 환경을 준비하지 못해 로컬 MCP를 시작하지 않았습니다'


def profile_name(server_id):
    """mint.<서버>: 같은 서버는 같은 프로필(같은 SID)이라 한 번 준 권한이 다음 호출에도 이어진다. 이름 한도는 64자."""
    return 'mint.' + re.sub(r'[^A-Za-z0-9_-]', '_', str(server_id))[:48]


def capabilities(internet):
    return [INTERNET_CLIENT] if internet else []


def sandbox_environment(profile, work):
    """직원 프로필 값에서 개인 경로를 빼고 서버 작업 폴더로 대신한다."""
    env = {k: v for k, v in profile.items() if k.upper() not in PERSONAL_KEYS}
    temp = str(Path(work) / 'tmp')
    env.update(TEMP=temp, TMP=temp, USERPROFILE=str(work), APPDATA=str(work), LOCALAPPDATA=str(work))
    return env


def icacls(path, sid, mode):
    """mode가 None이면 그 SID의 항목을 지운다."""
    args = ['icacls', str(path), '/remove', '*' + sid, '/Q'] if mode is None else \
        ['icacls', str(path), '/grant', f'*{sid}:{MODES[mode]}', '/Q']
    try:
        return subprocess.run(args, capture_output=True, timeout=600, creationflags=subprocess.CREATE_NO_WINDOW).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def has_ace(path, sid):
    """Whether the folder itself still carries an entry for this SID. A kit reinstall resets the folder's ACL but
    keeps the folder (same inode), so the track file alone cannot tell (QA-SA-018). Reads only this folder."""
    if os.name != 'nt':
        return True
    try:
        listed = subprocess.run(['icacls', str(path)], capture_output=True, timeout=30,
                                creationflags=subprocess.CREATE_NO_WINDOW)
        return listed.returncode == 0 and sid.encode() in listed.stdout
    except (OSError, subprocess.SubprocessError):
        return False


class ContainerApi:
    def __init__(self):
        self.userenv = C.WinDLL('userenv')
        self.security = C.WinDLL('advapi32', use_last_error=True)
        if not hasattr(self.userenv, 'CreateAppContainerProfile'):
            raise SandboxUnavailable('AppContainer를 지원하지 않는 Windows입니다')
        self.userenv.CreateAppContainerProfile.argtypes = [W.LPCWSTR, W.LPCWSTR, W.LPCWSTR, C.c_void_p, W.DWORD, C.c_void_p]
        self.userenv.DeriveAppContainerSidFromAppContainerName.argtypes = [W.LPCWSTR, C.c_void_p]
        self.userenv.DeleteAppContainerProfile.argtypes = [W.LPCWSTR]
        self.security.ConvertSidToStringSidW.argtypes = [C.c_void_p, C.c_void_p]
        self.security.FreeSid.argtypes = [C.c_void_p]
        self.kernel = C.WinDLL('kernel32')
        self.kernel.LocalFree.argtypes = [C.c_void_p]

    def create(self, name):
        sid = C.c_void_p()
        result = self.userenv.CreateAppContainerProfile(name, name, 'MINT local MCP server', None, 0, C.byref(sid)) & 0xFFFFFFFF
        if result == ALREADY_EXISTS:
            result = self.userenv.DeriveAppContainerSidFromAppContainerName(name, C.byref(sid)) & 0xFFFFFFFF
        if result:
            raise SandboxUnavailable(f'AppContainer 프로필 생성 실패: {result:#x}')
        text = C.c_void_p()
        try:
            if not self.security.ConvertSidToStringSidW(sid, C.byref(text)):
                raise SandboxUnavailable('AppContainer SID 변환 실패')
            return C.wstring_at(text)
        finally:
            if text:
                self.kernel.LocalFree(text)
            self.security.FreeSid(sid)

    def delete(self, name):
        self.userenv.DeleteAppContainerProfile(name)


class Sandbox:
    """서버 하나의 AppContainer 프로필과 그 SID에 준 권한(ACE) 기록. 기록은 폐기 때 되돌리는 근거다."""

    def __init__(self, root, server_id, read=(), *, api=None, grant=icacls, present=has_ace):
        self.root, self.name = Path(root), profile_name(server_id)
        self.read, self.api, self.grant, self.present = [Path(p) for p in read], api, grant, present
        self.work = self.root / 'work' / self.name
        self.track = self.root / 'track' / (self.name + '.json')
        self.sid = None

    def prepare(self):
        """프로필을 만들고(있으면 재사용) 읽기·실행 폴더와 작업 폴더의 권한을 준다. 하나라도 못 하면 SandboxUnavailable."""
        try:
            for path in self.read:
                if not path.exists():
                    raise SandboxUnavailable(f'격리 대상 폴더가 없습니다: {path}')
            self.api = self.api or ContainerApi()
            self.sid = self.api.create(self.name)
            self.track.parent.mkdir(parents=True, exist_ok=True)
            try:
                record = json.loads(self.track.read_text(encoding='utf-8'))
            except (OSError, ValueError):
                record = {}
            if record.get('sid') != self.sid:
                record = {'sid': self.sid, 'paths': {}, 'done': {}}
            self.track.write_text(json.dumps(record), encoding='utf-8')  # 프로필이 생겼으면 실패해도 폐기 때 지울 수 있게 먼저 남긴다
            (self.work / 'tmp').mkdir(parents=True, exist_ok=True)
            for path, mode in [(p, 'RX') for p in self.read] + [(self.work, 'M')]:
                key, mark = str(path), f'{mode}:{path.stat().st_ino}'  # 폴더가 새로 만들어졌으면 다시 준다
                if record['done'].get(key) == mark and self.present(path, self.sid):
                    continue
                record['paths'][key] = mode
                self.track.write_text(json.dumps(record), encoding='utf-8')
                if not self.grant(path, self.sid, mode):
                    raise SandboxUnavailable(f'AppContainer 권한 설정 실패: {path}')
                record['done'][key] = mark
            self.track.write_text(json.dumps(record), encoding='utf-8')
            return self.sid
        except SandboxUnavailable:
            raise
        except Exception as exc:  # noqa: BLE001 - 어떤 실패든 서버를 시작하지 않는다
            raise SandboxUnavailable(f'AppContainer 준비 실패: {type(exc).__name__}') from exc

    def mapping(self, internet=False):
        return {'sandbox': 'appcontainer', 'profile': self.name, 'sid': self.sid,
                'network': '인터넷 클라이언트' if capabilities(internet) else '차단', 'scope': '격리 실행(AppContainer)'}


def release(root, name, api=None, grant=icacls):
    """프로필과 준 권한을 지운다. 되돌리지 못한 권한이 있으면 기록을 남기고 False."""
    track = Path(root) / 'track' / (name + '.json')
    try:
        record = json.loads(track.read_text(encoding='utf-8'))
    except FileNotFoundError:
        record = {}
    except (OSError, ValueError):
        return False
    if any(Path(path).exists() and not grant(path, record['sid'], None) for path in record.get('paths', {})):
        return False
    try:
        (api or ContainerApi()).delete(name)
    except OSError:
        return False
    shutil.rmtree(Path(root) / 'work' / name, ignore_errors=True)
    track.unlink(missing_ok=True)
    return True


def release_all(root, api=None, grant=icacls):
    return all([release(root, p.stem, api, grant) for p in sorted((Path(root) / 'track').glob('mint.*.json'))])


def profile_environment(token):
    userenv = C.WinDLL('userenv', use_last_error=True)
    userenv.CreateEnvironmentBlock.argtypes = [C.POINTER(C.c_void_p), W.HANDLE, W.BOOL]
    userenv.CreateEnvironmentBlock.restype = W.BOOL
    userenv.DestroyEnvironmentBlock.argtypes = [C.c_void_p]
    block = C.c_void_p()
    if not userenv.CreateEnvironmentBlock(C.byref(block), token, False):
        raise OSError('직원 프로필 환경 확인 실패: ' + str(C.get_last_error()))
    try:
        values, at = {}, block.value
        while entry := C.wstring_at(at):
            at += (len(entry) + 1) * C.sizeof(C.c_wchar)
            name, _, value = entry[1:].partition('=')  # 「=C:=C:\」처럼 =로 시작하는 드라이브 항목도 있다
            name = entry[0] + name
            if name.upper() in PROFILE_KEYS:
                values[name] = value
        return values
    finally:
        userenv.DestroyEnvironmentBlock(block)


def merged_environment(profile, approved):
    """Approved values win; Windows names are case-insensitive, so a profile key never doubles one."""
    taken = {k.upper() for k in approved}
    return {**{k: v for k, v in profile.items() if k.upper() not in taken}, **approved}


def user_token(sid, kernel, security, sessions):
    if not re.fullmatch(r'S-1-5-21-\d+-\d+-\d+-\d+', sid or ''):
        raise ValueError('직원 SID가 없습니다')
    entries, count = C.POINTER(SessionInfo)(), W.DWORD()
    if not sessions.WTSEnumerateSessionsW(None, 0, 1, C.byref(entries), C.byref(count)):
        raise OSError('직원 로그온 세션 조회 실패')
    try:
        for entry in entries[:count.value]:
            token = W.HANDLE()
            if not sessions.WTSQueryUserToken(entry.id, C.byref(token)):
                continue
            try:
                size = W.DWORD()
                security.GetTokenInformation(token, 1, None, 0, C.byref(size))
                if not size.value:
                    raise OSError('로그온 토큰 신원 확인 실패')
                data = C.create_string_buffer(size.value)
                if not security.GetTokenInformation(token, 1, data, size, C.byref(size)):
                    raise OSError('로그온 토큰 신원 확인 실패')
                text = W.LPWSTR()
                if not security.ConvertSidToStringSidW(C.cast(data, C.POINTER(C.c_void_p))[0], C.byref(text)):
                    raise OSError('로그온 토큰 SID 확인 실패')
                try:
                    matches = text.value == sid
                finally:
                    kernel.LocalFree(text)
                if matches:
                    primary = W.HANDLE()
                    if not security.DuplicateTokenEx(token, 0x02000000, None, 2, 1, C.byref(primary)):
                        raise OSError('직원 실행 토큰 복제 실패')
                    return primary
            finally:
                kernel.CloseHandle(token)
    finally:
        sessions.WTSFreeMemory(entries)
    raise OSError('등록된 직원의 로그온 세션이 없습니다')


class UserProcess:
    def __init__(self, kernel, handle, pid, streams):
        self.kernel, self.handle, self.pid = kernel, handle, pid
        self.stdin, self.stdout, self.stderr = streams
        self.returncode = None

    def poll(self):
        state = self.kernel.WaitForSingleObject(self.handle, 0) if self.returncode is None else 0
        if state == 0xFFFFFFFF:
            raise OSError('직원 프로세스 상태 확인 실패')
        if self.returncode is None and state == 0:
            code = W.DWORD()
            if not self.kernel.GetExitCodeProcess(self.handle, C.byref(code)):
                raise OSError('직원 프로세스 종료 확인 실패')
            self.returncode = code.value
            self.kernel.CloseHandle(self.handle)
            self.handle = None
        return self.returncode

    def wait(self, timeout=None):
        end = None if timeout is None else time.monotonic() + timeout
        while self.poll() is None:
            if end is not None and time.monotonic() >= end:
                raise subprocess.TimeoutExpired('직원 프로세스', timeout)
            time.sleep(.01)
        return self.returncode

    def kill(self):
        if self.poll() is None and not self.kernel.TerminateProcess(self.handle, 1):
            raise OSError('직원 프로세스 정지 실패')

    def __del__(self):
        if self.handle:
            self.kernel.CloseHandle(self.handle)


class Job:
    def __init__(self, name=None):
        self.kernel = C.WinDLL('kernel32', use_last_error=True)
        self.kernel.CreateJobObjectW.argtypes = [C.c_void_p, W.LPCWSTR]
        self.kernel.CreateJobObjectW.restype = W.HANDLE
        for api_name, args in [('SetInformationJobObject', [W.HANDLE, C.c_int, C.c_void_p, W.DWORD]),
                           ('AssignProcessToJobObject', [W.HANDLE, W.HANDLE]),
                           ('TerminateJobObject', [W.HANDLE, W.UINT]),
                           ('QueryInformationJobObject', [W.HANDLE, C.c_int, C.c_void_p, W.DWORD, C.c_void_p]),
                           ('CloseHandle', [W.HANDLE])]:
            getattr(self.kernel, api_name).argtypes = args
        C.set_last_error(0)
        self.handle = self.kernel.CreateJobObjectW(None, name)
        if self.handle and C.get_last_error() == 183:
            self.kernel.CloseHandle(self.handle)
            raise OSError('Windows 작업 개체 이름 충돌')
        limits = ExtendedLimits()
        limits.Basic.Flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not self.handle or not self.kernel.SetInformationJobObject(self.handle, 9, C.byref(limits), C.sizeof(limits)):
            if self.handle:
                self.kernel.CloseHandle(self.handle)
            raise OSError('Windows 작업 개체 생성 실패')

    def start(self, args, *, sid, cwd, env, sandbox, internet=False, **kwargs):
        """sandbox is required: there is no way to start a server with the employee's own rights."""
        import msvcrt
        kernel = self.kernel
        security = C.WinDLL('advapi32', use_last_error=True)
        sessions = C.WinDLL('wtsapi32', use_last_error=True)
        for dll, name, types, result in (
            (sessions, 'WTSEnumerateSessionsW', [W.HANDLE, W.DWORD, W.DWORD, C.c_void_p, C.c_void_p], W.BOOL),
            (sessions, 'WTSQueryUserToken', [W.ULONG, C.c_void_p], W.BOOL),
            (sessions, 'WTSFreeMemory', [C.c_void_p], None),
            (security, 'GetTokenInformation', [W.HANDLE, C.c_int, C.c_void_p, W.DWORD, C.c_void_p], W.BOOL),
            (security, 'ConvertSidToStringSidW', [C.c_void_p, C.c_void_p], W.BOOL),
            (security, 'DuplicateTokenEx', [W.HANDLE, W.DWORD, C.c_void_p, C.c_int, C.c_int, C.c_void_p], W.BOOL),
            (security, 'ConvertStringSidToSidW', [W.LPCWSTR, C.c_void_p], W.BOOL),
            (security, 'CreateProcessAsUserW', [W.HANDLE, W.LPCWSTR, W.LPWSTR, C.c_void_p, C.c_void_p,
                                             W.BOOL, W.DWORD, C.c_void_p, W.LPCWSTR, C.c_void_p, C.c_void_p], W.BOOL),
            (kernel, 'LocalFree', [C.c_void_p], C.c_void_p),
            (kernel, 'InitializeProcThreadAttributeList', [C.c_void_p, W.DWORD, W.DWORD, C.c_void_p], W.BOOL),
            (kernel, 'UpdateProcThreadAttribute', [C.c_void_p, W.DWORD, C.c_size_t, C.c_void_p,
                                                C.c_size_t, C.c_void_p, C.c_void_p], W.BOOL),
            (kernel, 'DeleteProcThreadAttributeList', [C.c_void_p], None),
            (kernel, 'ResumeThread', [W.HANDLE], W.DWORD),
            (kernel, 'TerminateProcess', [W.HANDLE, W.UINT], W.BOOL),
            (kernel, 'WaitForSingleObject', [W.HANDLE, W.DWORD], W.DWORD),
            (kernel, 'GetExitCodeProcess', [W.HANDLE, C.c_void_p], W.BOOL),
        ):
            function = getattr(dll, name)
            function.argtypes, function.restype = types, result
        token, descriptors, streams, attributes = None, [], [], None
        sids = []
        initialized, created = False, False
        info = ProcessInfo()
        try:
            token = user_token(sid, kernel, security, sessions)
            container = sandbox.prepare()
            for text in [container, *capabilities(internet)]:
                pointer = C.c_void_p()
                if not security.ConvertStringSidToSidW(text, C.byref(pointer)):
                    raise SandboxUnavailable('AppContainer SID 변환 실패')
                sids.append(pointer)
            wanted = (SidAndAttributes * max(len(sids) - 1, 1))(*[SidAndAttributes(p, 4) for p in sids[1:]])  # 4 = SE_GROUP_ENABLED
            confinement = SecurityCapabilities(sids[0], C.cast(wanted, C.c_void_p) if len(sids) > 1 else None, len(sids) - 1, 0)
            child = []
            for index in range(3):
                read, write = os.pipe()
                descriptors.extend((read, write))
                own, inherited = (write, read) if index == 0 else (read, write)
                os.set_inheritable(inherited, True)
                child.append(msvcrt.get_osfhandle(inherited))
                streams.append(os.fdopen(own, 'wb' if index == 0 else 'rb', buffering=0))
                descriptors.remove(own)
            size = C.c_size_t()
            kernel.InitializeProcThreadAttributeList(None, 2, 0, C.byref(size))
            if not size.value:
                raise OSError('표준 입출력 핸들 목록 크기 확인 실패')
            attributes = C.create_string_buffer(size.value)
            if not kernel.InitializeProcThreadAttributeList(attributes, 2, 0, C.byref(size)):
                raise OSError('표준 입출력 핸들 목록 초기화 실패')
            initialized = True
            handles = (W.HANDLE * 3)(*child)
            if not kernel.UpdateProcThreadAttribute(attributes, 0, 0x20002, handles, C.sizeof(handles), None, None):
                raise OSError('표준 입출력 핸들 상속 제한 실패')
            # 0x20009 = PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES
            if not kernel.UpdateProcThreadAttribute(attributes, 0, 0x20009, C.byref(confinement), C.sizeof(confinement), None, None):
                raise SandboxUnavailable('AppContainer 속성 설정 실패')
            startup = StartupEx()
            startup.startup.cb = C.sizeof(startup)
            startup.startup.flags = 0x100
            startup.startup.desktop = 'winsta0\\default'
            startup.startup.stdin, startup.startup.stdout, startup.startup.stderr = child
            startup.attributes = C.cast(attributes, C.c_void_p)
            env = merged_environment(sandbox_environment(profile_environment(token), sandbox.work), env)
            environment = C.create_unicode_buffer('\0'.join(f'{k}={v}' for k, v in sorted(env.items(), key=lambda kv: kv[0].upper())) + '\0\0')
            command = C.create_unicode_buffer(subprocess.list2cmdline([str(a) for a in args]))
            # The inherited handles are the three pipes only; no service credentials or ambient environment.
            if not security.CreateProcessAsUserW(token, str(args[0]), command, None, None, True,
                    0x4 | 0x80000 | 0x400 | subprocess.CREATE_NO_WINDOW, environment, str(cwd),
                    C.byref(startup), C.byref(info)):
                raise SandboxUnavailable('AppContainer 프로세스 생성 실패: ' + str(C.get_last_error()))
            created = True
            if not kernel.AssignProcessToJobObject(self.handle, info.process):
                raise OSError('Windows 프로세스 결속 실패')
            if kernel.ResumeThread(info.thread) == 0xFFFFFFFF:
                raise OSError('Windows 프로세스 시작 실패')
            return UserProcess(kernel, info.process, info.pid, streams)
        except BaseException:
            if created:
                kernel.TerminateProcess(info.process, 1)
                kernel.WaitForSingleObject(info.process, 3000)
                kernel.CloseHandle(info.process)
            for stream in streams:
                stream.close()
            self.close()
            raise
        finally:
            if info.thread:
                kernel.CloseHandle(info.thread)
            if initialized:
                kernel.DeleteProcThreadAttributeList(attributes)
            for descriptor in descriptors:
                os.close(descriptor)
            if token:
                kernel.CloseHandle(token)
            for pointer in sids:
                kernel.LocalFree(pointer)

    @classmethod
    def recover(cls, name):
        instance = cls()
        if not instance.close():
            raise OSError('Windows 복구 작업 개체 초기화 실패')
        instance.kernel.OpenJobObjectW.argtypes = [W.DWORD, W.BOOL, W.LPCWSTR]
        instance.kernel.OpenJobObjectW.restype = W.HANDLE
        instance.handle = instance.kernel.OpenJobObjectW(0x8 | 0x4, False, name)
        if not instance.handle:
            if C.get_last_error() == 2:
                return True
            raise OSError('Windows 작업 개체 복구 실패')
        return instance.close()

    def close(self):
        if self.handle is None:
            return True
        if not self.kernel.TerminateJobObject(self.handle, 1):
            return False
        end = time.monotonic() + 3
        while time.monotonic() < end:
            info = Accounting()
            if not self.kernel.QueryInformationJobObject(self.handle, 1, C.byref(info), C.sizeof(info), None):
                return False
            if info.Active == 0:
                self.kernel.CloseHandle(self.handle)
                self.handle = None
                return True
            time.sleep(.02)
        return False
