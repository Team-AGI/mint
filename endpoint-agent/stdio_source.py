"""Prepare an approved source tree; never execute installation hooks or accept ambient credentials."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import platform

LIMIT = 128 << 20
# One lock per prepared folder: a call for a server that is ready, or small, must not wait while the background
# prefetch installs another server's wheels for minutes (its call deadline is one minute).
LOCK = threading.Lock()
FOLDER_LOCKS = {}


def folder_lock(folder):
    with LOCK:
        return FOLDER_LOCKS.setdefault(str(folder), threading.Lock())


def relative(value):
    if (not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_./-]{0,255}', value)
            or any(p in ('', '.', '..') for p in value.split('/'))):
        raise ValueError('안전한 상대 경로가 아닙니다')
    return value


def unpack(spool, destination, expected):
    entries, names, roots, total = [], set(), set(), 0
    with tarfile.open(fileobj=spool, mode='r:gz') as archive:
        for index, item in enumerate(archive):
            if index >= 10000 or not (item.isfile() or item.isdir()):
                raise ValueError('소스 파일 형식 또는 수 상한')
            name = item.name.rstrip('/')
            parts = name.split('/')
            if (not name or name.startswith('/') or '\\' in name or ':' in name
                    or any(part in ('', '.', '..') for part in parts)
                    or any(ord(c)<32 or ord(c)==127 for c in name)):
                raise ValueError('안전한 소스 경로가 아닙니다')
            roots.add(parts[0])
            if name in names or len(roots) != 1:
                raise ValueError('중복 경로 또는 여러 최상위 폴더')
            names.add(name)
            if item.isdir():
                continue
            if len(parts) < 2 or ':' in name or any(p.split('.')[0].upper() in
                    {'CON', 'PRN', 'AUX', 'NUL', *('COM'+str(i) for i in range(10)), *('LPT'+str(i) for i in range(10))}
                    or p.endswith(('.', ' ')) for p in parts):
                raise ValueError('이식할 수 없는 소스 경로')
            total += item.size
            if total > LIMIT:
                raise ValueError('소스 크기 상한')
            target = destination.joinpath(*parts[1:])
            target.parent.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha256()
            with archive.extractfile(item) as reader, target.open('xb') as writer:
                for block in iter(lambda: reader.read(65536), b''):
                    digest.update(block)
                    writer.write(block)
            entries.append(('/'.join(parts[1:]), digest.hexdigest()))
    actual = hashlib.sha256(''.join(f'{digest}  {name}\n' for name, digest in sorted(entries)).encode()).hexdigest()
    if not entries or actual != expected:
        raise ValueError('승인 소스 다이제스트가 다릅니다')


def file_hash(path):
    digest=hashlib.sha256()
    with path.open('rb') as reader:
        for block in iter(lambda:reader.read(1<<20), b''):
            digest.update(block)
    return digest.hexdigest()


# The fingerprint of the last full check, kept inside the protected folder (the employee may only read it), so a
# restarted runner does not redo a minute of hashing on the first call. Any added, removed or changed file changes it.
VERIFIED = '.verified'


def fingerprint(folder):
    if os.name == "nt":
        # DirEntry.stat() on Windows can omit the file index.
        stats = [(str(path.relative_to(folder)), info.st_size, info.st_mtime_ns, info.st_ino)
                 for path in folder.rglob('*') if path.name != VERIFIED for info in [path.lstat()]]
        return hashlib.sha256(json.dumps(sorted(stats)).encode()).hexdigest()
    # Same ordered relative-path metadata as before. Avoid building thousands of
    # Path objects and walking every directory twice on each invocation.
    stats = []
    todo = [(os.fspath(folder), '')]
    while todo:
        parent, prefix = todo.pop()
        with os.scandir(parent) as entries:
            for entry in entries:
                rel = prefix + entry.name
                if entry.is_dir(follow_symlinks=False):
                    todo.append((entry.path, rel + os.sep))
                if entry.name != VERIFIED:
                    info = entry.stat(follow_symlinks=False)
                    stats.append((rel, info.st_size, info.st_mtime_ns, info.st_ino))
    return hashlib.sha256(json.dumps(sorted(stats)).encode()).hexdigest()


def remember(verified, folder, mark):
    verified[str(folder)] = mark
    try:
        (folder / VERIFIED).write_text(mark, encoding='ascii')
    except OSError:
        pass  # the in-process memory still holds; the next restart checks fully


def remembered(folder):
    try:
        return (folder / VERIFIED).read_text(encoding='ascii').strip()
    except (OSError, UnicodeDecodeError):
        return None


def inventory(folder):
    result = {}
    for path in folder.rglob('*'):
        if path.is_symlink():
            raise ValueError('실행기 폴더 링크 거부')
        if path.is_file() and path not in (folder / '.ready.json', folder / VERIFIED):
            result[path.relative_to(folder).as_posix()] = file_hash(path)
    return result


def environment(manifest):
    env = {'LANG': 'C.UTF-8'}
    if os.name == 'nt':
        import ctypes
        buffer = ctypes.create_unicode_buffer(32768)
        if not ctypes.windll.kernel32.GetWindowsDirectoryW(buffer, len(buffer)):
            raise OSError('Windows 시스템 경로 확인 실패')
        env['SystemRoot'] = buffer.value
    # 관리자가 넣을 수 없는 고정 시스템 경로만(PATH는 아래 거부 목록). 없으면 os.environ['PATH']를 읽는
    # 의존성이 바로 죽는다(MarkItDown의 pydub). 직원 PATH를 물려받지 않는다.
    env['PATH'] = (os.pathsep.join([str(Path(env['SystemRoot']) / 'System32'), env['SystemRoot']]) if os.name == 'nt'
                   else '/usr/local/bin:/usr/bin:/bin')
    denied = re.compile(r'^(LD_|DYLD_|PYTHON|NODE_OPTIONS$|NODE_PATH$|SYSTEMROOT$|WINDIR$|COMSPEC$|PATHEXT$|BASH_ENV$|ENV$|PATH$|HOME$)')
    values = manifest.get('env')
    if not isinstance(values, dict) or len(values) > 32:
        raise ValueError('허용하지 않는 환경 변수')
    for key, value in values.items():
        if (not re.fullmatch(r'[A-Z][A-Z0-9_]{0,63}', key) or denied.match(key)
                or not isinstance(value, str) or len(value) > 256 or '\0' in value):
            raise ValueError('허용하지 않는 환경 변수')
        env[key] = value
    return env


def prepare(config, manifest, request, check=None, seconds=1800):
    if os.name != 'nt' and sys.version_info < (3, 9):
        raise ValueError('프로세스 모드에는 Python 3.9 이상이 필요합니다')
    source = manifest['source']
    if (source['runtime'] not in ('python', 'node') or manifest['image'] or manifest['mounts']
            or not re.fullmatch(r'[0-9a-f]{40}', source['commit'])
            or any(not re.fullmatch(r'[0-9a-f]{64}', source[k]) for k in ('sha256', 'lock_sha256'))):
        raise ValueError('승인 소스 식별자가 아닙니다')
    relative(source['entrypoint']); relative(source['lock'])
    env = environment(manifest)
    selected = None
    if source.get('locks'):
        if platform.machine().lower() not in ('amd64', 'x86_64'):
            raise ValueError('승인된 x86_64 플랫폼이 아닙니다')
        target = 'win_amd64' if os.name == 'nt' else 'linux_x86_64' if sys.platform == 'linux' else ''
        selected = source['locks'].get(target)
        if not selected or selected['python'] != f'{sys.version_info.major}.{sys.version_info.minor}':
            raise ValueError('공급망 검사한 Python 판본의 잠금이 없습니다')
        if target == 'linux_x86_64':
            libc, version = platform.libc_ver()
            if libc != 'glibc' or tuple(int(part) for part in version.split('.')[:2]) < (2, 28):
                raise ValueError('검사한 Linux wheel에는 glibc 2.28 이상이 필요합니다')
    base = Path(config['source_root'])
    digest = hashlib.sha256(json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    # 설치 폴더는 소스(커밋·트리 해시·잠금·진입 파일)로 정한다. 같은 소스를 다시 서명한 매니페스트(채택 전 관찰,
    # 되돌리기, 기한 갱신)는 이미 설치한 폴더를 그대로 쓴다. 매니페스트의 나머지(서버 ID·세대·환경)는 설치 내용을 바꾸지 않는다
    # (pip --isolated, npm ci). 64자 이름은 wheel의 깊은 파일을 Windows 경로 한도(260자) 너머로 민다: 16자로 둔다.
    installed = hashlib.sha256(json.dumps(source, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    folder = base / installed[:16]
    # Before source-based folders, the exact same signed manifest used its own
    # digest. Keep an installed copy usable through an in-place kit upgrade.
    legacy = base / digest[:16]
    if not folder.exists() and not legacy.is_symlink() and (legacy / '.ready.json').is_file():
        folder = legacy
    end = time.monotonic() + seconds
    def current():
        if check:
            check()
        if time.monotonic() >= end:
            raise TimeoutError('소스 준비 기한이 지났습니다')
    guard = folder_lock(folder)
    while not guard.acquire(timeout=.2):
        current()
    try:
        ready = folder / '.ready.json'
        # 보호·해시 전체 검증은 Windows에서 파일 8천 개에 1분 가까이 걸려 호출 상한을 넘긴다. 실행기 프로세스가
        # 검증을 통과한 폴더의 지문(경로·크기·수정 시각·파일 번호)을 기억하고, 지문이 같으면 다시 하지 않는다.
        # 바뀐 파일은 지문을 바꾸므로 전체 검증으로 돌아간다. 재시작하면 사전 준비가 다시 검증한다.
        verified = config.setdefault('verified_sources', {})
        mark = fingerprint(folder) if ready.is_file() else None
        if mark and (verified.get(str(folder)) == mark or remembered(folder) == mark):
            verified[str(folder)] = mark
            if time.monotonic() >= end:
                raise TimeoutError('소스 준비 기한이 지났습니다')
            return command(folder, source, manifest, config), folder, env
        current()
        if not config['source_protected'](base):
            raise ValueError('실행기 폴더 보호 확인 실패')
        if ready.is_file():
            if not config['source_protected'](folder):
                raise ValueError('준비 폴더 보호 확인 실패')
            if json.loads(ready.read_text(encoding='utf-8')) != inventory(folder):
                raise ValueError('준비한 실행 파일이 변경되었습니다')
            remember(verified, folder, mark)
            return command(folder, source, manifest, config), folder, env
        with tempfile.TemporaryDirectory(dir=base, prefix='prepare-') as temporary:
            stage = Path(temporary)
            tree = stage / 'source'
            tree.mkdir()
            with tempfile.SpooledTemporaryFile(max_size=4<<20) as spool:
                headers = request(config, f"/api/endpoint/local-sources/{manifest['server_id']}?manifest={digest}",
                                  download=spool, deadline=end)
                current()
                if headers.get('X-Content-SHA256') != source['sha256']:
                    raise ValueError('소스 응답 해시 불일치')
                spool.seek(0)
                unpack(spool, tree, source['sha256'])
            lock = tree / source['lock']
            if selected:
                lock = stage / 'requirements.lock'
                with lock.open('xb') as writer:
                    headers = request(config, f"/api/endpoint/local-sources/{manifest['server_id']}?manifest={digest}&lock={target}",
                                      download=writer, deadline=end)
                if headers.get('X-Content-SHA256') != selected['sha256']:
                    raise ValueError('의존성 잠금 응답 해시 불일치')
            if file_hash(lock) != (selected['sha256'] if selected else source['lock_sha256']):
                raise ValueError('의존성 잠금 해시 불일치')
            if not (tree / source['entrypoint']).is_file():
                raise ValueError('진입 파일이 없습니다')
            if source['runtime'] == 'python':
                pip = Path(__file__).with_name('pip.zip')
                if not pip.is_file():
                    raise ValueError('승인 pip 실행 파일이 없습니다')
                args = [sys.executable, '-I', '-S', str(pip), '--isolated', 'install', '--require-hashes',
                        '--only-binary=:all:', '--no-deps', '--no-compile', '--no-cache-dir', '--disable-pip-version-check',
                        '--index-url', 'https://pypi.org/simple', '--target', str(stage / 'packages'), '-r', str(lock)]
                # A lock may not add indexes, editable sources or command options; hashes pin every wheel.
                text = lock.read_text(encoding='utf-8')
                for line in text.replace('\\\n', ' ').splitlines():
                    line = line.strip()
                    if line and not line.startswith('#') and not re.fullmatch(
                            r'[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?==[A-Za-z0-9_.+!-]+(?:\s+--hash=sha256:[0-9a-f]{64})+', line):
                        raise ValueError('해시로 고정한 wheel 잠금만 허용합니다')
            else:
                if source['lock'] != 'package-lock.json':
                    raise ValueError('Node 잠금 파일 경로')
                locked = json.loads(lock.read_text(encoding='utf-8'))
                if locked.get('lockfileVersion') not in (2, 3) or not locked.get('packages'):
                    raise ValueError('Node 잠금 형식')
                for name, package in locked['packages'].items():
                    if name and (package.get('link') or not re.fullmatch(r'sha512-[A-Za-z0-9+/]+=*', package.get('integrity', ''))
                                 or not package.get('resolved', '').startswith('https://registry.npmjs.org/')):
                        raise ValueError('Node 잠금 무결성 또는 배포 주소')
                node = config.get('node_executable')
                npm = config.get('npm_cli')
                if not node or not npm or not Path(node).is_file() or not Path(npm).is_file():
                    raise ValueError('승인 Node 런타임이 없습니다')
                args = [node, npm, 'ci', '--ignore-scripts', '--bin-links=false', '--no-audit', '--no-fund', '--registry=https://registry.npmjs.org']
            current()
            # Installation output can contain repository text; it never enters a log or a tool response.
            process = subprocess.Popen(args, cwd=tree, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                while process.poll() is None:
                    current()
                    time.sleep(.1)
                if process.returncode:
                    raise ValueError('의존성 설치 실패')
            finally:
                if process.poll() is None:
                    process.kill(); process.wait(timeout=3)
            current()
            if source['runtime'] == 'python':
                project_metadata(tree, source['entrypoint'], stage / 'packages')
            (stage / '.ready.json').write_text(json.dumps(inventory(stage), sort_keys=True), encoding='utf-8')
            if os.name != 'nt':
                for path in stage.rglob('*'):
                    path.chmod(0o755 if path.is_dir() else 0o644)
                stage.chmod(0o755)
            elif not config['source_seal'](stage):
                raise ValueError('직원 읽기·실행 권한 설정 실패')
            os.rename(stage, folder)
            remember(verified, folder, fingerprint(folder))
        current()
        return command(folder, source, manifest, config), folder, env
    finally:
        guard.release()


def project_metadata(tree, entrypoint, packages):
    """승인 소스는 설치하지 않고 경로로 실행하므로 서버 자신의 배포 정보가 없다. 공식 서버(fetch·git·time)처럼
    `importlib.metadata.version(자기 이름)`을 읽는 서버가 시작하자마자 죽지 않게, 진입 파일에서 가장 가까운
    pyproject.toml의 이름·판본으로 METADATA만 만든다. 코드는 넣지 않는다."""
    # 한계: 정적 판본만. 동적 판본(hatch 등) 서버는 여전히 배포 정보가 없다.
    try:
        import tomllib
    except ModuleNotFoundError:
        return
    folder = (tree / entrypoint).parent
    while folder != tree and not (folder / 'pyproject.toml').is_file():
        folder = folder.parent
    try:
        project = tomllib.loads((folder / 'pyproject.toml').read_text(encoding='utf-8')).get('project', {})
    except (OSError, ValueError):
        return
    name, version = project.get('name'), project.get('version')
    if not (isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,99}', name)
            and isinstance(version, str) and re.fullmatch(r'[A-Za-z0-9_.+!-]{1,64}', version)):
        return
    key = re.sub(r'[-_.]+', '_', name).lower()
    if packages.is_dir() and any(re.sub(r'[-_.]+', '_', p.name.split('-')[0]).lower() == key for p in packages.glob('*.dist-info')):
        return
    dist = packages / f'{key}-{version}.dist-info'
    dist.mkdir(parents=True)
    (dist / 'METADATA').write_text(f'Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n', encoding='utf-8')


def command(folder, source, manifest, config):
    args = manifest['command']
    if (not isinstance(args, list) or len(args) > 32 or any(not isinstance(a, str) or not a or len(a)>512 or '\0' in a for a in args)):
        raise ValueError('허용하지 않는 명령')
    entry = folder / 'source' / relative(source['entrypoint'])
    if source['runtime'] == 'node':
        node = config.get('node_executable')
        if not node or not Path(node).is_file():
            raise ValueError('승인 Node 런타임이 없습니다')
        return [node, str(entry), *args]
    if not Path(sys.executable).is_file():
        raise ValueError('Python 런타임이 없습니다')
    paths = [folder / 'packages', entry.parent, folder / 'source']
    paths += sorted(p for p in (folder / 'source').rglob('src') if p.is_dir())
    if len(paths) > 64:
        raise ValueError('Python 소스 경로 수 상한')
    target, module = str(entry), False
    if entry.name == '__main__.py' and (entry.parent / '__init__.py').is_file():
        package, parent = [], entry.parent
        while (parent / '__init__.py').is_file():
            package.insert(0, parent.name)
            parent = parent.parent
        paths.append(parent)
        target, module = '.'.join(package), True
    # -S skips site, so the locked wheels' .pth files (pywin32's pywintypes path) are read here explicitly.
    script = "import sys,runpy,json,site;sys.path[:0]=json.loads(sys.argv[1]);site.addsitedir(sys.path[0]);p=sys.argv[3];m=sys.argv[2]=='module';sys.argv=sys.argv[3:];(runpy.run_module if m else runpy.run_path)(p,run_name='__main__')"
    # MCP stdio is UTF-8. A server that reads sys.stdin itself would otherwise decode with the Windows code page
    # (cp949 on Korean Windows) and turn every Korean argument into surrogates (QA-SA-017).
    return [sys.executable, '-I', '-X', 'utf8', '-S', '-B', '-c', script, json.dumps([str(p) for p in paths]),
            'module' if module else 'path', target, *args]
