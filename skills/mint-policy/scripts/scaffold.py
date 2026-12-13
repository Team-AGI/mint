"""Create a MINT Standalone policy candidate without changing the deployment."""

import argparse
from pathlib import Path

BASE = Path("full_stack_lab/opa")
REPLACE = Path("policy/examples/replace")
REPLACE_FILES = (
    Path("policy.rego"),
    Path("policy_ledger.json"),
    Path("tests/policy_test.rego"),
)
DATA_FILES = {"data.json", "policy_ledger.json", "residency.json"}
MODES = ("default", "overlay", "replace")


def _read(repo: Path, path: Path) -> bytes:
    source = repo / path
    if source.is_symlink() or not source.resolve().is_relative_to(repo):
        raise ValueError(f"정책 소스는 저장소 내부의 일반 파일이어야 합니다: {path}")
    return source.read_bytes()


def scaffold(repo: Path, output: Path, mode: str, copies: list[Path]) -> Path:
    repo = repo.resolve(strict=True)
    if not (repo / BASE / "policy.rego").is_file():
        raise ValueError("MINT Standalone 저장소 루트를 지정하십시오.")
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"이미 존재하는 경로입니다: {output}")
    output = output.resolve()
    if any(output.is_relative_to((repo / path).resolve()) for path in (
        BASE, Path("deploy/policy-runtime"), REPLACE.parent,
    )):
        raise ValueError("배포판과 적용본 경로 밖의 새 디렉터리를 지정하십시오.")
    if mode not in MODES or (copies and mode != "overlay"):
        raise ValueError("--copy는 overlay에서만 사용할 수 있습니다.")

    files = {}
    if mode == "overlay":
        files[Path("data.json")] = b"{}\n"
        for path in copies:
            if path.parent != Path(".") or not (
                path.name in DATA_FILES or path.suffix == ".rego" and not path.name.endswith("_test.rego")
            ):
                raise ValueError(f"배포 정책의 Rego나 JSON 파일 이름을 지정하십시오: {path}")
            files[path] = _read(repo, BASE / path)
    elif mode == "replace":
        files = {path: _read(repo, REPLACE / path) for path in REPLACE_FILES}

    changed = "\n".join(f"- `{path.as_posix()}`" for path in sorted(files))
    check = "./deploy/policy.sh check"
    if mode != "default":
        check += f" --mode {mode} --source '이 후보 디렉터리'"
    guide = (
        f"# MINT Standalone 조직 정책 후보\n\n모드 `{mode}`입니다.\n\n"
        + (f"## 수정 대상\n\n{changed}\n\n" if changed else
           "기본 실행 정책은 저장소의 `full_stack_lab/opa/`에 있습니다.\n\n")
        + "## 검증과 복구\n\n저장소 루트에서 정책 파일을 확인합니다.\n\n"
        + f"```sh\n{check}\n```\n\n"
        + "적용하는 경우 운영자가 명시적으로 선택한 소스와 직전 정책을 기록합니다. "
          "실패하면 적용 명령이 직전 정책을 다시 띄우고, 상태는 `deploy/mint.sh status`로 확인합니다. "
          "정책을 되돌릴 때는 직전 조직 소스나 배포판 기본 정책을 다시 적용합니다. "
          "저장소의 `policy/ORGANIZATION.md`에 전체 절차가 있습니다.\n"
    )
    files[Path("README.md")] = guide.encode()
    output.mkdir(mode=0o700)
    for path, body in files.items():
        destination = output / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("xb") as handle:
            handle.write(body)
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, required=True, help="부모 폴더가 있는 새 후보 경로")
    parser.add_argument("--mode", choices=MODES, required=True)
    parser.add_argument("--copy", type=Path, action="append", default=[], help="overlay에 복사할 기본 파일 이름")
    args = parser.parse_args()
    try:
        output = scaffold(args.repo, args.output, args.mode, args.copy)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(output)


if __name__ == "__main__":
    main()
