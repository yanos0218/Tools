#!/usr/bin/env python3
"""릴리즈된 CHANGELOG 섹션이 태그 시점과 같은지 확인한다(#51).

가장 최근 태그 시점의 `## [X.Y.Z]` 섹션이 현재 파일에서 같은 내용이어야 한다.
`## [Unreleased]`는 비교하지 않는다. 태그가 없으면 건너뛴다.

검사 대상은 저장소 최상위 도구 폴더의 `<폴더>/CHANGELOG.md`를 자동으로 찾는다(#101).
태그는 `<폴더>-v*`이며 도구 폴더 이름과 태그 접두사가 같다고 가정한다(docs/workflow.md 태그 규칙).
"""
import re
import subprocess
import sys


def git(*args):
    r = subprocess.run(["git", *args], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.returncode, r.stdout


def discover_targets():
    """(CHANGELOG 경로, 태그 패턴) 목록. 추적 중인 `<폴더>/CHANGELOG.md`(최상위 폴더만)에서 만든다."""
    rc, out = git("ls-files", "-z", "--", "*/CHANGELOG.md")
    if rc != 0:
        return None
    paths = sorted(p for p in out.split("\0") if p and p.count("/") == 1)
    return [(p, f"{p.split('/')[0]}-v*") for p in paths]


def released_sections(text):
    """버전 → 섹션 본문(앞뒤 공백 제거). Unreleased는 제외."""
    parts = re.split(r"(?m)^## \[([^\]]+)\][^\n]*\n", text)
    out = {}
    for i in range(1, len(parts), 2):
        if parts[i].lower() != "unreleased":
            out[parts[i]] = parts[i + 1].strip()
    return out


def main():
    targets = discover_targets()
    if targets is None:
        print("오류: git ls-files 실행 실패(git 저장소 안에서 실행할 것)")
        return 1
    if not targets:
        print("확인할 대상 없음: 최상위 도구 폴더의 CHANGELOG.md가 없음")
        return 0
    bad = 0
    for path, pattern in targets:
        rc, out = git("tag", "--list", pattern, "--sort=-v:refname")
        tags = out.split()
        if rc != 0 or not tags:
            print(f"건너뜀: {path} ({pattern} 태그 없음)")
            continue
        tag = tags[0]
        rc, old = git("show", f"{tag}:{path}")
        if rc != 0:
            print(f"건너뜀: {path} ({tag} 시점에 파일 없음)")
            continue
        try:
            with open(path, encoding="utf-8") as f:
                new = f.read()
        except OSError as e:
            print(f"오류: {path} 읽기 실패: {e}")
            bad += 1
            continue
        old_s, new_s = released_sections(old), released_sections(new)
        for ver, body in old_s.items():
            if ver not in new_s:
                print(f"오류: {path} [{ver}] 섹션이 사라짐({tag} 기준)")
                bad += 1
            elif new_s[ver] != body:
                print(f"오류: {path} [{ver}] 섹션이 {tag} 시점과 다름. 새 항목은 [Unreleased]에 적을 것")
                bad += 1
        print(f"확인: {path} 릴리즈된 섹션 {len(old_s)}개를 {tag}와 비교")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
