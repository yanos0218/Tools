#!/usr/bin/env python3
"""Release 첨부 확인(#85).

태그 `<도구>-vX.Y.Z`의 Release에 아래가 모두 있고 서로 맞는지 확인한다.
  - `<도구>-X.Y.Z.tar.gz`와 `SHA256SUMS`가 첨부돼 있음
  - `SHA256SUMS`의 해시가 묶음의 실제 해시와 같음
  - 묶음 안 버전 파일의 버전이 태그 버전과 같음

사용법
  check_release_assets.py <태그>             # gh 로 Release 첨부를 받아 확인(첨부가 늦으면 다시 시도)
  check_release_assets.py <태그> --dir 폴더  # 받아 둔 파일로 확인(시험용, 재시도 없음)
"""
import argparse
import hashlib
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

# 도구 이름 → (묶음 안 버전 파일, 버전을 읽는 정규식). 도구가 늘면 한 줄 추가
TOOLS = {
    "vulnerability": ("vulnerability/vuln_hardening.sh", r'^SCRIPT_VERSION="([^ "]+)'),
}
TAG_RE = re.compile(r"^(?P<tool>[a-z0-9-]+)-v(?P<ver>\d+\.\d+\.\d+)$")


def check_dir(folder, tool, ver):
    """폴더 안 첨부를 확인하고 오류 문장 목록을 돌려준다."""
    errors = []
    tar_name, sums_name = f"{tool}-{ver}.tar.gz", "SHA256SUMS"
    tar_path, sums_path = folder / tar_name, folder / sums_name
    for name, path in ((tar_name, tar_path), (sums_name, sums_path)):
        if not path.is_file():
            errors.append(f"첨부 없음: {name}")
    if errors:
        return errors

    actual = hashlib.sha256(tar_path.read_bytes()).hexdigest()
    listed = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            listed[parts[1].lstrip("*").strip()] = parts[0].lower()
    if tar_name not in listed:
        errors.append(f"SHA256SUMS에 {tar_name} 항목이 없음")
    elif listed[tar_name] != actual:
        errors.append(f"해시 불일치: SHA256SUMS={listed[tar_name][:12]}… 실제={actual[:12]}…")

    version_file, pattern = TOOLS[tool]
    try:
        with tarfile.open(tar_path, "r:gz") as tf:
            for m in tf.getmembers():
                if m.name.startswith(("/", "..")) or "/../" in m.name:
                    errors.append(f"묶음에 위험한 경로가 있음: {m.name}")
                    return errors
            member = tf.extractfile(version_file)
            text = member.read().decode("utf-8", "replace") if member else ""
    except (tarfile.TarError, KeyError, OSError) as e:
        errors.append(f"묶음에서 {version_file}을 읽지 못함: {e}")
        return errors
    m = re.search(pattern, text, re.M)
    if not m:
        errors.append(f"{version_file}에서 버전을 찾지 못함")
    elif m.group(1) != ver:
        errors.append(f"묶음 안 버전 {m.group(1)}이(가) 태그 버전 {ver}과 다름")
    return errors


def download(tag, folder):
    r = subprocess.run(["gh", "release", "download", tag, "--dir", str(folder), "--clobber"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print(f"  gh release download 실패: {r.stderr.strip()[:200]}")
    return r.returncode == 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tag")
    ap.add_argument("--dir")
    ap.add_argument("--tries", type=int, default=4, help="첨부가 늦게 올라오는 경우를 위한 시도 횟수(gh 사용 시)")
    ap.add_argument("--wait", type=int, default=30, help="시도 사이 대기(초)")
    a = ap.parse_args()

    m = TAG_RE.match(a.tag)
    if not m or m["tool"] not in TOOLS:
        print(f"건너뜀: 태그 {a.tag}는 확인 대상 형식(<도구>-vX.Y.Z)이 아님")
        return 0
    tool, ver = m["tool"], m["ver"]

    if a.dir:
        errors = check_dir(Path(a.dir), tool, ver)
    else:
        for n in range(1, a.tries + 1):
            with tempfile.TemporaryDirectory() as tmp:
                ok = download(a.tag, tmp)
                errors = check_dir(Path(tmp), tool, ver) if ok else ["Release 첨부를 받지 못함"]
            if not errors:
                break
            if n < a.tries:
                print(f"  시도 {n}/{a.tries} 실패: {'; '.join(errors)} → {a.wait}초 뒤 다시 확인")
                time.sleep(a.wait)

    if errors:
        print(f"오류: {a.tag} Release 첨부 확인 실패")
        for e in errors:
            print(f"  - {e}")
        print("첨부를 올린 뒤 Actions의 release-check에서 'Run workflow'로 이 태그를 다시 확인할 것")
        return 1
    print(f"확인: {a.tag} 첨부 2개, 해시, 묶음 안 버전({ver}) 모두 일치")
    return 0


if __name__ == "__main__":
    sys.exit(main())
