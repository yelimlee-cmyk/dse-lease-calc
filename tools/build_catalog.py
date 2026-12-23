"""툴즈 MD 품목 목록(md_items.json) -> 리스, 할인 화면 '툴즈 MD 품목' 표용 암호화 목록(catalog.enc.json).

사용:
    python tools/build_catalog.py                    # MD-Workspace의 최신 md_items.json으로 생성
    python tools/build_catalog.py --input 파일.json   # 다른 md_items.json으로 생성
    python tools/build_catalog.py --publish          # 생성 후 GitHub main에 커밋, 푸시 (품목이 바뀐 날만)

- 매일 09:05 md_items_sync.py가 끝나면 --publish와 같은 publish()를 불러 GitHub 페이지도 갱신한다(2026-12-23 사용자 요청).
  품목, 공급가, 정가가 GitHub에 올라가 있는 목록과 같으면 커밋하지 않는다. catalog.enc.json 한 파일만 커밋한다.
  main이 아니거나, 직접 만든 커밋이 아직 안 올라가 있거나, 받아오기가 안 되면 건너뛰고 이유를 남긴다.

- 품목 목록은 MD-Workspace/scripts/md_items_sync.py가 매일 09:05 만든다(작업 스케줄러 'MD-Dashboard-Items-Sync').
  범위: 툴즈 공급처 품목 중 스쿼드 MD, 사용 중, 단종 아님, 회계 분류 의료기기, 의료소모품, 커머스(기타상품), 미지정.
  공급가 = 공급처 품목 공급단가, 정가 = 품목 표준판매가 -> 단품 상품 옵션 정가 -> 옵션 판매가. 모두 VAT 포함.
- 형식은 md_items.json 그대로 {builtAt, source, cols, items: [[id, name, sup, type, cat, cost, price, src, note], ...]}.
  견적 계산기 아티팩트(구글 드라이브에서 같은 파일을 읽음)와 페이지 코드가 같다.
- 비밀번호는 저장소 루트의 .catalog-password(본인, git 제외)와 .catalog-viewers(열람자, git 제외)에서 읽는다.
  .catalog-viewers 형식: 한 줄에 '이름<탭>비밀번호'. 사람을 빼거나 비밀번호를 바꾸려면 파일을 고치고 다시 실행.
- 목록은 임의의 데이터 키 하나로 암호화하고, 그 키를 비밀번호마다 따로 잠가 둔다(payload v2).
  공개 파일에는 이름을 남기지 않는다.
"""
import argparse
import base64
import collections
import json
import os
import secrets
import subprocess
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MD_ITEMS = r'C:\Users\D.BLENT\MD-Workspace\20_analysis\20261223_MD_견적계산기\work\md_items.json'
PBKDF2_ITER = 310000


def _kek(password, salt):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=PBKDF2_ITER).derive(password.encode())


def encrypt(payload, passwords):
    """데이터 키 하나로 목록을 암호화하고, 데이터 키를 비밀번호마다 AES-GCM으로 잠근다."""
    b64 = lambda b: base64.b64encode(b).decode()
    dk, iv, salt = secrets.token_bytes(32), secrets.token_bytes(12), secrets.token_bytes(16)
    ct = AESGCM(dk).encrypt(iv, json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode(), None)
    keys = []
    for pw in passwords:
        kiv = secrets.token_bytes(12)
        keys.append({'iv': b64(kiv), 'wk': b64(AESGCM(_kek(pw, salt)).encrypt(kiv, dk, None))})
    secrets.SystemRandom().shuffle(keys)   # 순서로 누구 것인지 드러나지 않게
    return {'v': 2, 'kdf': 'PBKDF2-SHA256', 'iter': PBKDF2_ITER, 'salt': b64(salt), 'keys': keys,
            'iv': b64(iv), 'ct': b64(ct)}


def decrypt(enc, password):
    """encrypt()로 만든 파일을 비밀번호 하나로 연다. 맞는 키가 없으면 ValueError."""
    d64 = base64.b64decode
    kek = AESGCM(_kek(password, d64(enc['salt'])))
    for k in enc.get('keys', []):
        try:
            dk = kek.decrypt(d64(k['iv']), d64(k['wk']), None)
        except InvalidTag:
            continue
        return json.loads(AESGCM(dk).decrypt(d64(enc['iv']), d64(enc['ct']), None))
    raise ValueError('비밀번호로 열리지 않음')


def read_passwords():
    pw_path = os.path.join(ROOT, '.catalog-password')
    if not os.path.exists(pw_path):
        sys.exit('.catalog-password 파일이 없습니다 (저장소 루트에 비밀번호 한 줄)')
    owner = open(pw_path, encoding='utf-8').read().strip()
    viewers = []
    vpath = os.path.join(ROOT, '.catalog-viewers')
    if os.path.exists(vpath):
        for line in open(vpath, encoding='utf-8'):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            name, _, pw = line.partition('\t')
            if not pw.strip():
                sys.exit(f'.catalog-viewers 형식 오류: {line!r} (이름<탭>비밀번호)')
            viewers.append((name.strip(), pw.strip()))
    pws = [owner] + [pw for _, pw in viewers]
    if len(set(pws)) != len(pws):
        sys.exit('비밀번호가 겹칩니다 - 사람마다 다르게 정해 주세요')
    return pws, [n for n, _ in viewers]


def load_items(path):
    data = json.load(open(path, encoding='utf-8'))
    cols, items = data.get('cols'), data.get('items')
    if not isinstance(cols, list) or not isinstance(items, list) or len(items) < 100:
        raise ValueError(f'md_items.json 형식이 맞지 않거나 품목이 너무 적습니다 ({path})')
    return data


def build(data, out, passwords):
    """암호화해서 쓰고, 다시 열어서 원본과 같은지 확인한다."""
    enc = encrypt(data, passwords)
    if decrypt(enc, passwords[0]) != data:
        raise RuntimeError('암호화 확인 실패')
    with open(out, 'w', encoding='utf-8') as f:
        json.dump(enc, f)


def _git(*args):
    r = subprocess.run(['git', '-C', ROOT, *args], capture_output=True, text=True, encoding='utf-8', errors='replace',
                       env={**os.environ, 'GIT_TERMINAL_PROMPT': '0', 'GCM_INTERACTIVE': 'never'},
                       creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0), timeout=180)
    if r.returncode:
        raise RuntimeError(f'git {args[0]} 실패: {(r.stderr or r.stdout).strip()[:300]}')
    return r.stdout.strip()


def _diff(old, new):
    """id 기준 추가, 삭제, 공급가 또는 정가 변경 수."""
    def m(d):
        ix = {c: i for i, c in enumerate(d['cols'])}
        return {r[ix['id']]: (r[ix['cost']], r[ix['price']]) for r in d['items']}
    a, b = m(old), m(new)
    return (len(b.keys() - a.keys()), len(a.keys() - b.keys()),
            sum(1 for k in a.keys() & b.keys() if a[k] != b[k]))


def publish(src=MD_ITEMS, remote='origin', branch='main'):
    """md_items.json이 GitHub의 목록과 다르면 catalog.enc.json을 다시 만들어 커밋, 푸시한다. 결과 한 줄을 돌려준다."""
    rel = 'catalog.enc.json'
    data = load_items(src)
    passwords, _ = read_passwords()
    if _git('rev-parse', '--abbrev-ref', 'HEAD') != branch:
        raise RuntimeError(f'{branch} 브랜치가 아니라서 건너뜀')
    _git('fetch', '-q', remote, branch)
    up = f'{remote}/{branch}'
    ahead = _git('diff', '--name-only', f'{up}...HEAD').split()
    if any(f != rel for f in ahead):
        raise RuntimeError('직접 만든 커밋이 아직 안 올라가 있어서 건너뜀: ' + ', '.join(ahead[:5]))
    if _git('rev-list', '--count', f'HEAD..{up}') != '0':
        _git('merge', '-q', '--ff-only', up)
    try:
        old = decrypt(json.loads(_git('show', f'HEAD:{rel}')), passwords[0])
    except Exception:  # noqa: BLE001  (처음이거나 비밀번호가 바뀐 경우)
        old = None
    n = len(data['items'])
    same = lambda a, b: sorted(map(json.dumps, a)) == sorted(map(json.dumps, b))   # 줄 순서만 다른 것은 같은 목록
    if old is not None and old.get('cols') == data['cols'] and same(old.get('items') or [], data['items']):
        if ahead:
            _git('push', '-q', remote, f'HEAD:{branch}')
            return f'변경 없음, 남아 있던 커밋만 올림 ({n:,}개)'
        return f'변경 없음 ({n:,}개, {str(old.get("builtAt", ""))[:16].replace("T", " ")} 목록 그대로)'
    added, removed, changed = _diff(old, data) if old else (n, 0, 0)
    build(data, os.path.join(ROOT, rel), passwords)
    when = (data.get('builtAt') or '')[:16].replace('T', ' ')
    note = f'추가 {added}, 삭제 {removed}, 가격 변경 {changed}'
    _git('add', rel)
    _git('commit', '-q', '-m', f'chore: 툴즈 MD 품목 목록 자동 갱신 ({n:,}개, {when} 기준)', '-m', note, '--', rel)
    _git('push', '-q', remote, f'HEAD:{branch}')
    return f'올림 {_git("rev-parse", "--short", "HEAD")} ({n:,}개, {note})'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--input', default=MD_ITEMS, help='md_items.json 경로 (기본: MD-Workspace 견적계산기 work 폴더)')
    ap.add_argument('--out', default=os.path.join(ROOT, 'catalog.enc.json'))
    ap.add_argument('--publish', action='store_true', help='GitHub main에 커밋, 푸시 (목록이 바뀐 경우만)')
    args = ap.parse_args()

    if args.publish:
        try:
            print(publish(args.input))
        except Exception as e:  # noqa: BLE001
            sys.exit(f'GitHub 갱신 실패: {e}')
        return
    passwords, viewer_names = read_passwords()
    try:
        data = load_items(args.input)
    except ValueError as e:
        sys.exit(str(e))
    build(data, args.out, passwords)
    cols, items = data['cols'], data['items']
    ix = {c: i for i, c in enumerate(cols)}
    srcs = collections.Counter(r[ix['src']] or '없음' for r in items)
    print(f'{len(items)}개 품목 ({data.get("builtAt")} 툴즈 기준) -> {args.out} (열람: 본인'
          + ''.join(f', {n}' for n in viewer_names) + ')')
    print('공급가 있음', sum(1 for r in items if (r[ix['cost']] or 0) > 0), '/ 정가 출처:', ', '.join(f'{k} {v}' for k, v in srcs.most_common()))


if __name__ == '__main__':
    main()
