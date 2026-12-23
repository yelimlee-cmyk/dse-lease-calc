"""툴즈 MD 품목 목록(md_items.json) -> 리스, 할인 화면 '툴즈 MD 품목' 표용 암호화 목록(catalog.enc.json).

사용:
    python tools/build_catalog.py                    # MD-Workspace의 최신 md_items.json으로 생성
    python tools/build_catalog.py --input 파일.json   # 다른 md_items.json으로 생성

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
import sys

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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--input', default=MD_ITEMS, help='md_items.json 경로 (기본: MD-Workspace 견적계산기 work 폴더)')
    ap.add_argument('--out', default=os.path.join(ROOT, 'catalog.enc.json'))
    args = ap.parse_args()

    passwords, viewer_names = read_passwords()
    data = json.load(open(args.input, encoding='utf-8'))
    cols, items = data.get('cols'), data.get('items')
    if not isinstance(cols, list) or not isinstance(items, list) or len(items) < 100:
        sys.exit(f'md_items.json 형식이 맞지 않거나 품목이 너무 적습니다 ({args.input})')
    json.dump(encrypt(data, passwords), open(args.out, 'w', encoding='utf-8'))
    ix = {c: i for i, c in enumerate(cols)}
    srcs = collections.Counter(r[ix['src']] or '없음' for r in items)
    print(f'{len(items)}개 품목 ({data.get("builtAt")} 툴즈 기준) -> {args.out} (열람: 본인'
          + ''.join(f', {n}' for n in viewer_names) + ')')
    print('공급가 있음', sum(1 for r in items if (r[ix['cost']] or 0) > 0), '/ 정가 출처:', ', '.join(f'{k} {v}' for k, v in srcs.most_common()))


if __name__ == '__main__':
    main()
