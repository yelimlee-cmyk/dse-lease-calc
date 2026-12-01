"""마진 대시보드 품목(Redash #7233) + 툴즈 현재 판매가·공급가 → '품목 선택' 탭용 암호화 목록(catalog.enc.json) 생성.

사용:
    python tools/build_catalog.py                                     # Redash에서 #7233·툴즈 품목을 받아 생성
    python tools/build_catalog.py --input r.json --tools-input t.json # 미리 받아 둔 결과로 생성
      (r.json = #7233 결과 {columns, rows}, t.json = tools_items.sql 결과 rows 배열)

- 품목 목록(어떤 품목을 보여 줄지)과 판매수량·최근 주문일은 #7233(MD 스쿼드 매출 내역)에서 온다.
- 판매가·공급가는 툴즈의 현재 값이다(tools_items.sql: 공급처 품목 공급단가 + 마켓 상품 옵션가, 모두 VAT 포함).
  · 공급가 = 공급처 품목 공급단가
  · 판매가 = 그 품목 하나로 된 상품 옵션가(세트 옵션은 1개 값). 판매중 → 상담형(비활성) → 판매 종료 상품 →
    품목 표준판매가 → '[프로모션]' 등 옵션이 하나뿐일 때 그 옵션가 순으로 고른다.
  · 툴즈에 단품 판매가가 없는 품목(상품 미연결·패키지로만 판매)은 최근 주문가(VAT 포함)를 넣고 priceSrc로 표시한다.
- 비밀번호는 저장소 루트의 .catalog-password(본인, git 제외)와 .catalog-viewers(열람자, git 제외)에서 읽는다.
  .catalog-viewers 형식: 한 줄에 '이름<탭>비밀번호'. 사람을 빼거나 비밀번호를 바꾸려면 파일을 고치고 다시 실행.
- 목록은 임의의 데이터 키 하나로 암호화하고, 그 키를 비밀번호마다 따로 잠가 둔다(payload v2).
  공개 파일에는 이름을 남기지 않는다.
- 고객 정보(주문번호·한의원명·cid)는 담지 않고 품목 단위 단가·판매수량만 담는다.
"""
import argparse
import base64
import collections
import datetime
import hashlib
import json
import os
import re
import secrets
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_SQL = os.path.join(ROOT, 'tools', 'tools_items.sql')
QUERY_ID = 7233
PBKDF2_ITER = 310000
VAT = 1.1

# 마진 대시보드(/margin)와 같은 공급처 유형 구분 — 피부미용 > 총판 > 비총판
SKIN = {'클래시스', '웰코멧코리아', '디에스이아이엔씨', 'DSE', '메디케네시스', '파이주식회사', '파이',
        '큐어멕', '큐어맥', '메딕콘', '더마팜', '은성', '라메디텍', '휴메디컬', '에이메디'}
TOTAL = {'다이나믹솔루션', '동아참메드', '메가메디칼', '메디뷰랩', '메디코아', '바이오시그널랩', '삼성메디슨',
         '오스테오시스', '오스테오시', '옴니씨앤에스', '웰코멧코리아', '은성', '클래시스', '팀엘리시움', '프리시젼바이오', '피아크'}

# 계산기 카테고리 자동 분류 (품목명 키워드, 위에서부터 먼저 맞는 것)
CATEGORY_RULES = [
    ('소모품', r'니들|카트리지|겔|팁\)|앰플|ml\*|소모품|필터|패드|전극|시약|튜브|스트립'),
    ('CO2 레이저/엔디야그', r'CO2|엔디야그|야그|레이저'),
    ('인젝터', r'주입기|인젝터|NEOJECT'),
    ('안면 진단기', r'피부진단|피부 진단|안면|3D'),
    ('바디 관리기기', r'바디|체형|메타쉐이프|퀀텀핏|체외충격파|ESWT'),
]


def won(x):
    """VAT 제외 → 포함(×1.1), 10원 단위 반올림"""
    return int(round(x * VAT, -1))


def sup_type(sup):
    if sup in SKIN:
        return '피부미용'
    if sup in TOTAL:
        return '총판'
    return '비총판'


def category_of(name):
    for cat, pat in CATEGORY_RULES:
        if re.search(pat, name, re.I):
            return cat
    return '기타 관리기기'


def _redash():
    sys.path.insert(0, os.path.expanduser('~/.claude/skills/redash_master/scripts'))
    import redash_client
    return redash_client


def fetch_from_redash():
    rc = _redash()
    q = rc.redash_request('get_query', path_params={'id': QUERY_ID})
    r = rc.redash_request('get_query_results', path_params={'id': q['latest_query_data_id']})
    qr = r['query_result']
    return {'retrieved_at': qr.get('retrieved_at'),
            'columns': [c['name'] for c in qr['data']['columns']],
            'rows': qr['data']['rows']}


def fetch_tools_rows():
    """tools_items.sql(툴즈 MD 공급처 품목 × 연결된 마켓 상품 옵션)을 Redash에서 실행"""
    r = _redash().execute_sql(open(TOOLS_SQL, encoding='utf-8').read())
    d = r['query_result']['data'] if 'query_result' in r else r
    return d['rows']


# 프로모션·세션·사은품 옵션은 정상 판매가로 보지 않는다 (옵션이 그것뿐일 때만 씀)
PROMO_RE = re.compile(r'프로모션|런칭|행사|현장혜택|특별|공동구매|세션|린다|이벤트|할인|사은품')
END_RE = re.compile(r'~\s*(\d{1,2})/(\d{1,2})')
PRICE_SRCS = ['툴즈 판매가', '툴즈 판매가(상담형 옵션)', '툴즈 판매가(판매 종료 상품)', '툴즈 품목 표준판매가',
              '툴즈 프로모션 옵션가']


def _ended(today, *texts):
    """옵션명·상품명의 '~11/16' 같은 종료일이 오늘보다 앞이면 True"""
    for t in texts:
        for m in END_RE.finditer(t or ''):
            if (int(m.group(1)), int(m.group(2))) < today:
                return True
    return False


def tools_prices(rows, today):
    """툴즈 공급처 품목(master_item_id)별 현재 공급가·판매가 (VAT 포함) → {master_item_id: {...}}"""
    members = collections.defaultdict(dict)
    by_mid = collections.defaultdict(list)
    for r in rows:
        by_mid[r['master_item_id']].append(r)
        if r.get('variant_id'):
            members[r['variant_id']][r['master_item_id']] = r
    out = {}
    for mid, rs in by_mid.items():
        r0 = rs[0]
        cost = int(round(r0.get('sup_unit_price_amt') or 0))
        std = int(round(r0.get('standard_sale_price') or 0))
        cands = []   # (등급, -1개 가격)
        for r in rs:
            vid = r.get('variant_id')
            price = int(round(r.get('v_price') or 0))
            if not vid or price <= 0:
                continue
            label = re.sub(r'\s+', ' ', (r.get('opt_name') or r.get('product_name') or '').strip())
            pname = (r.get('product_name') or '').strip()
            if label.startswith('(사용안함)') or pname.startswith('(사용안함)') or _ended(today, label, pname):
                continue
            mem = members[vid]
            paid = [m for m in mem if (mem[m].get('sup_unit_price_amt') or 0) > 0]
            if paid not in ([mid], []) or len(mem) < int(r.get('items_in_variant') or 0):
                continue   # 다른 품목과 묶인 패키지 옵션
            q = int(r.get('group_quantity') or 1) or 1
            live = bool(r.get('p_enabled')) and not r.get('discontinued')
            tier = 4 if PROMO_RE.search(label) else 0 if (live and r.get('v_enabled')) else 1 if live else 2
            cands.append((tier, -int(round(price / q))))
        std_ok = std > 0 and (cost == 0 or std < cost * 6)
        if std_ok:
            cands.append((3, -std))
        price, src, note = 0, '', ''
        if cands:
            tier, neg = min(cands)   # 등급이 같으면 높은 가격 (상담형 옵션은 정가가 가장 높은 값)
            price, src = -neg, PRICE_SRCS[tier]
        if price and cost and price > cost * 6:
            if std_ok and std != price:
                note = f'툴즈 옵션가 {price:,}원이 공급가의 6배를 넘어 품목 표준판매가를 썼습니다'
                price, src = std, PRICE_SRCS[3]
            else:
                note = '판매가가 공급가의 6배를 넘습니다 — 확인 필요'
        if price and cost and price < cost:
            note = '툴즈 판매가가 공급가보다 낮습니다 — 툴즈 단위·가격 확인 필요'
        out[mid] = {'cost': cost, 'price': price, 'src': src, 'note': note}
    return out


def build_items(rows, tprices):
    rows = [r for r in rows if (r.get('수량') or 0) > 0 and (r.get('매출금액') or 0) > 0]
    groups = collections.defaultdict(list)
    for r in rows:
        groups[(r.get('공급업체') or '(미지정)', r.get('품목명') or '')].append(r)

    items, used_ids = [], set()
    for (sup, name), rs in groups.items():
        if not name:
            continue
        last_date = max(r['주문일'] for r in rs)
        last = [r for r in rs if r['주문일'] == last_date]
        last_qty = sum(r['수량'] for r in last)
        all_qty = sum(r['수량'] for r in rs)
        code = (last[-1].get('품목번호') or '').strip()
        iid = 'mg_' + (code or hashlib.md5(f'{sup}|{name}'.encode()).hexdigest()[:10])
        while iid in used_ids:
            iid += '_'
        used_ids.add(iid)
        tp = tprices.get(code)
        last_price = won(sum(r['매출금액'] for r in last) / last_qty)
        if tp and tp['price'] > 0:
            price, price_src = tp['price'], tp['src']
        else:
            price, price_src = last_price, '최근 주문가'   # 툴즈에 단품 판매가가 없음
        if tp:
            cost, cost_src = tp['cost'], '툴즈 공급가'
        else:
            cost, cost_src = won(sum(r['공급가'] or 0 for r in last) / last_qty), '최근 주문 공급가'
        items.append({
            'id': iid,
            'name': name,
            'sup': sup,
            'type': sup_type(sup),
            'cat': category_of(name),
            'price': price,
            'cost': cost,
            'priceSrc': price_src,
            'costSrc': cost_src,
            'note': (tp['note'] if tp else '툴즈 품목에 없습니다(삭제·다른 스쿼드)')
                    or ('툴즈에 이 품목 단품 판매가가 없습니다(상품 미연결·패키지로만 판매)' if price_src == '최근 주문가' else ''),
            'qty': int(all_qty),
            'orders': len({r.get('주문번호') for r in rs}),
            'last': str(last_date)[:10],
            '_sales': sum(r['매출금액'] for r in rs),
        })
    items.sort(key=lambda it: -it['_sales'])   # 매출 큰 순 (화면 기본 정렬)
    for it in items:
        del it['_sales']
    return items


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
        sys.exit('비밀번호가 겹칩니다 — 사람마다 다르게 정해 주세요')
    return pws, [n for n, _ in viewers]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--input', help='#7233 결과 JSON (columns/rows). 없으면 Redash에서 받음')
    ap.add_argument('--tools-input', help='tools_items.sql 결과 rows JSON. 없으면 Redash에서 실행')
    ap.add_argument('--out', default=os.path.join(ROOT, 'catalog.enc.json'))
    ap.add_argument('--dump', help='검토용 평문 목록 JSON 경로 (공급가가 들어 있으니 저장소 밖에 둘 것)')
    args = ap.parse_args()

    passwords, viewer_names = read_passwords()

    data = json.load(open(args.input, encoding='utf-8')) if args.input else fetch_from_redash()
    trows = json.load(open(args.tools_input, encoding='utf-8')) if args.tools_input else fetch_tools_rows()
    now = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=9)))
    items = build_items(data['rows'], tools_prices(trows, (now.month, now.day)))
    payload = {
        'v': 1,
        'source': f'툴즈 공급처 품목·마켓 상품 옵션(판매가·공급가) + Redash #{QUERY_ID} MD 스쿼드 매출 내역(품목·판매수량)',
        'retrieved_at': data.get('retrieved_at'),
        'prices_at': now.isoformat(timespec='seconds'),
        'built_at': now.isoformat(timespec='seconds'),
        'items': items,
    }
    if args.dump:
        json.dump(payload, open(args.dump, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
    json.dump(encrypt(payload, passwords), open(args.out, 'w', encoding='utf-8'))
    srcs = collections.Counter(it['priceSrc'] for it in items)
    print(f'{len(items)}개 품목 → {args.out} (열람: 본인' + ''.join(f', {n}' for n in viewer_names) + ')')
    print('판매가 출처:', ', '.join(f'{k} {v}' for k, v in srcs.most_common()))


if __name__ == '__main__':
    main()
