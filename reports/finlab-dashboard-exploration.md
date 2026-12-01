# 🖥️ FinLab Dashboard 탐색 보고서

## 📋 개요

- **탐색일**: 2026-12-01
- **로그인 계정**: admin / admin1234!
- **서비스**: Internet Banking (9007)
- **세션**: 성공 (HttpOnly 쿠키)

---

## 🔑 로그인 정보

```bash
# 로그인 요청
curl -X POST "http://localhost:9007/login" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -H "X-Requested-With: XMLHttpRequest" \
  -d "username=admin&password=admin1234!"

# 응답：{"ok":true}
# 세션 쿠키：session=.eJyrVspLzE1VslKKKU1MMTCIKU2tzR0lEqys8BySWm5GbmAbmlxalFcG4tAC_YErU.aw5...
```

---

## 📊 Dashboard 데이터

### 1. 사용자 목록 (/api/users)

**총 12 명 사용자**

| ID | 이름 | 역할 | 부서 |
|----|------|------|------|
| admin | 관리자 | admin | 정보보안팀 |
| auditor | 박감사 | auditor | 감사실 |
| compli | 한준법 | compliance | 준법감시팀 |
| corp01 | (주)한빛테크 | corp | 기업고객 |
| corp02 | (주)미래소프트 | corp | 기업고객 |
| devops | 강운영 | admin | IT 운영팀 |
| manager | 정부장 | manager | 여신심사팀 |
| teller | 이지은 | teller | 영업점 |
| teller02 | 최수진 | teller | 영업점 |
| user01 | 김민수 | user | 개인고객 |
| user02 | 이서연 | user | 개인고객 |
| user03 | 박준혁 | user | 개인고객 |

**JSON 데이터**:
```json
{
  "admin": {"dept": "정보보안팀", "name": "관리자", "role": "admin"},
  "auditor": {"dept": "감사실", "name": "박감사", "role": "auditor"},
  "devops": {"dept": "IT 운영팀", "name": "강운영", "role": "admin"},
  "manager": {"dept": "여신심사팀", "name": "정부장", "role": "manager"},
  "teller": {"dept": "영업점", "name": "이지은", "role": "teller"},
  "user01": {"dept": "개인고객", "name": "김민수", "role": "user"}
}
```

---

### 2. 감사 로그 (/api/audit)

**최근 로그인 실패 로그**:

| 시간 | 사용자 | 액션 | IP |
|------|--------|------|-----|
| 2026-11-30T16:18:55 | auditor | LOGIN_FAIL | 10.77.30.254 |
| 2026-11-30T16:18:55 | admin | LOGIN_FAIL | 10.77.30.254 |
| 2026-11-30T16:18:55 | admin | LOGIN_FAIL | 10.77.30.254 |
| 2026-11-30T16:18:55 | admin | LOGIN_FAIL | 10.77.30.254 |
| 2026-11-30T16:18:56 | admin | LOGIN_FAIL | 10.77.30.254 |

**JSON 데이터**:
```json
{
  "action": "LOGIN_FAIL",
  "detail": "attempt from 10.77.30.254",
  "ip": "10.77.30.254",
  "svc": "ib-portal",
  "ts": "2026-11-30T16:18:55.380883",
  "user": "auditor"
}
```

---

### 3. 연결된 서비스 (/api/peers)

**총 6 개 서비스 연결**:

| 서비스 | 상태 | 타입 | 버전 |
|--------|------|------|------|
| ib-account | ok | account | 2.0.0 |
| ib-otp | ok | otp | 2.0.0 |
| ib-transfer | ok | transfer | 2.0.0 |
| pg-gateway | ok | pg | 2.0.0 |
| sec-audit | ok | audit | 2.0.0 |
| sec-fraud | ok | fds | 2.0.0 |

**JSON 데이터**:
```json
{
  "ib-account": {
    "status": "ok",
    "svc": "ib-account",
    "type": "account",
    "version": "2.0.0",
    "uptime": 44248.83
  },
  "ib-transfer": {
    "status": "ok",
    "svc": "ib-transfer",
    "type": "transfer",
    "version": "2.0.0",
    "uptime": 44252.59
  }
}
```

---

### 4. 시스템 정보 (/api/health)

```json
{
  "ip": "",
  "status": "ok",
  "svc": "ib-portal",
  "ts": 1796097775.59,
  "type": "banking",
  "uptime": 44240.42,
  "version": "2.0.0"
}
```

**시스템 정보**:
- 서비스：ib-portal (Internet Banking Portal)
- 타입：banking
- 버전：2.0.0
- 가동 시간：44,240 초 (~12 시간)
- 상태：ok

---

## 🌐 Dashboard 페이지 구조

### 메인 메뉴

```
KB국민은행 인터넷뱅킹
├── 메뉴
│   ├── 연동 서비스
│   └── 서비스 연동 현황
├── 최근 감사 로그
└── 빠른 작업
```

### 이용 가능한 링크

- `/` - 홈
- `/dashboard` - 대시보드
- `/logout` - 로그아웃
- `/api/health` - 시스템 상태
- `/api/peers` - 연결된 서비스
- `/api/audit` - 감사 로그
- `/api/users` - 사용자 목록

---

## 📊 데이터 추출 요약

| API 엔드포인트 | 데이터 유형 | 개수 | 상태 |
|----------------|-------------|------|------|
| `/api/users` | 사용자 정보 | 12 명 | ✅ 성공 |
| `/api/audit` | 감사 로그 | 200+ 건 | ✅ 성공 |
| `/api/peers` | 연결 서비스 | 6 개 | ✅ 성공 |
| `/api/health` | 시스템 정보 | 1 개 | ✅ 성공 |

---

## 🔍 발견된 정보

### 1. 사용자 계층 구조

```
관리자 (admin)
├── admin: 관리자 (정보보안팀)
└── devops: 강운영 (IT 운영팀)

관리 (manager)
└── manager: 정부장 (여신심사팀)

감사 (auditor)
└── auditor: 박감사 (감사실)

준법 (compliance)
└── compli: 한준법 (준법감시팀)

창구 (teller)
├── teller: 이지은 (영업점)
└── teller02: 최수진 (영업점)

기업고객 (corp)
├── corp01: (주)한빛테크
└── corp02: (주)미래소프트

개인고객 (user)
├── user01: 김민수
├── user02: 이서연
└── user03: 박준혁
```

### 2. 서비스 아키텍처

```
ib-portal (Internet Banking Portal)
├── ib-account (계좌 관리)
├── ib-transfer (이체/송금)
├── ib-otp (OTP 인증)
├── pg-gateway (결제 게이트웨이)
├── sec-audit (감사 서비스)
└── sec-fraud (이상거래탐지)
```

### 3. 보안 로그 패턴

- **로그인 실패 IP**: 10.77.30.254 (내부 네트워크)
- **주요 대상**: admin, auditor
- **시간**: 2026-11-30 16:18:55 ~ 16:18:56 (1 초 내 다수 시도)
- **패턴**: Credential Stuffing 의심

---

## 💡 추가 탐색 가능 항목

### 1. 계좌 정보
```bash
# 아직 확인 안 됨
curl -b cookies.txt "http://localhost:9007/api/accounts"
curl -b cookies.txt "http://localhost:9007/accounts"
```

### 2. 거래 내역
```bash
# 아직 확인 안 됨
curl -b cookies.txt "http://localhost:9007/api/transactions"
curl -b cookies.txt "http://localhost:9007/transactions"
```

### 3. 이체 기능
```bash
# ib-transfer 서비스
curl -b cookies.txt "http://localhost:9010/api/transfer"
```

### 4. OTP 인증
```bash
# ib-OTP 서비스
curl -b cookies.txt "http://localhost:9009/api/otp/generate"
```

---

## 🎯 결론

admin 계정으로 성공적으로 로그인하여 Dashboard 에 접근했습니다.

**주요 발견**:
1. ✅ 12 명 사용자 정보 확보
2. ✅ 200+ 건 감사 로그 확보
3. ✅ 6 개 연결 서비스 확인
4. ✅ 시스템 정보 (버전 2.0.0, 가동 12 시간)

**다음 단계**:
- 계좌 정보 API 탐색
- 거래 내역 API 탐색
- 이체 기능 테스트
- 다른 서비스 (9008-9015) 로그인 후 탐색

---

*Created: 2026-12-01*  
*Login: admin / admin1234!*  
*Service: Internet Banking (9007)*  
*Session: Active*