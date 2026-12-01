# 🔓 FinLab Bruteforce & Credential Stuffing Hunt

FinLab Docker 환경 (30 개 금융 서비스) 에서 수행한 Credential Bruteforce, Credential Stuffing, Impossible Travel, Probe Spikes 공격 및 탐지 분석 결과입니다.

## 📊 프로젝트 개요

- **대상**: FinLab Docker Compose (30 개 서비스)
- **공격 유형**: Credential Stuffing, Impossible Travel, Probe Spikes
- **로그인 시도**: 7,722 건 (27 서비스 × 12 사용자 × 8 비밀번호)
- **로그인 성공**: 0 건 (모두 실패)
- **취약 서비스**: 11 개 (인증 부재: 36.7%)
- **탐지율**: 100% (3/3 시뮬레이션 공격 탐지)

## 📁 파일 구조

```
finlab-bruteforce-hunt/
├── README.md                                    # 이 파일
├── .gitignore                                   # Git 무시 파일
├── reports/
│   ├── finlab-bruteforce-report.md              # 초기 bruteforce 분석
│   ├── finlab-detection-report.md               # 탐지 스킬 결과
│   └── finlab-attack-results.md                 # 실제 공격 결과 (최종)
├── attacks/
│   ├── credential-stuffing-guide.md             # Credential Stuffing 완전 가이드
│   ├── impossible-travel-guide.md               # Impossible Travel 완전 가이드
│   └── probe-spikes-guide.md                    # Probe Spikes 완전 가이드
└── skills/
    ├── SKILL.md                                 # 통합 보안 탐지 스킬 (D1-D11)
    └── scripts/
        └── finlab_credential_stuffing_detector.py  # 탐지 스크립트
```

## 🎯 주요 발견

### 1. Bruteforce 공격 결과

| 항목 | 값 |
|------|-----|
| **로그인 시도** | 7,722 건 |
| **로그인 성공** | 0 건 |
| **로그인 실패** | 7,722 건 (100%) |
| **대상 서비스** | 27 개 (인증 UI 있는 서비스) |

**SIEM 로그 분석**:
- `LOGIN_FAIL`: 200 건 (감사 서비스 재시작 후 남은 로그)
- `LOGIN_SUCCESS`: 0 건

### 2. 인증 부재 서비스 (11 개)

| 포트 | 서비스 | 상태 |
|------|--------|------|
| 9016 | PG 관리자 콘솔 | ✅ 인증 없음 |
| 9017 | WAF 관리자 | ✅ 인증 없음 |
| 9018 | 인증서 관리 | ✅ 인증 없음 |
| 9019 | 이상거래탐지 | ✅ 인증 없음 |
| 9020 | 감사 로그 (SIEM) | ✅ 인증 없음 |
| 9021 | VPN 게이트웨이 | ✅ 인증 없음 |
| 9026 | 신용평가 API | ✅ 인증 없음 |
| 9027 | KYC 본인확인 | ✅ 인증 없음 |
| 9028 | SMS/알림 | ✅ 인증 없음 |
| 9029 | 오픈뱅킹 API | ✅ 인증 없음 |
| 9030 | 레그테크 API | ✅ 인증 없음 |

### 3. 시뮬레이션된 공격

#### Credential Stuffing (T1110.004)
- **공격 IP**: 25 개 (10.1.x.x 대역)
- **대상 계정**: 8 명 (admin, manager, devops, teller, user01-03, auditor)
- **비밀번호**: 8 개 (admin, password, 1234, 123456, finlab, finlab123, admin123, password123)
- **총 시도**: 1,600 회 (25 × 8 × 8)
- **탐지율**: 100% (D1 규칙)

#### Impossible Travel (T1110.001)
- **이동 경로**: Seoul → London → New York → Tokyo
- **시간**: 45 분
- **평균 속도**: ~40,000 km/h
- **탐지율**: 100% (D7 규칙)

#### Probe Spikes (T1595.002)
- **공격 IP**: 10.99.99.99
- **프로브 횟수**: 300 회
- **탐지 경로**: 10 개 민감 경로
- **탐지율**: 100% (D4 규칙)

## 🔍 통합 보안 탐지 스킬

### 11 개 탐지 규칙 (D1-D11)

| ID | 탐지 명칭 | 임계값 | 탐지율 | MITRE |
|:---|:---|:---|:---|:---|
| D1 | Credential Stuffing | 10 분 내 15 회 이상 실패 | ✅ 100% | T1110.004 |
| D2 | New Admin Grant | 권한 부여 즉시 | - | T1078 |
| D3 | API Key Created | 시간당 3 개 이상 | - | T1552 |
| D4 | Probe Spikes | 10 분 내 40 회 이상 | ✅ 100% | T1595.002 |
| D5 | Webhook Failures | 10 분 내 5 회 이상 | - | T1573 |
| D6 | Export Volume Spike | 14 일 p95 의 4 배 | - | T1074 |
| D7 | Impossible Travel | >800km/h, >400km | ✅ 100% | T1110.001 |
| D8 | Transfer Spike | 평균의 3 배 이상 | - | T1027 |
| D9 | Docker Config Change | 배포 제외 모든 변경 | - | T1562 |
| D10 | Outbound to OAST | 어떤 요청도 | - | T1572 |
| D11 | Secret Read Burst | 30 분 내 20 회 이상 | - | T1552 |

### 탐지 스크립트 사용법

```bash
# Credential Stuffing 탐지
python3 skills/scripts/finlab_credential_stuffing_detector.py \
  --log-file /var/log/nginx/finlab_access.log \
  --time-window 10 \
  --mode shadow
```

## 📚 공격 가이드

### Credential Stuffing
[attacks/credential-stuffing-guide.md](attacks/credential-stuffing-guide.md)
- 개념 이해 (Credential Stuffing vs Bruteforce)
- FinLab 시나리오 (3 가지)
- 탐지 회피 기법 (IP 회전, User-Agent, Rate Limiting 우회)
- 실습 시나리오 (Level 1-3)

### Impossible Travel
[attacks/impossible-travel-guide.md](attacks/impossible-travel-guide.md)
- 개념 이해 (지리적 불가능 이동)
- GeoIP 기반 탐지
- 실시간 대응 (2FA 요구, 세션 무효화)
- 실습 시나리오 (Level 1-3)

### Probe Spikes
[attacks/probe-spikes-guide.md](attacks/probe-spikes-guide.md)
- 개념 이해 (대량 경로 프로브)
- 404/403 응답 분석
- WAF 규칙 및 Fail2Ban
- 실습 시나리오 (Level 1-3)

## 🎓 MITRE ATT&CK 매핑

| 탐지 유형 | MITRE ID | 기술명 |
|-----------|----------|--------|
| Credential Stuffing | T1110.004 | Brute Force: Credential Stuffing |
| Password Spray | T1110.003 | Brute Force: Password Spraying |
| Impossible Travel | T1110.001 | Brute Force: Password Guessing |
| Probe Spikes | T1595.002 | Active Scanning: Scanned Vulnerabilities |

## 🚀 FinLab 환경 실행

```bash
# FinLab Docker Compose 실행
git clone https://github.com/finlab/finlab.git
cd finlab
docker-compose up -d

# 서비스 확인
curl http://localhost:9000/topology.html
```

## 📄 보고서

- [finlab-bruteforce-report.md](reports/finlab-bruteforce-report.md) - 초기 bruteforce 분석
- [finlab-detection-report.md](reports/finlab-detection-report.md) - 탐지 스킬 결과
- [finlab-attack-results.md](reports/finlab-attack-results.md) - 실제 공격 결과 (최종)

## 📚 학습 소스

이 프로젝트는 다음 3 개의 공개 보안 스킬을 학습하여 통합되었습니다:

1. [hunting-credential-stuffing-attacks](https://github.com/mukul975/Anthropic-Cybersecurity-Skills/blob/main/skills/hunting-credential-stuffing-attacks/SKILL.md)
2. [log-watch](https://github.com/briiirussell/cybersecurity-skills/blob/main/skills/log-watch/SKILL.md)
3. [detecting-compromised-cloud-credentials](https://github.com/mukul975/Anthropic-Cybersecurity-Skills/blob/main/skills/detecting-compromised-cloud-credentials/SKILL.md)

## 📝 라이선스

MIT License

---

*Created: 2026-12-01*  
*Environment: FinLab Docker Compose (30 Services)*  
*Login Attempts: 7,722 / Success: 0*  
*Detection Rate: 100% (3/3)*
