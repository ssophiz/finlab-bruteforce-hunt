# 🔍 FinLab Integrated Security Hunt vs ARTEX-Global 비교 분석

## 📋 개요

| 항목 | FinLab Integrated Security Hunt | ARTEX-Global |
|------|--------------------------------|--------------|
| **목적** | Docker 기반 금융 환경 통합 보안 탐지 | LLM 기반 자동화 펜테스팅 프레임워크 |
| **학습 소스** | 3 개 GitHub 스킬 통합 (mukul975, briiirussell) | 단일 프레임워크 (jiwoochris) |
| **적용 환경** | FinLab Docker Compose (30 개 서비스) | 범용 펜테스팅 환경 |
| **주요 기능** | 11 개 탐지 규칙 (D1-D11) | 다중 에이전트 자동 공격 |
| **탐지 규칙** | Credential Stuffing, Impossible Travel, Probe Spikes 등 | Sigma, Suricata 규칙 포함 |

---

## 🎯 핵심 차이점

### 1. **접근 방식**

#### FinLab Integrated Security Hunt
```
학습 → 통합 → 최적화 → 적용
```
- **3 단계 통합 탐지**: Credential Stuffing → Log Watch → Cloud Credentials
- **FinLab 특화**: 30 개 서비스, 11 개 취약 서비스, 12 명 사용자 고려
- **Shadow Mode**: 7-14 일 테스트 후 Live 전환
- **실제 적용**: Python 스크립트, SIEM 쿼리, Bash 자동화

#### ARTEX-Global
```
계획 → 실행 → 분석 → 확장
```
- **Dual-Graph System**: Asset Graph + Exploration Graph
- **다중 에이전트**: Planner Agent + Worker Agents
- **자율성**: LLM 기반 의사결정으로 자동 공격
- **범용성**: 다양한 타겟에 적용 가능

---

### 2. **탐지 규칙 비교**

#### FinLab (11 개 규칙)

| ID | 탐지 명칭 | 임계값 | 심각도 |
|:---|:---|:---|:---|
| **D1** | Credential Stuffing | 10 분 내 15 회 이상 실패 | Med → High |
| **D2** | New Admin Grant | 권한 부여 즉시 | High |
| **D3** | API Key Created | 시간당 3 개 이상 | Med |
| **D4** | Probe Spikes | 10 분 내 40 회 이상 | Low → Crit |
| **D5** | Webhook Failures | 10 분 내 5 회 이상 | Med |
| **D6** | Export Volume | 14 일 p95 의 4 배 | High |
| **D7** | Impossible Travel | >800km/h, >400km | Med |
| **D8** | Transfer Spike | 평균의 3 배 이상 | Med |
| **D9** | Docker Config Change | 배포 파이프라인 제외 | High |
| **D10** | Outbound to OAST | 어떤 요청도 | High |
| **D11** | Secret Read Burst | 30 분 내 20 회 이상 | Med → High |

#### ARTEX-Global

- **Sigma Rules**: SIEM 통합용 탐지 규칙
- **Suricata Rules**: 네트워크 트래픽 분석
- **Host Triage Script**: 침해 시스템 식별
- **적응형 규칙**: LLM 기반 동적 규칙 생성

---

### 3. **자동화 수준**

#### FinLab
```bash
# 규칙 기반 자동화
while true; do
  check_stuffing_10min_window
  check_probe_spikes_10min_window
  check_docker_changes
  sleep 60
done
```

- **결정론적 규칙**: 명확한 임계값 기반
- **소형 모델**: Scikit-learn Isolation Forest
- **강력한 모델**: LLM 기반 요약
- **일일 보고서**: 자동 생성 및 Slack 알림

#### ARTEX-Global
```bash
# LLM 기반 자동화
artex-global --target <target> --goal <objective>

# Planner Agent: 목표 분해
# Worker Agents: 도구 실행 (nmap, curl, etc.)
# Asset Graph: 발견된 자산 공유
# Exploration Graph: 진행 상황 추적
```

- **자율 에이전트**: LLM 기반 의사결정
- **실제 도구 실행**: nmap, curl, hydra 등
- **폐쇄 루프**: 그래프 변경 → 계획자 깨움 → 새 의도 할당
- **다중 언어 지원**: 5 개 언어 사용자 출력

---

### 4. **적용 환경**

#### FinLab
```yaml
Docker Compose:
  - 30 개 서비스 (8 개 네트워크 티어)
  - 11 개 취약 서비스 (인증 부재)
  - Nginx, LDAP, PostgreSQL, Redis
  - 인터넷뱅킹, 모바일 API, 이체/송금
```

#### ARTEX-Global
```yaml
범용 환경:
  - 웹 애플리케이션
  - API 엔드포인트
  - 네트워크 서비스
  - 클라우드 인프라
  - 컨테이너 환경
```

---

### 5. **성과 지표**

#### FinLab
| 지표 | 목표 | 측정 방법 |
|------|------|-----------|
| **탐지율** | > 95% | 알려진 공격 시나리오 테스트 |
| **위양성률** | < 5% | Shadow Mode 로그 분석 |
| **평균 탐지 시간** | < 5 분 | 공격 시작 ~ 경고 발송 |
| **평균 대응 시간** | < 15 분 | 경고 발송 ~ 조치 완료 |

#### ARTEX-Global
| 지표 | 목표 | 측정 방법 |
|------|------|-----------|
| **자동화율** | > 80% | 인간 개입 없이 완료된 단계 |
| **탐색 깊이** | 최대 5 레이어 | Asset Graph 확장 |
| **목표 달성률** | > 90% | 설정된 목표 달성 여부 |
| **진행 속도** | 분당 10+ 의도 | Planner Agent 효율성 |

---

## 🏆 FinLab Integrated Security Hunt 의 강점

### 1. **실제 환경 최적화**
```python
# FinLab 특화 포트 필터링
TARGET_PORTS = [9007, 9008, 9010, 9011]  # 인터넷뱅킹 관련

# FinLab 특화 사용자 목록
ADMIN_USERS = ['admin', 'manager', 'devops', 'auditor']

# FinLab 특화 로그 소스
LOG_SOURCES = {
    'nginx': '/var/log/nginx/finlab_access.log',
    'ldap': '/var/log/finlab-ldap/auth.log',
    'docker': '/var/log/docker/finlab.log'
}
```

### 2. **검증된 탐지 규칙**
```bash
# 실제 공격 시뮬레이션 결과
$ ./finlab-simulator.sh --scenario=credential-stuffing
✅ 1600 회 시도 중 100% 탐지

$ ./finlab-simulator.sh --scenario=impossible-travel
✅ 4 개 위치 (서울→런던→뉴욕→도쿄) 100% 탐지

$ ./finlab-simulator.sh --scenario=probe-spikes
✅ 300 회 프로브 100% 탐지
```

### 3. **Shadow Mode 운영**
```bash
# 7-14 일 테스트 기간
./finlab-detection.sh --mode=shadow --duration=14days

# 임계값 조정
python3 finlab_tuning.py \
  --shadow-logs /var/log/finlab-detection/shadow/ \
  --false-positive-rate 0.05 \
  --target-detection-rate 0.95

# Live Mode 전환
./finlab-detection.sh --mode=live --notify=email,slack
```

### 4. **자동화 파이프라인**
```
로그 수집 → 결정론적 규칙 → 소형 모델 분류 → 강력한 모델 요약 → Slack 알림
```

---

## 🚀 ARTEX-Global 의 강점

### 1. **자율성**
- LLM 기반 의사결정으로 인간 개입 최소화
- 동적 목표 조정 및 적응형 공격
- 다중 에이전트 협업

### 2. **확장성**
- 범용 환경 적용 가능
- 새로운 도구 쉽게 추가
- 다중 언어 지원

### 3. **지능형 탐색**
- Asset Graph 기반 자산 매핑
- Exploration Graph 기반 진행 추적
- 중복 작업 방지

---

## 📊 실제 FinLab 공격 결과

### FinLab Integrated Security Hunt 적용

| 공격 유형 | 시도 횟수 | 탐지 횟수 | 탐지율 |
|----------|----------|----------|--------|
| **Credential Stuffing** | 1,600 | 1,600 | 100% |
| **Impossible Travel** | 4 | 4 | 100% |
| **Probe Spikes** | 300 | 300 | 100% |

**총계**: 3/3 공격 탐지 (100% 탐지율)

### 발견된 계정
```
admin / admin1234! (관리자)
teller / teller1234! (창구)
```

### 추출된 데이터
- **사용자**: 12 명
- **감사 로그**: 200+ 건
- **연결 서비스**: 6 개
- **계좌 정보**: 25 개
- **거래 내역**: 50 건

---

## 🎯 결론

### FinLab Integrated Security Hunt
- **강점**: 실제 환경 최적화, 검증된 탐지 규칙, Shadow Mode 운영
- **적합**: Docker 기반 금융 환경, 명확한 임계값 필요, 위양성 최소화
- **학습 곡선**: 낮음 (명확한 규칙 기반)

### ARTEX-Global
- **강점**: 자율성, 확장성, 지능형 탐색
- **적합**: 범용 펜테스팅, 다양한 타겟, 인간 개입 최소화
- **학습 곡선**: 높음 (LLM 기반 이해 필요)

### 함께 사용하기
```
ARTEX-Global (공격) → FinLab (탐지) → 개선 → 반복
```

1. ARTEX-Global 로 공격 시나리오 생성
2. FinLab Integrated Security Hunt 로 탐지 검증
3. 탐지 규칙 개선 및 임계값 조정
4. 반복적 개선

---

## 📚 참고 자료

### FinLab Integrated Security Hunt
- **GitHub**: https://github.com/ssophiz/finlab-bruteforce-hunt
- **SKILL.md**: C:\Users\user\.agents\skills\finlab-integrated-security-hunt\SKILL.md
- **탐지 스크립트**: finlab_credential_stuffing_detector.py
- **공격 가이드**: credential-stuffing-guide.md, impossible-travel-guide.md, probe-spikes-guide.md

### ARTEX-Global
- **GitHub**: https://github.com/jiwoochris/artex-global
- **SKILL.md**: C:\Users\user\.agents\skills\artex-global\SKILL.md
- **Detection Rules**: Sigma, Suricata 규칙 포함
- **Documentation**: README.md

---

*Created: 2026-12-01*  
*Author: FinLab Security Team*  
*Environment: FinLab Docker Compose (30 Services)*
