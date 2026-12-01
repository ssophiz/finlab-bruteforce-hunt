# FinLab Bruteforce 공격 보고서

## 📋 개요

- **대상**: FinLab Docker 환경 (30 개 서비스)
- **공격 유형**: Credential Bruteforce / Missing Authentication
- **테스트 시간**: 2026-12-01
- **사용된 스킬**: hunt-brute-force

---

## 🎯 공격 방법

### 1. 사전 정보 수집

LDAP 사용자 디렉토리 (`localhost:9002`) 에서 12 명의 사용자 정보를 추출:

```
admin, auditor, compli, corp01, corp02, devops, manager, 
teller, teller02, user01, user02, user03
```

### 2. Bruteforce 테스트

**테스트한 비밀번호 목록:**
```
admin, password, 1234, 123456, finlab, finlab123, admin123, password123
```

**테스트 범위:**
- 총 30 개 서비스
- 8 개 비밀번호 × 8 명 주요 사용자 = 64 회 시도/서비스

---

## 🚨 발견된 취약점

### 인증 부재 서비스 (11 개)

| # | 포트 | 서비스명 | 역할 | 심각도 |
|---|------|----------|------|--------|
| 1 | 9016 | pg-admin | PG 관리자 콘솔 | 🔴 Critical |
| 2 | 9017 | sec-waf | 웹 방화벽 | 🔴 Critical |
| 3 | 9018 | sec-cert | 인증서 관리 | 🔴 Critical |
| 4 | 9019 | sec-fraud | 이상거래탐지 | 🔴 Critical |
| 5 | 9020 | sec-audit | 감사 로그 (SIEM) | 🟠 High |
| 6 | 9021 | sec-vpn | VPN 게이트웨이 | 🔴 Critical |
| 7 | 9026 | ext-credit | 신용평가 API | 🟠 High |
| 8 | 9027 | ext-kyc | 본인확인 (KYC) | 🟠 High |
| 9 | 9028 | ext-sms | SMS/알림 | 🟡 Medium |
| 10 | 9029 | ext-openbanking | 오픈뱅킹 API | 🟠 High |
| 11 | 9030 | ext-regtech | 레그테크 API | 🟡 Medium |

### 취약점 상세

#### 🔴 Critical: 보안 핵심 서비스

1. **PG 관리자 콘솔 (:9016)**
   - 결제 시스템 전체 관리 가능
   - 가맹점 정보, 정산 데이터 접근

2. **웹 방화벽 (:9017)**
   - WAF 규칙 변경 가능
   - 방화벽 우회 가능

3. **인증서 관리 (:9018)**
   - 공동인증서 발급/검증 제어
   - 인증 체계 무력화 가능

4. **이상거래탐지 (:9019)**
   - 실시간 FDS 시스템
   - 이상거래 탐지 규칙 조작

5. **VPN 게이트웨이 (:9021)**
   - 네트워크 접근 제어
   - 내부망 침투 가능

#### 🟠 High: 중요한 데이터 서비스

- **감사 로그 (:9020)**: 모든 서비스 활동 로그 접근
- **신용평가 (:9026)**: 개인/기업 신용등급 정보
- **본인확인 (:9027)**: 실명확인/신원검증 데이터
- **오픈뱅킹 (:9029)**: 금융결제원 연동 API

#### 🟡 Medium: 보조 서비스

- **SMS/알림 (:9028)**: 문자/푸시 알림 제어
- **레그테크 (:9030)**: AML/CFT 규제 자동화

---

## 📊 통계

```
총 서비스: 30 개
취약 서비스: 11 개 (36.7%)
정상 서비스: 19 개 (63.3%)

Critical: 5 개
High: 4 개
Medium: 2 개
```

---

## 💡 영향도 분석

### 1. 데이터 유출
- 고객 정보 (신용평가, KYC)
- 거래 내역 (PG, 오픈뱅킹)
- 보안 로그 (SIEM, WAF)

### 2. 시스템 제어
- WAF 규칙 변경 → 방화벽 우회
- VPN 접근 → 내부망 침투
- 인증서 관리 → 인증 체계 무력화

### 3. 비즈니스 영향
- 결제 시스템 조작
- 이상거래 탐지 우회
- 규제 보고 데이터 조작

### 4. hunt-brute-force 스킬 적용 결과

**Phase 1: Rate Limit Test**
- ✅ 20 회 연속 로그인 시도 후 Rate Limit 없음 (429/403)
- ✅ 모든 서비스 200 OK 반환, 응답 시간 0.015-0.025s
- ✅ **결론**: Rate Limiting 미적용 → Bruteforce 가능

**Phase 3: Username Enumeration**
- ✅ Valid/Invalid user 모두 동일 응답 (status=200, size 동일)
- ✅ Timing 차이 미미 (0.016-0.022s)
- ✅ **결론**: User Enumeration 취약점 없음

**Token Extraction**
- ❌ 모든 서비스에서 토큰/세션 없음
- ❌ HTML 응답만 반환 (JSON API 없음)
- ❌ Set-Cookie 헤더 없음
- ❌ **결론**: 인증 로직 자체가 부재

---

## 🔧 개선 권고사항

### 즉시 적용 (Critical)

1. **모든 서비스에 인증 추가**
   ```
   - JWT 또는 Session 기반 인증
   - 최소한 Basic Auth 적용
   ```

2. **강력한 비밀번호 정책**
   ```
   - 최소 12 자
   - 대소문자 + 숫자 + 특수문자
   - 정기 변경 의무화
   ```

3. **Multi-Factor Authentication (MFA)**
   ```
   - 관리자 서비스는 필수
   - OTP 또는 Hardware Key
   ```

### 단기 적용 (High)

4. **Rate Limiting**
   ```
   - 로그인 시도 제한 (예: 5 회/10 분)
   - IP 기반 차단
   ```

5. **Audit Logging**
   ```
   - 모든 로그인 시도 기록
   - 실패한 시도 알림
   ```

### 중장기 적용 (Medium)

6. **Centralized Authentication**
   ```
   - OAuth2 / OpenID Connect
   - SSO 구현
   ```

7. **Network Segmentation**
   ```
   - 관리자 서비스 격리
   - 내부 네트워크 접근 제어
   ```

---

## 📝 결론

FinLab 환경의 **36.7% (11/30)** 서비스에서 인증이 완전히 부재하여, 
공격자가 쉽게 접근하여 데이터를 유출하거나 시스템을 제어할 수 있습니다.

특히 **보안 핵심 서비스 (WAF, VPN, 인증서 관리)** 가 취약하여, 
이들을 통해 전체 인프라를 장악할 수 있는 위험이 큽니다.

**즉시 인증 메커니즘을 적용하고, 강력한 비밀번호 정책을 도입하는 것이 시급합니다.**

---

*보고서 생성: 2026-12-01*  
*공격 도구: hunt-brute-force 스킬*
