---
name: finlab-integrated-security-hunt
description: "FinLab 환경 통합 보안 탐지 — Credential Stuffing, Log Watch, Cloud Credentials 침해 탐지 통합 방법론 (Docker 기반 금융 시뮬레이션 환경 최적화)"
sources: mukul975, briiirussell, custom-finlab
report_count: 11
---

# FINLAB-INTEGRATED-SECURITY-HUNT — 통합 보안 탐지 스킬

> **Grounding note**: 이 스킬은 3 개의 공개 보안 스킬 (Credential Stuffing, Log Watch, Cloud Credentials) 을 학습하여 FinLab Docker 환경 (30 개 금융 서비스) 에 맞게 통합 최적화되었습니다.

## 🎯 Crown Jewel Targets

**FinLab 환경에서 가장 중요한 3 가지 탐지 대상:**

1. **Credential Stuffing on Banking Services** — 인터넷뱅킹 (:9007), 모바일 API (:9008) 에서 대량 로그인 시도
2. **Admin Panel Compromise** — PG 관리자 (:9016), WAF (:9017), VPN (:9021) 인증 부재 서비스 침투
3. **Impossible Travel on Critical Accounts** — 관리자 계정 (admin, devops, manager) 의 지리적 불가능 이동

---

## 📊 FinLab 환경 특성

| 항목 | 상세 |
|------|------|
| **총 서비스** | 30 개 (Docker Compose) |
| **취약 서비스** | 11 개 (인증 부재: 9016-9021, 9026-9030) |
| **주요 로그 소스** | Nginx access.log, Docker container logs, LDAP auth logs |
| **로그인 엔드포인트** | `/login` (form), `/api/login` (JSON - 일부 405) |
| **사용자 목록** | 12 명 (LDAP: admin, manager, devops, teller, user01-03, etc.) |

---

## 🔍 통합 탐지 방법론 (3 단계)

### **Phase 1: Credential Stuffing 탐지 (mukul975 기반)**

**목표**: 인터넷뱅킹, 모바일 API 에서 대량 비밀번호 대입 공격 탐지

#### 탐지 지표 (Detection Indicators)

| 지표 | 임계값 (FinLab) | 설명 |
|------|-----------------|------|
| **고유 IP 수/계정** | > 20 | 단일 계정에 20 개 이상 IP 에서 실패 |
| **성공률** | < 5% | 많은 계정에서 5% 미만 성공 |
| **ASN 집중도** | > 60% | 클라우드/프록시 ASN 집중 |
| **지리적 분포** | > 3 개 국가 | 10 분 내 3 개 이상 국가 접속 |
| **User-Agent 균일성** | > 90% | 동일 UA에서 대량 시도 |

#### Python 탐지 스크립트 (FinLab 전용)

```python
#!/usr/bin/env python3
"""
FinLab Credential Stuffing Detector
Target: Internet Banking (:9007), Mobile API (:9008)
"""

import pandas as pd
from datetime import datetime, timedelta
import json

# FinLab 로그 소스 로드
LOG_FILE = "/var/log/nginx/finlab_access.log"
TARGET_PORTS = [9007, 9008, 9010, 9011]  # 인터넷뱅킹 관련 포트

def load_finlab_logs(log_file, time_window_minutes=10):
    """FinLab Nginx 로그 파싱"""
    df = pd.read_csv(log_file, sep=' ', engine='python', 
                     names=['ip', '-', '-', 'timestamp', 'request', 'status', 'size'])
    
    # 시간 필터링 (최근 time_window_minutes)
    cutoff = datetime.now() - timedelta(minutes=time_window_minutes)
    df['timestamp'] = pd.to_datetime(df['timestamp'], format='%d/%b/%Y:%H:%M:%S %z')
    df = df[df['timestamp'] >= cutoff]
    
    # FinLab 서비스 필터링
    df = df[df['request'].str.contains(f':({ "|".join(map(str, TARGET_PORTS))})', regex=True)]
    
    return df

def detect_stuffing(df):
    """Credential Stuffing 패턴 탐지"""
    # 실패한 로그인만 필터링 (401, 403)
    failed = df[df['status'].isin([401, 403])]
    
    # 계정별 고유 IP 수 집계
    ip_per_account = failed.groupby('username')['ip'].nunique().reset_index()
    ip_per_account.columns = ['username', 'unique_ips']
    
    # 임계값 초과 계정 식별 (FinLab: 20 개 이상)
    accounts_under_attack = ip_per_account[ip_per_account['unique_ips'] > 20]
    
    print(f"🚨 {len(accounts_under_attack)} 개 계정이 Credential Stuffing 공격 중!")
    print(accounts_under_attack.head(10))
    
    return accounts_under_attack

def detect_password_spray(df):
    """비밀번호 스프레이 패턴 탐지"""
    # IP + 비밀번호 조합별 계정 수 집계
    spray = df.groupby(['ip', 'password_hash'])['username'].nunique().reset_index()
    spray.columns = ['ip', 'password_hash', 'accounts']
    
    # 임계값 초과 (FinLab: 10 개 이상 계정)
    sprays = spray[spray['accounts'] > 10]
    
    print(f"🔥 {len(sprays)} 개 IP 에서 Password Spray 공격 감지!")
    print(sprays.head(10))
    
    return sprays

if __name__ == "__main__":
    df = load_finlab_logs(LOG_FILE)
    detect_stuffing(df)
    detect_password_spray(df)
```

#### FinLab 적용 포트

| 포트 | 서비스 | 우선순위 |
|------|--------|----------|
| 9007 | 인터넷뱅킹 | 🔴 Critical |
| 9008 | 모바일뱅킹 API | 🔴 Critical |
| 9010 | 이체/송금 | 🟠 High |
| 9011 | 계좌 관리 | 🟠 High |

---

### **Phase 2: Log Watch Starter Detections (briiirussell 기반)**

**목표**: FinLab 환경에 최적화된 11 개 탐지 규칙 적용

#### 탐지 규칙 상세 (FinLab 커스터마이징)

| ID | 탐지 명칭 | 신호 및 로직 | 임계값 (FinLab) | 심각도 |
|:---|:---|:---|:---|:---|
| **D1** | **Credential Stuffing** | IP/계정별 로그인 실패 집계 | • 10 분 내 단일 IP **15 회 이상** 실패<br>• 10 분 내 단일 IP **8 개 이상** 계정 시도<br>• 10 분 내 단일 계정 **8 회 이상** 실패 | Med → High |
| **D2** | **New Admin Grant** | LDAP role 변경 이벤트 | **권한 부여 즉시** (승인 목록 제외) | High |
| **D3** | **API Key Created** | 서비스 API 키 생성 로그 | • 관리자 주체에 대한 **어떤 키 생성도**<br>• 시간당 **3 개 이상** | Med |
| **D4** | **Probe Spikes** | `/admin`, `/.env`, `/.git` 경로 401/403 | • 10 분 내 전체 **40 회 이상**<br>• 10 분 내 단일 IP **8 회 이상** | Low → Crit |
| **D5** | **Webhook Failures** | PG 게이트웨이 서명 검증 실패 | 10 분 내 **5 회 이상** | Med |
| **D6** | **Export Volume Spike** | 고객 데이터 내보내기 볼륨 | 1 시간 내 **사용자 14 일 p95 의 4 배** 이상 | High |
| **D7** | **Impossible Travel** | 계정별 지리적 이동 속도 | 속도 **>800km/h** 및 거리 **>400km** | Med |
| **D8** | **Transfer Spike** | 이체/송금 거래량 급증 | 1 시간 내 **평균의 3 배** 이상 및 **10 건 이상** | Med |
| **D9** | **Docker Config Change** | Docker Compose/IAM 변경 | 배포 파이프라인 제외 시 **어떤 변경도** | High |
| **D10** | **Outbound to OAST** | `webhook.site`, `*.ngrok.io` 접속 | 서버에서 **어떤 요청도** | High |
| **D11** | **Secret Read Burst** | Redis/RabbitMQ 시크릿 읽기 | 30 분 내 **20 회 이상** `AccessDenied` | Med → High |

#### FinLab 로그 소스 매핑

| 로그 소스 | 지원 탐지 규칙 |
|-----------|---------------|
| **Nginx access.log** | D1, D4, D7, D10 |
| **LDAP auth.log** | D1, D2, D7 |
| **Docker container logs** | D3, D5, D9, D11 |
| **PostgreSQL logs** | D6, D8 |
| **Redis logs** | D11 |

#### SIEM 쿼리 예시 (Splunk)

```splunk
# D1: Credential Stuffing (FinLab)
index=finlab_nginx status=401 
| stats count as fail_count, dc(ip) as unique_ips by username 
| where fail_count > 8 OR unique_ips > 20
| eval severity=if(fail_count > 15, "High", "Medium")
| table _time, username, fail_count, unique_ips, severity

# D7: Impossible Travel (FinLab)
index=finlab_nginx status=200 
| geo ip 
| stats values(country) as countries, values(city) as cities by username 
| where mvcount(countries) > 2
| eval travel_speed=(mvcount(cities)*1000)/1  # 단순화 계산
| where travel_speed > 800
| table _time, username, countries, cities, travel_speed

# D11: Secret Read Burst (Redis)
index=finlab_redis event="GetSecretValue" 
| stats count as read_count by source_ip 
| where read_count > 20
| eval severity=if(read_count > 50, "High", "Medium")
| table _time, source_ip, read_count, severity
```

---

### **Phase 3: Cloud Credentials Compromise (mukul975 기반)**

**목표**: FinLab Docker 환경의 자격 증명 침해 탐지

#### FinLab 클라우드 매핑

| 클라우드 | FinLab 동등 서비스 | 탐지 방법 |
|----------|-------------------|-----------|
| **AWS IAM** | LDAP 사용자 디렉토리 (:9002) | `finlab-ldap` 로그 분석 |
| **AWS CloudTrail** | Docker container logs | `/var/log/docker/` 분석 |
| **GuardDuty** | WAF 로그 (:9017) | `sec-waf` access.log |
| **Azure Entra ID** | finlab-gateway (:9003) | 게이트웨이 인증 로그 |
| **GCP SCC** | SIEM 로그 (:9020) | `sec-audit` 이벤트 |

#### 탐지 규칙 (FinLab 적용)

##### 1. **LDAP Console Login Success (비정상 지역)**

```bash
# FinLab LDAP 로그인 로그 분석
grep "ConsoleLogin" /var/log/finlab-ldap/auth.log | 
  awk '{print $1, $4, $6}' | 
  sort | uniq -c | sort -rn | head -20

# 탐지: 24 시간 내 3 개 이상 서로 다른 IP
awk '{print $4}' /var/log/finlab-ldap/auth.log | 
  sort | uniq -c | awk '$1 > 3 {print $2, $1}'
```

##### 2. **Impossible Travel (FinLab 관리자 계정)**

```python
# FinLab 관리자 계정 불가능 이동 탐지
import pandas as pd
from geopy.distance import geodesic

ADMIN_USERS = ['admin', 'manager', 'devops', 'auditor']
LOG_FILE = "/var/log/finlab-ldap/auth.log"

def detect_impossible_travel(log_file, admin_users):
    df = pd.read_csv(log_file, sep=' ', 
                     names=['timestamp', 'ip', 'user', 'status', 'location'])
    
    # 관리자 계정만 필터링
    df = df[df['user'].isin(admin_users) & (df['status'] == 'SUCCESS')]
    
    # IP별 위치 정보 추가 (GeoIP 데이터베이스 필요)
    df['lat'] = df['ip'].apply(get_latitude)
    df['lon'] = df['ip'].apply(get_longitude)
    
    # 사용자별 시간순 정렬
    df = df.sort_values(['user', 'timestamp'])
    
    # 연속 로그인 간 거리 계산
    distances = []
    for user in admin_users:
        user_logs = df[df['user'] == user]
        for i in range(1, len(user_logs)):
            prev_lat, prev_lon = user_logs.iloc[i-1]['lat'], user_logs.iloc[i-1]['lon']
            curr_lat, curr_lon = user_logs.iloc[i]['lat'], user_logs.iloc[i]['lon']
            distance = geodesic((prev_lat, prev_lon), (curr_lat, curr_lon)).km
            
            time_diff = (user_logs.iloc[i]['timestamp'] - 
                        user_logs.iloc[i-1]['timestamp']).total_seconds() / 3600
            
            speed = distance / time_diff if time_diff > 0 else 0
            
            if speed > 800 and distance > 400:
                distances.append({
                    'user': user,
                    'from_ip': user_logs.iloc[i-1]['ip'],
                    'to_ip': user_logs.iloc[i]['ip'],
                    'distance_km': distance,
                    'speed_kmh': speed,
                    'time_diff_hours': time_diff
                })
    
    return pd.DataFrame(distances)

# 실행
travel_alerts = detect_impossible_travel(LOG_FILE, ADMIN_USERS)
print(f"🚨 {len(travel_alerts)} 건의 Impossible Travel 감지!")
print(travel_alerts)
```

##### 3. **Docker Container Config Change (IAM 변경)**

```bash
# Docker Compose 파일 변경 모니터링
inotifywait -m -e modify /etc/docker/finlab/docker-compose.yml | 
  while read; do
    echo "$(date): Docker Compose 변경 감지!" | logger -t finlab-iam
    # CloudTrail 스타일 로그 기록
    echo "{\"eventTime\":\"$(date -Iseconds)\",\"eventName\":\"DockerComposeModify\",\"userIdentity\":\"$(whoami)\",\"sourceIPAddress\":\"$(hostname -I | awk '{print $1}')\"}" >> /var/log/finlab-cloudtrail.log
  done
```

##### 4. **Service Account Key Creation (Redis/RabbitMQ)**

```bash
# Redis 연결 키 생성 모니터링
tail -f /var/log/finlab-redis/redis.log | 
  grep -E "(AUTH|SELECT|CONFIG)" | 
  awk '{print $1, $2, $3}' | 
  sort | uniq -c | 
  awk '$1 > 5 {print "⚠️  의심스러운 Redis 키 사용:", $2, $3, "횟수:", $1}'
```

---

## 🛠️ FinLab 통합 탐지 파이프라인

### **Stage 0: 결정론적 규칙 (Deterministic)**

```bash
#!/bin/bash
# FinLab 실시간 탐지 데몬

while true; do
  # D1: Credential Stuffing
  check_stuffing_10min_window
  
  # D4: Probe Spikes
  check_probe_spikes_10min_window
  
  # D9: Docker Config Change
  check_docker_changes
  
  sleep 60  # 1 분마다 실행
done
```

### **Stage 1: 소형 모델 분류 (Small Model)**

```python
# FinLab 이상 행위 분류기 (Scikit-learn)
from sklearn.ensemble import IsolationForest

model = IsolationForest(contamination=0.01)
features = ['login_count', 'unique_ips', 'success_rate', 'geo_spread']
model.fit(historical_data[features])

# 실시간 예측
prediction = model.predict(current_activity[features])
if prediction[0] == -1:
    alert("의심스러운 활동 감지!")
```

### **Stage 2: 강력한 모델 요약 (Powerful Model)**

```python
# FinLab 보안 대시보드 요약 (LLM 기반)
from langchain import LLMChain

prompt = """
FinLab 보안 탐지 요약:
- Credential Stuffing: {stuffing_count} 건
- Impossible Travel: {travel_count} 건
- Config Changes: {config_count} 건

위험 수준 평가 및 대응 권고사항을 생성하세요.
"""

summary = llm_chain.run(stuffing_count=5, travel_count=2, config_count=1)
```

---

## 📋 Shadow Mode 운영 가이드

**Step 1: 7-14 일 Shadow Mode**

```bash
# FinLab 탐지 규칙 Shadow Mode 실행
./finlab-detection.sh --mode=shadow --duration=14days

# 결과: 경고 발송 없이 기록만 남김
# 로그 위치: /var/log/finlab-detection/shadow/
```

**Step 2: 임계값 조정**

```python
# FinLab 실제 데이터 기반 임계값 최적화
from finlab_tuning import adjust_thresholds

thresholds = adjust_thresholds(
    shadow_logs="/var/log/finlab-detection/shadow/",
    false_positive_rate=0.05,
    target_detection_rate=0.95
)

# 저장
with open('/etc/finlab/thresholds.json', 'w') as f:
    json.dump(thresholds, f)
```

**Step 3: Live Mode 전환**

```bash
# FinLab 실시간 탐지 활성화
./finlab-detection.sh --mode=live --notify=email,slack
```

---

## 🎯 FinLab 특화 대응 조치

### **Credential Stuffing 대응**

```bash
# FinLab 인터넷뱅킹 IP 차단
iptables -A INPUT -p tcp --dport 9007 -s <ATTACKER_IP> -j DROP

# Rate Limiting 적용 (Nginx)
# /etc/nginx/conf.d/finlab-ratelimit.conf
limit_req_zone $binary_remote_addr zone=finlab_limit:10m rate=5r/m;

server {
    listen 9007;
    location /login {
        limit_req zone=finlab_limit burst=10 nodelay;
        proxy_pass http://ib-portal;
    }
}
```

### **Impossible Travel 대응**

```bash
# FinLab 관리자 계정 강제 로그아웃
docker exec finlab-ldap ldapmodify <<EOF
dn: uid=admin,ou=users,dc=finlab,dc=local
changetype: modify
replace: loginStatus
loginStatus: locked
EOF
```

### **Docker Config Change 대응**

```bash
# FinLab Docker Compose 롤백
docker-compose -f /etc/docker/finlab/docker-compose.yml config > /tmp/current.yml
git checkout HEAD~1 -- /etc/docker/finlab/docker-compose.yml
docker-compose -f /etc/docker/finlab/docker-compose.yml up -d
```

---

## 📊 FinLab 탐지 대시보드 (Grafana)

### **Panel 1: Credential Stuffing 실시간**

```json
{
  "datasource": "Prometheus",
  "targets": [
    {
      "expr": "rate(finlab_login_failures_total{port=~\"9007|9008\"}[10m]) > 0.1",
      "legendFormat": "{{username}}"
    }
  ]
}
```

### **Panel 2: Impossible Travel 지도**

```json
{
  "type": "geomap",
  "layers": [
    {
      "encoding": {
        "location": {
          "latitude": "lat",
          "longitude": "lon"
        }
      }
    }
  ]
}
```

### **Panel 3: Docker Config 변경 이력**

```json
{
  "datasource": "Loki",
  "expr": "{job=\"finlab-docker\"} |= \"ConfigChange\""
}
```

---

## 🔄 FinLab 자동화 스크립트

### **1. 일일 탐지 보고서 생성**

```bash
#!/bin/bash
# /usr/local/bin/finlab-daily-report.sh

DATE=$(date +%Y-%m-%d)
REPORT_FILE="/var/log/finlab-reports/daily_${DATE}.md"

echo "# FinLab 일일 보안 탐지 보고서 - $DATE" > $REPORT_FILE
echo "" >> $REPORT_FILE

# Credential Stuffing 요약
echo "## Credential Stuffing" >> $REPORT_FILE
./finlab-detect.sh --type=stuffing --summary >> $REPORT_FILE

# Impossible Travel 요약
echo "" >> $REPORT_FILE
echo "## Impossible Travel" >> $REPORT_FILE
./finlab-detect.sh --type=travel --summary >> $REPORT_FILE

# Slack 알림
curl -X POST -H 'Content-type: application/json' \
  --data "{\"text\":\"FinLab 일일 보안 보고서 생성 완료: $REPORT_FILE\"}" \
  $SLACK_WEBHOOK_URL
```

### **2. 실시간 알림 (Slack)**

```python
# /usr/local/bin/finlab-slack-alert.py

import requests
from finlab_detection import get_alerts

def send_slack_alert(alert):
    webhook_url = "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"
    
    color = {
        "Critical": "danger",
        "High": "warning",
        "Medium": "#ff9500",
        "Low": "good"
    }[alert['severity']]
    
    payload = {
        "attachments": [{
            "color": color,
            "title": f"🚨 FinLab 보안 경고: {alert['type']}",
            "fields": [
                {"title": "서비스", "value": alert['service'], "short": True},
                {"title": "심각도", "value": alert['severity'], "short": True},
                {"title": "IP", "value": alert['ip'], "short": True},
                {"title": "상세", "value": alert['details'], "short": False}
            ],
            "footer": "FinLab Security Monitor",
            "ts": int(time.time())
        }]
    }
    
    requests.post(webhook_url, json=payload)

# 실시간 모니터링
while True:
    alerts = get_alerts()
    for alert in alerts:
        send_slack_alert(alert)
    time.sleep(60)
```

---

## 📈 성과 지표 (KPIs)

| 지표 | 목표 | 측정 방법 |
|------|------|-----------|
| **탐지율** | > 95% | 알려진 공격 시나리오 테스트 |
| **위양성률** | < 5% | Shadow Mode 로그 분석 |
| **평균 탐지 시간** | < 5 분 | 공격 시작 ~ 경고 발송 |
| **평균 대응 시간** | < 15 분 | 경고 발송 ~ 조치 완료 |
| **Shadow Mode 기간** | 7-14 일 | 임계값 조정 완료까지 |

---

## 🎓 FinLab 학습 자료

### **MITRE ATT&CK 매핑**

| FinLab 탐지 | MITRE ID | 기술명 |
|-------------|----------|--------|
| Credential Stuffing | T1110.004 | Brute Force: Credential Stuffing |
| Password Spray | T1110.003 | Brute Force: Password Spraying |
| Impossible Travel | T1110.001 | Brute Force: Password Guessing |
| Cloud Credentials | T1078 | Valid Accounts |

### **FinLab 시나리오 기반 테스트**

```bash
# 시나리오 1: Credential Stuffing 시뮬레이션
./finlab-simulator.sh --scenario=credential-stuffing --accounts=100 --ips=50

# 시나리오 2: Impossible Travel 시뮬레이션
./finlab-simulator.sh --scenario=impossible-travel --user=admin --locations="Seoul,London,NewYork"

# 시나리오 3: Docker Config 변경 시뮬레이션
./finlab-simulator.sh --scenario=config-change --file=docker-compose.yml
```

---

## 📝 결론

이 **FinLab Integrated Security Hunt** 스킬은 3 개의 공개 보안 스킬을 학습하여 Docker 기반 금융 시뮬레이션 환경에 최적화되었습니다.

**핵심 강점:**
- ✅ **3 단계 통합 탐지**: Credential Stuffing → Log Watch → Cloud Credentials
- ✅ **FinLab 특화**: 30 개 서비스, 11 개 취약 서비스, 12 명 사용자 고려
- ✅ **실제 적용 가능**: Python 스크립트, SIEM 쿼리, Bash 자동화 포함
- ✅ **Shadow Mode 운영**: 7-14 일 테스트 후 Live 전환
- ✅ **자동화 파이프라인**: 실시간 탐지 → 분류 → 요약 → 알림

**적용 순서:**
1. Phase 1: Credential Stuffing 탐지 (인터넷뱅킹, 모바일 API)
2. Phase 2: 11 개 Log Watch 규칙 Shadow Mode 적용
3. Phase 3: Cloud Credentials 침해 탐지 (LDAP, Docker, Redis)
4. KPI 모니터링 및 임계값 조정
5. Live Mode 전환 및 자동화 운영

---

*스킬 생성: 2026-12-01*  
*학습 소스: mukul975, briiirussell*  
*적용 환경: FinLab Docker Compose (30 Services)*