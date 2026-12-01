# 🔍 Probe Spikes 완전 가이드

## 📖 개념 이해

### Probe Spikes 란?

**정의**: 짧은 시간 내 대량의 경로/파일을 프로브하는 공격

**목적**:
- 민감 파일 탐색 (`.env`, `.git/config`, `backup.sql`)
- 관리자 패널 찾기 (`/admin`, `/wp-admin`)
- API 엔드포인트 매핑 (`/api/v1/secrets`)

**특징**:
- 단일 IP 에서 집중 프로브
- 404/403 응답 다수 발생
- 자동화된 스캐너 사용

---

## 🎯 FinLab Probe Spikes 시나리오

### 시나리오: 민감 경로 스캔

```bash
# 10 개 민감 경로 × 15 회 = 150 회 프로브

# 경로 목록
PATHS=(
  "/admin"
  "/.env"
  "/.git/config"
  "/wp-admin"
  "/api/internal"
  "/backup.sql"
  "/config.php.bak"
  "/.dockerenv"
  "/actuator/health"
  "/api/v1/secrets"
)

# 단일 IP 에서 프로브
PROBE_IP="10.99.99.99"

for path in "${PATHS[@]}"; do
  for i in {1..15}; do
    curl -s -o /dev/null -w "%{http_code}\n" \
      -X GET "http://localhost:9007$path" \
      -H "X-Forwarded-For: $PROBE_IP" \
      --max-time 2
  done
done
```

### Python 자동화

```python
#!/usr/bin/env python3
"""
Probe Spikes Attack Automation
"""

import requests
from concurrent.futures import ThreadPoolExecutor
import random

# 민감 경로 목록
SENSITIVE_PATHS = [
    # 관리자 패널
    "/admin", "/wp-admin", "/phpmyadmin", "/manager",
    
    # 설정 파일
    "/.env", "/.git/config", "/config.php", "/web.config",
    
    # 백업 파일
    "/backup.sql", "/db.sql", "/database.sql", "/config.php.bak",
    
    # Docker/Kubernetes
    "/.dockerenv", "/var/run/secrets", "/api/v1/secrets",
    
    # Spring Boot
    "/actuator/health", "/actuator/env", "/actuator/configprops",
    
    # API 엔드포인트
    "/api/internal", "/api/v1/secrets", "/api/admin",
]

def probe_path(path):
    """단일 경로 프로브"""
    try:
        resp = requests.get(
            f"http://localhost:9007{path}",
            headers={"X-Forwarded-For": "10.99.99.99"},
            timeout=2
        )
        return {
            "path": path,
            "status": resp.status_code,
            "size": len(resp.content)
        }
    except:
        return {"path": path, "status": 0, "size": 0}

def probe_spikes_attack(paths, repetitions=15, max_workers=10):
    """Probe Spikes 공격"""
    print("🔍 Starting Probe Spikes Attack...")
    print(f"   Paths: {len(paths)}")
    print(f"   Repetitions: {repetitions}")
    print("")
    
    results = []
    
    for rep in range(repetitions):
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = [executor.submit(probe_path, path) for path in paths]
            
            for future in futures:
                result = future.result()
                results.append(result)
    
    # 결과 분석
    status_counts = {}
    for r in results:
        status = r['status']
        status_counts[status] = status_counts.get(status, 0) + 1
    
    print("📊 Results:")
    for status, count in sorted(status_counts.items()):
        print(f"   {status}: {count} times")
    
    # 발견된 경로 (200 응답)
    discovered = [r for r in results if r['status'] == 200]
    if discovered:
        print(f"\n✅ Discovered {len(discovered)} paths:")
        for r in set([d['path'] for d in discovered]):
            print(f"   {r}")
    
    return results

if __name__ == "__main__":
    results = probe_spikes_attack(SENSITIVE_PATHS)
    print(f"\n📈 Total probes: {len(results)}")
```

---

## 🔍 탐지 방법

### 1. 404/403 응답 분석

```bash
# Nginx 로그에서 404 응답 분석
grep " 404 " /var/log/nginx/access.log | \
  awk '{print $1, $7}' | \
  sort | uniq -c | sort -rn | head -20

# IP 별 404 응답 수
grep " 404 " /var/log/nginx/access.log | \
  awk '{print $1}' | \
  sort | uniq -c | sort -rn | head -10
```

### 2. Python 탐지 스크립트

```python
#!/usr/bin/env python3
"""
Probe Spikes Detection
"""

import pandas as pd
from collections import Counter
from datetime import datetime, timedelta

# 로그 로드
df = pd.read_csv("/var/log/nginx/access.log")

# 404/403 응답만 필터링
errors = df[df['status'].isin([404, 403])]

# IP 별 프로브 수
probe_counts = errors.groupby('ip').size().reset_index(name='probe_count')

# 임계값 초과 (10 분 내 40 회 이상)
threshold = 40
spikes = probe_counts[probe_counts['probe_count'] > threshold]

print(f"🔍 Probe Spikes Detection:")
print(f"   Total errors: {len(errors)}")
print(f"   IPs exceeding threshold: {len(spikes)}")

for _, row in spikes.iterrows():
    print(f"   ⚠️ {row['ip']}: {row['probe_count']} probes")

# 경로 분석
if len(errors) > 0:
    path_counts = errors['path'].value_counts()
    print(f"\n📊 Most probed paths:")
    for path, count in path_counts.head(10).items():
        print(f"   {path}: {count} times")
```

### 3. SIEM 쿼리 (Splunk)

```splunk
# Probe Spikes 탐지
index=finlab_nginx status=404 
| stats count as probe_count by ip 
| where probe_count > 40
| eval severity=if(probe_count > 100, "High", "Medium")
| table _time, ip, probe_count, severity

# 민감 경로 프로브
index=finlab_nginx 
| where path match "/(.env|.git|admin|backup|secret)"
| stats count by ip, path
| where count > 5
```

---

## 🛡️ 방어 전략

### 1. Rate Limiting

```nginx
# Nginx Rate Limiting
limit_req_zone $binary_remote_addr zone=probe_limit:10m rate=10r/m;

server {
    location / {
        limit_req zone=probe_limit burst=20 nodelay;
        proxy_pass http://backend;
    }
}
```

### 2. WAF 규칙

```yaml
# ModSecurity 규칙
SecRule REQUEST_URI "@streq /.env" "id:1001,phase:1,deny,status:403,msg:'Sensitive file access'"
SecRule REQUEST_URI "@streq /.git/config" "id:1002,phase:1,deny,status:403,msg:'Git config access'"
SecRule REQUEST_URI "@streq /backup.sql" "id:1003,phase:1,deny,status:403,msg:'Backup file access'"

# 404 응답 제한
SecRule RESPONSE_STATUS "@eq 404" "id:2001,phase:2,pass,nolog,tag:'rate-limit'"
```

### 3. 404 응답 무작위화

```python
# 404 응답 시간 무작위화 (Timing 공격 방지)
import random
import time

def handle_404():
    time.sleep(random.uniform(0.1, 0.5))
    return "Not Found", 404
```

### 4. IP 차단

```bash
# Fail2Ban 규칙
# /etc/fail2ban/jail.local

[nginx-probes]
enabled = true
filter = nginx-probes
port = http,https
logpath = /var/log/nginx/access.log
maxretry = 40
findtime = 600  # 10 분
bantime = 3600  # 1 시간
```

```ini
# /etc/fail2ban/filter.d/nginx-probes.conf
[Definition]
failregex = ^<HOST> .* "GET .* HTTP.*" 404
ignoreregex =
```

---

## 📊 실습 시나리오

### Level 1: 기본 프로브

```bash
# 목표: 10 개 경로 프로브
# 도구: curl
# 제한: 1 분 이내

for path in /admin /.env /.git/config; do
  curl -s -o /dev/null -w "%{http_code} %s\n" "http://localhost:9007$path"
done
```

### Level 2: 대량 프로브

```bash
# 목표: 50 개 경로 × 10 회 = 500 회 프로브
# 도구: Python 스크립트
# 제한: 5 분 이내

python3 probe_spikes_attack.py
```

### Level 3: 탐지 회피

```bash
# 목표: Rate Limiting 우회
# 도구: Proxy 회전 + 딜레이
# 제한: 10 회/분 초과 시 차단

python3 advanced_probe_attack.py
```

---

## 📚 추가 학습 자료

### 도구
- [Dirb](https://github.com/carlospolop/Dirb) - 웹 디렉터리 브루트포스
- [Dirbuster](https://github.com/maurosoria/dirsearch) - 6k+ stars
- [Gobuster](https://github.com/OJ/gobuster) - 15k+ stars

### 경로 목록
- [SecLists - Paths](https://github.com/danielmiessler/SecLists/tree/master/Paths)
- [ffuf - wordlists](https://github.com/ffuf/ffuf/wiki/Wordlists)

### 참고
- [OWASP Web Scraping](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_for_Web_Scraping)
- [PortSwigger - Directory Traversal](https://portswigger.net/web-security/file-path-traversal)

---

*Created: 2026-12-01*  
*Environment: FinLab Docker Compose*  
*MITRE ATT&CK: T1595.002*