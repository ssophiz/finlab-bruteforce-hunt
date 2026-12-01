# 🌍 Impossible Travel 완전 가이드

## 📖 개념 이해

### Impossible Travel 이란?

**정의**: 물리적으로 불가능한 속도로 지리적으로 먼 위치 간 이동

**예시**:
- 09:00 서울 로그인
- 09:15 런던 로그인 (10,000km, 15 분 = 40,000 km/h)
- 09:30 뉴욕 로그인 (5,600km, 15 분 = 22,400 km/h)

### 탐지 지표

| 지표 | 임계값 | 설명 |
|------|--------|------|
| **속도** | > 800 km/h | 제트기 속도 초과 |
| **거리** | > 400 km | 짧은 시간 내 장거리 |
| **시간** | < 1 시간 | 빠른 이동 |
| **국가** | > 2 개 | 여러 국가 접속 |

---

## 🎯 FinLab Impossible Travel 시나리오

### 시나리오: 관리자 계정 탈취

```bash
# 4 개 대륙에서 45 분 내 로그인

# 1. 서울 (10.15.30.101)
curl -X POST "http://localhost:9007/login" \
  -d "username=admin&password=admin" \
  -H "X-Forwarded-For: 10.15.30.101"

# 2. 런던 (10.20.40.50) - 15 분 후
sleep 900
curl -X POST "http://localhost:9007/login" \
  -d "username=admin&password=admin" \
  -H "X-Forwarded-For: 10.20.40.50"

# 3. 뉴욕 (10.25.50.75) - 15 분 후
sleep 900
curl -X POST "http://localhost:9007/login" \
  -d "username=admin&password=admin" \
  -H "X-Forwarded-For: 10.25.50.75"

# 4. 도쿄 (10.30.60.90) - 15 분 후
sleep 900
curl -X POST "http://localhost:9007/login" \
  -d "username=admin&password=admin" \
  -H "X-Forwarded-For: 10.30.60.90"
```

### Python 시뮬레이션

```python
#!/usr/bin/env python3
"""
Impossible Travel Attack Simulation
"""

import requests
import time
from datetime import datetime

# 로그인 위치
LOCATIONS = [
    {"name": "Seoul", "ip": "10.15.30.101", "lat": 37.5665, "lon": 126.9780},
    {"name": "London", "ip": "10.20.40.50", "lat": 51.5074, "lon": -0.1278},
    {"name": "New York", "ip": "10.25.50.75", "lat": 40.7128, "lon": -74.0060},
    {"name": "Tokyo", "ip": "10.30.60.90", "lat": 35.6762, "lon": 139.6503},
]

def calculate_distance(lat1, lon1, lat2, lon2):
    """두 좌표 간 거리 계산 (km)"""
    from math import radians, cos, sin, asin, sqrt
    
    R = 6371  # 지구 반지름 (km)
    
    lat1, lon1, lat2, lon2 = map(radians, [lat1, lon1, lat2, lon2])
    
    dlat = lat2 - lat1
    dlon = lon2 - lon1
    
    a = sin(dlat/2)**2 + cos(lat1) * cos(lat2) * sin(dlon/2)**2
    c = 2 * asin(sqrt(a))
    
    return R * c

def simulate_impossible_travel():
    """Impossible Travel 공격 시뮬레이션"""
    print("🌍 Starting Impossible Travel Attack...")
    print(f"   Target: admin@localhost:9007")
    print("")
    
    for i, loc in enumerate(LOCATIONS):
        timestamp = datetime.now().strftime("%H:%M:%S")
        
        # 로그인 시도
        headers = {"X-Forwarded-For": loc["ip"]}
        data = {"username": "admin", "password": "admin"}
        
        resp = requests.post(
            "http://localhost:9007/login",
            headers=headers,
            data=data,
            timeout=5
        )
        
        print(f"[{timestamp}] Logging in from {loc['name']} ({loc['ip']}) - HTTP {resp.status_code}")
        
        # 이전 위치와의 거리 계산
        if i > 0:
            prev_loc = LOCATIONS[i-1]
            distance = calculate_distance(
                prev_loc["lat"], prev_loc["lon"],
                loc["lat"], loc["lon"]
            )
            speed = distance / 0.25  # 15 분 = 0.25 시간
            
            print(f"   → {prev_loc['name']} → {loc['name']}: {distance:.0f}km in 15 min ({speed:.0f} km/h)")
        
        # 15 분 대기 (실제 공격에서는 즉시)
        if i < len(LOCATIONS) - 1:
            time.sleep(1)  # 시뮬레이션용 1 초
    
    print("")
    print("✅ Impossible Travel Attack Complete!")

if __name__ == "__main__":
    simulate_impossible_travel()
```

---

## 🔍 탐지 방법

### 1. GeoIP 기반 탐지

```python
#!/usr/bin/env python3
"""
Impossible Travel Detection with GeoIP
"""

import pandas as pd
from geopy.distance import geodesic
from datetime import datetime, timedelta

# 로그인 로그 로드
df = pd.read_csv("/var/log/nginx/access.log")

# GeoIP 데이터베이스 로드
import geoip2.database
reader = geoip2.database.Reader('GeoLite2-City.mmdb')

def get_location(ip):
    """IP 에서 위치 정보 추출"""
    try:
        response = reader.city(ip)
        return {
            "lat": response.location.latitude,
            "lon": response.location.longitude,
            "city": response.city.name,
            "country": response.country.name
        }
    except:
        return None

# 위치 정보 추가
df['location'] = df['ip'].apply(get_location)

# 사용자별 시간순 정렬
df = df.sort_values(['username', 'timestamp'])

# Impossible Travel 탐지
def detect_impossible_travel(df, speed_threshold=800, distance_threshold=400):
    """Impossible Travel 패턴 탐지"""
    alerts = []
    
    for user, user_logs in df.groupby('username'):
        for i in range(1, len(user_logs)):
            prev = user_logs.iloc[i-1]
            curr = user_logs.iloc[i]
            
            # 위치 정보 확인
            if prev['location'] and curr['location']:
                # 거리 계산
                distance = geodesic(
                    (prev['location']['lat'], prev['location']['lon']),
                    (curr['location']['lat'], curr['location']['lon'])
                ).km
                
                # 시간 차이 계산
                time_diff = (curr['timestamp'] - prev['timestamp']).total_seconds() / 3600
                
                # 속도 계산
                speed = distance / time_diff if time_diff > 0 else 0
                
                # 임계값 초과 확인
                if speed > speed_threshold and distance > distance_threshold:
                    alerts.append({
                        'user': user,
                        'from': prev['location']['city'],
                        'to': curr['location']['city'],
                        'distance_km': distance,
                        'speed_kmh': speed,
                        'time_diff_hours': time_diff
                    })
    
    return alerts

# 실행
alerts = detect_impossible_travel(df)
print(f"🚨 {len(alerts)} 건의 Impossible Travel 감지!")
for alert in alerts:
    print(f"   {alert['user']}: {alert['from']} → {alert['to']} ({alert['distance_km']:.0f}km, {alert['speed_kmh']:.0f} km/h)")
```

### 2. SIEM 쿼리 (Splunk)

```splunk
# Impossible Travel 탐지
index=finlab_nginx status=200 
| geo ip 
| stats values(country) as countries, values(city) as cities, min(_time) as first_login, max(_time) as last_login by username 
| eval duration=(last_login - first_login) / 3600  // 시간 단위
| eval country_count=mvcount(countries)
| where country_count > 2 AND duration < 1
| eval avg_speed=(mvcount(cities) * 1000) / duration  // 단순화 계산
| where avg_speed > 800
| table username, countries, cities, duration, avg_speed
```

---

## 🛡️ 방어 전략

### 1. 강제 2FA

```yaml
# Impossible Travel 감지 시 2FA 요구
- 새로운 국가 로그인: 2FA 필수
- 800km/h 초과 이동: 2FA 필수
- 400km 초과 이동: 2FA 필수
```

### 2. 세션 무효화

```python
# 이전 세션 종료
def invalidate_previous_sessions(user_id, new_location):
    """새로운 위치 로그인 시 이전 세션 종료"""
    sessions = get_user_sessions(user_id)
    
    for session in sessions:
        if session['location'] != new_location:
            session.invalidate()
            send_email(user_id, f"세션이 {session['location']} 에서 종료되었습니다")
```

### 3. 사용자 알림

```python
# 이메일/SMS 알림
def send_impossible_travel_alert(user, from_loc, to_loc, speed):
    """Impossible Travel 알림"""
    message = f"""
    🚨 Impossible Travel 감지!
    
    사용자: {user}
    이동: {from_loc} → {to_loc}
    속도: {speed:.0f} km/h
    
    이 로그인이 본인이 아니라면 비밀번호를 변경해주세요.
    """
    
    send_email(user['email'], "Impossible Travel Alert", message)
    send_sms(user['phone'], f"Impossible Travel: {from_loc} → {to_loc}")
```

### 4. 지리적 제한

```yaml
# 허용 국가 목록
allowed_countries:
  - Korea
  - Japan
  - USA
  
# 허용 국가 외 로그인 차단
```

---

## 📊 실습 시나리오

### Level 1: 기본 시뮬레이션

```bash
# 목표: 3 개 위치에서 30 분 내 로그인
# 도구: curl + X-Forwarded-For
# 제한: 10 분 이내 완료

for loc in Seoul London NewYork; do
  curl -X POST "http://localhost:9007/login" \
    -d "username=admin&password=admin" \
    -H "X-Forwarded-For: 10.x.x.x"
  sleep 600  # 10 분
done
```

### Level 2: GeoIP 기반 탐지

```bash
# 목표: GeoIP 데이터베이스로 탐지 구현
# 도구: Python + GeoIP2
# 제한: 5 분 이내 탐지

python3 impossible_travel_detector.py
```

### Level 3: 실시간 대응

```bash
# 목표: 감지 시 자동 2FA 요구
# 도구: Python + Email/SMS API
# 제한: 30 초 이내 알림

python3 impossible_travel_response.py
```

---

## 📚 추가 학습 자료

### GeoIP 데이터베이스
- [MaxMind GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) - 무료
- [IP2Location](https://www.ip2location.com/) - 무료/유료

### 도구
- [GeoIP2 Python](https://github.com/maxmind/GeoIP2-python) - GeoIP 쿼리
- [pygeoip](https://github.com/appliedsec/pygeoip) - GeoIP 처리

### 참고
- [OWASP Impossible Travel](https://owasp.org/www-project-cheat-sheets/links/Impossible_Travel.html)
- [NIST 800-63B](https://pages.nist.gov/800-63-3/sp800-63b.html) - 디지털 신원 표준

---

*Created: 2026-12-01*  
*Environment: FinLab Docker Compose*  
*MITRE ATT&CK: T1110.001*