#!/usr/bin/env python3
"""
FinLab Credential Stuffing Detector
Target: Internet Banking (:9007), Mobile API (:9008), Transfer (:9010), Account (:9011)
Based on: mukul975/Anthropic-Cybersecurity-Skills/hunting-credential-stuffing-attacks
"""

import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from collections import Counter
import json
import sys
import argparse

# FinLab configuration
FINLAB_CONFIG = {
    'target_ports': [9007, 9008, 9010, 9011],
    'time_window_minutes': 10,
    'thresholds': {
        'unique_ips_per_account': 20,
        'success_rate_min': 0.05,
        'concentration_threshold': 0.60,
        'geo_spread_max': 3,
        'user_agent_uniformity': 0.90,
        'password_spray_accounts': 10
    },
    'log_file': '/var/log/nginx/finlab_access.log',
    'output_dir': '/var/log/finlab-detection/'
}

def parse_args():
    parser = argparse.ArgumentParser(description='FinLab Credential Stuffing Detector')
    parser.add_argument('--log-file', type=str, default=FINLAB_CONFIG['log_file'],
                       help='Path to Nginx access log')
    parser.add_argument('--time-window', type=int, default=FINLAB_CONFIG['time_window_minutes'],
                       help='Time window in minutes for analysis')
    parser.add_argument('--output-dir', type=str, default=FINLAB_CONFIG['output_dir'],
                       help='Output directory for reports')
    parser.add_argument('--mode', type=str, choices=['detect', 'shadow', 'live'], default='detect',
                       help='Detection mode')
    return parser.parse_args()

def load_finlab_logs(log_file, time_window_minutes):
    """
    Load and parse FinLab Nginx access logs
    
    Expected log format:
    IP - - [timestamp] "METHOD /path HTTP/1.1" status size "referer" "user-agent"
    """
    print(f"📂 Loading logs from: {log_file}")
    
    try:
        # Read log file with custom parser
        df = pd.read_csv(
            log_file,
            sep=' ',
            engine='python',
            names=['ip', 'ident', 'user', 'timestamp_raw', 'request_raw', 'status', 'size', 'referer', 'user_agent'],
            skipinitialspace=True,
            quotechar='"',
            na_filter=False
        )
        
        # Parse timestamp
        df['timestamp'] = pd.to_datetime(
            df['timestamp_raw'].str.strip('[]'),
            format='%d/%b/%Y:%H:%M:%S %z'
        )
        
        # Filter by time window
        cutoff = datetime.now(tz=df['timestamp'].dt.tz) - timedelta(minutes=time_window_minutes)
        df = df[df['timestamp'] >= cutoff]
        
        # Filter by FinLab target ports
        target_ports_pattern = '|'.join(map(str, FINLAB_CONFIG['target_ports']))
        df = df[df['request_raw'].str.contains(f':({target_ports_pattern})', regex=True, na=False)]
        
        # Extract username from request (if present)
        df['username'] = df['request_raw'].str.extract(r'username=([^&\s]+)', expand=False)
        
        # Filter failed logins (401, 403)
        failed_logins = df[df['status'].isin(['401', '403'])].copy()
        successful_logins = df[df['status'] == '200'].copy()
        
        print(f"✅ Loaded {len(df)} log entries")
        print(f"   - Failed logins: {len(failed_logins)}")
        print(f"   - Successful logins: {len(successful_logins)}")
        
        return df, failed_logins, successful_logins
        
    except FileNotFoundError:
        print(f"❌ Log file not found: {log_file}")
        return None, None, None
    except Exception as e:
        print(f"❌ Error loading logs: {str(e)}")
        return None, None, None

def detect_credential_stuffing(failed_logins, thresholds):
    """
    Detect Credential Stuffing patterns
    
    Methodology:
    - Many IPs trying few accounts (Credential Stuffing)
    - Low success rate across many accounts
    - High concentration from cloud/proxy ASN
    """
    print("\n🔍 Detecting Credential Stuffing patterns...")
    
    if failed_logins is None or failed_logins.empty:
        print("   No failed logins to analyze")
        return []
    
    detections = []
    
    # 1. Unique IPs per account
    print("   Analyzing unique IPs per account...")
    ip_per_account = failed_logins.groupby('username')['ip'].nunique().reset_index()
    ip_per_account.columns = ['username', 'unique_ips']
    
    accounts_under_attack = ip_per_account[
        ip_per_account['unique_ips'] > thresholds['unique_ips_per_account']
    ]
    
    for _, row in accounts_under_attack.iterrows():
        detections.append({
            'type': 'credential_stuffing',
            'username': row['username'],
            'unique_ips': int(row['unique_ips']),
            'severity': 'High' if row['unique_ips'] > 50 else 'Medium',
            'description': f"Account {row['username']} attacked from {row['unique_ips']} unique IPs"
        })
    
    print(f"   Found {len(accounts_under_attack)} accounts under attack")
    
    # 2. Success rate analysis
    print("   Analyzing success rates...")
    if len(failed_logins) > 0:
        total_attempts = len(failed_logins) + len(successful_logins) if 'successful_logins' in globals() else len(failed_logins)
        success_rate = len(successful_logins) / total_attempts if total_attempts > 0 else 0
        
        if success_rate < thresholds['success_rate_min']:
            detections.append({
                'type': 'low_success_rate',
                'success_rate': float(success_rate),
                'severity': 'Medium',
                'description': f"Overall success rate {success_rate:.2%} below threshold {thresholds['success_rate_min']:.2%}"
            })
    
    # 3. Password spray detection
    print("   Detecting password spray patterns...")
    spray_analysis = failed_logins.groupby(['ip', 'user_agent'])['username'].nunique().reset_index()
    spray_analysis.columns = ['ip', 'user_agent', 'accounts']
    
    sprays = spray_analysis[spray_analysis['accounts'] > thresholds['password_spray_accounts']]
    
    for _, row in sprays.iterrows():
        detections.append({
            'type': 'password_spray',
            'ip': row['ip'],
            'accounts_targeted': int(row['accounts']),
            'user_agent': str(row['user_agent'])[:100],
            'severity': 'High' if row['accounts'] > 20 else 'Medium',
            'description': f"IP {row['ip']} targeting {row['accounts']} accounts with same user-agent"
        })
    
    print(f"   Found {len(sprays)} password spray patterns")
    
    return detections

def detect_geo_anomalies(df, thresholds):
    """
    Detect geographic anomalies (simplified - requires GeoIP database)
    
    Methodology:
    - Multiple countries in short time window
    - Impossible travel speeds
    """
    print("\n🌍 Detecting geographic anomalies...")
    
    if df is None or df.empty:
        return []
    
    detections = []
    
    # Simplified geo detection (in production, use GeoIP2)
    # For now, detect high IP concentration
    ip_concentration = df['ip'].value_counts()
    total_requests = len(df)
    
    top_ips = ip_concentration.head(10)
    concentration = top_ips.sum() / total_requests if total_requests > 0 else 0
    
    if concentration > thresholds['concentration_threshold']:
        detections.append({
            'type': 'ip_concentration',
            'concentration': float(concentration),
            'severity': 'Medium',
            'description': f"Top 10 IPs account for {concentration:.2%} of traffic (threshold: {thresholds['concentration_threshold']:.2%})"
        })
    
    return detections

def detect_user_agent_uniformity(df, thresholds):
    """
    Detect uniform user-agent patterns (bot behavior)
    """
    print("\n🤖 Detecting user-agent uniformity...")
    
    if df is None or df.empty:
        return []
    
    detections = []
    
    ua_counts = df['user_agent'].value_counts()
    total_requests = len(df)
    
    top_ua = ua_counts.iloc[0] if len(ua_counts) > 0 else 0
    uniformity = top_ua / total_requests if total_requests > 0 else 0
    
    if uniformity > thresholds['user_agent_uniformity']:
        detections.append({
            'type': 'user_agent_uniformity',
            'uniformity': float(uniformity),
            'top_user_agent': str(ua_counts.index[0])[:100] if len(ua_counts) > 0 else 'N/A',
            'severity': 'Medium',
            'description': f"Top user-agent accounts for {uniformity:.2%} of requests (threshold: {thresholds['user_agent_uniformity']:.2%})"
        })
    
    return detections

def generate_report(detections, output_dir, mode):
    """
    Generate detection report
    """
    print(f"\n📊 Generating report...")
    
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    report_file = f"{output_dir}/finlab_stuffing_report_{timestamp}.json"
    
    report = {
        'timestamp': datetime.now().isoformat(),
        'mode': mode,
        'total_detections': len(detections),
        'severity_breakdown': {
            'Critical': len([d for d in detections if d.get('severity') == 'Critical']),
            'High': len([d for d in detections if d.get('severity') == 'High']),
            'Medium': len([d for d in detections if d.get('severity') == 'Medium']),
            'Low': len([d for d in detections if d.get('severity') == 'Low'])
        },
        'detections': detections
    }
    
    try:
        with open(report_file, 'w') as f:
            json.dump(report, f, indent=2, default=str)
        print(f"✅ Report saved to: {report_file}")
    except Exception as e:
        print(f"❌ Error saving report: {str(e)}")
    
    return report

def main():
    args = parse_args()
    
    print("=" * 60)
    print("FinLab Credential Stuffing Detector")
    print("=" * 60)
    print(f"Mode: {args.mode}")
    print(f"Time Window: {args.time_window} minutes")
    print(f"Target Ports: {', '.join(map(str, FINLAB_CONFIG['target_ports']))}")
    print("=" * 60)
    
    # Load logs
    df, failed_logins, successful_logins = load_finlab_logs(
        args.log_file, 
        args.time_window
    )
    
    if df is None:
        sys.exit(1)
    
    # Run detections
    all_detections = []
    
    # Credential Stuffing
    stuffing_detections = detect_credential_stuffing(failed_logins, FINLAB_CONFIG['thresholds'])
    all_detections.extend(stuffing_detections)
    
    # Geographic anomalies
    geo_detections = detect_geo_anomalies(df, FINLAB_CONFIG['thresholds'])
    all_detections.extend(geo_detections)
    
    # User-agent uniformity
    ua_detections = detect_user_agent_uniformity(df, FINLAB_CONFIG['thresholds'])
    all_detections.extend(ua_detections)
    
    # Summary
    print("\n" + "=" * 60)
    print("DETECTION SUMMARY")
    print("=" * 60)
    print(f"Total Detections: {len(all_detections)}")
    print(f"  - Critical: {len([d for d in all_detections if d.get('severity') == 'Critical'])}")
    print(f"  - High: {len([d for d in all_detections if d.get('severity') == 'High'])}")
    print(f"  - Medium: {len([d for d in all_detections if d.get('severity') == 'Medium'])}")
    print(f"  - Low: {len([d for d in all_detections if d.get('severity') == 'Low'])}")
    print("=" * 60)
    
    # Generate report
    report = generate_report(all_detections, args.output_dir, args.mode)
    
    # Exit code based on severity
    if any(d.get('severity') in ['Critical', 'High'] for d in all_detections):
        sys.exit(2)  # High severity detected
    elif all_detections:
        sys.exit(1)  # Medium/Low severity detected
    else:
        sys.exit(0)  # No detections

if __name__ == '__main__':
    main()
