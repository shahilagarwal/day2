#!/usr/bin/env python3
"""
VPC Flow Log Analyzer
Parses CloudWatch flow logs to identify suspicious traffic patterns
"""
import boto3
import json
import sys
import argparse
from datetime import datetime, timedelta
from typing import Dict, List, Any
from collections import defaultdict

class FlowLogAnalyzer:
    def __init__(self, log_group_name: str, region: str = 'us-east-1'):
        self.log_group = log_group_name
        self.client = boto3.client('logs', region_name=region)
        self.findings = []
        
    def query_flow_logs(self, hours: int = 24) -> List[Dict]:
        """Query flow logs from CloudWatch Insights"""
        end_time = int(datetime.now().timestamp() * 1000)
        start_time = int((datetime.now() - timedelta(hours=hours)).timestamp() * 1000)
        
        query = """
        fields @timestamp, srcAddr, dstAddr, srcPort, dstPort, protocol, action, bytes
        | filter action = 'REJECT'
        | stats count() as rejectCount by srcAddr, dstPort
        | sort rejectCount desc
        | limit 20
        """
        
        try:
            response = self.client.start_query(
                logGroupName=self.log_group,
                startTime=start_time,
                endTime=end_time,
                queryString=query
            )
            
            query_id = response['queryId']
            
            # Wait for query to complete
            while True:
                status = self.client.get_query_results(queryId=query_id)
                if status['status'] == 'Complete':
                    return status['results']
                elif status['status'] in ['Failed', 'Cancelled']:
                    print(f"❌ Query failed: {status['status']}")
                    return []
                time.sleep(2)
                
        except Exception as e:
            print(f"❌ Error querying flow logs: {e}")
            return []
    
    def analyze_rejected_traffic(self, results: List[Dict]) -> List[str]:
        """Analyze rejected traffic for security concerns"""
        findings = []
        
        for row in results:
            src_ip = None
            dst_port = None
            reject_count = None
            
            for field in row:
                if field['field'] == 'srcAddr':
                    src_ip = field['value']
                elif field['field'] == 'dstPort':
                    dst_port = field['value']
                elif field['field'] == 'rejectCount':
                    reject_count = field['value']
            
            if src_ip and dst_port and reject_count:
                # Check for high-risk ports
                high_risk_ports = ['22', '23', '3389', '3306', '5432', '1433']
                if dst_port in high_risk_ports and int(reject_count) > 10:
                    findings.append(
                        f"🔴 HIGH: {reject_count} rejected connections to port {dst_port} "
                        f"from {src_ip} (Potential scan/attack)"
                    )
                elif int(reject_count) > 100:
                    findings.append(
                        f"🟡 MEDIUM: {reject_count} rejected connections from {src_ip} "
                        f"(Possible misconfiguration or scan)"
                    )
        
        return findings
    
    def generate_report(self, findings: List[str]) -> str:
        """Generate analysis report"""
        timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        report_name = f"flow_log_analysis_{timestamp}.txt"
        
        with open(report_name, 'w', encoding='utf-8') as f:
            f.write(f"VPC Flow Log Analysis Report\n")
            f.write(f"============================\n")
            f.write(f"Log Group: {self.log_group}\n")
            f.write(f"Analysis Time: {datetime.now().isoformat()}\n\n")
            
            if not findings:
                f.write("✅ No suspicious rejected traffic detected\n")
            else:
                f.write(f"Found {len(findings)} security concern(s):\n\n")
                for finding in findings:
                    f.write(f"- {finding}\n")
        
        return report_name

def main():
    parser = argparse.ArgumentParser(description='VPC Flow Log Analyzer')
    parser.add_argument('--log-group', required=True, help='CloudWatch Log Group name')
    parser.add_argument('--region', default='us-east-1', help='AWS Region')
    parser.add_argument('--hours', type=int, default=24, help='Hours of logs to analyze')
    parser.add_argument('--output', help='Save report to file')
    
    args = parser.parse_args()
    
    print(f"🔍 Analyzing VPC Flow Logs: {args.log_group}")
    print("=" * 60)
    
    analyzer = FlowLogAnalyzer(args.log_group, args.region)
    results = analyzer.query_flow_logs(args.hours)
    
    if not results:
        print("⚠️  No flow log data found or query failed")
        sys.exit(1)
    
    findings = analyzer.analyze_rejected_traffic(results)
    
    if not findings:
        print("✅ No suspicious rejected traffic detected")
    else:
        print(f"⚠️  Found {len(findings)} security concern(s):")
        for finding in findings:
            print(f"  {finding}")
    
    report_file = args.output if args.output else analyzer.generate_report(findings)
    print(f"📝 Full report saved to: {report_file}")

if __name__ == '__main__':
    import time
    main()
