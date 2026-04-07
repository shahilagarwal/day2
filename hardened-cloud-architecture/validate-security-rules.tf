#!/usr/bin/env python3
"""
Security Group & NSG Rule Validator
Validates firewall rules against security best practices
Supports both AWS Security Groups and Azure NSGs
"""
import json
import sys
import argparse
from typing import Dict, List, Any
from datetime import datetime

# High-risk ports that should never be open to 0.0.0.0/0
HIGH_RISK_PORTS = {
    22: 'SSH',
    23: 'Telnet',
    3389: 'RDP',
    3306: 'MySQL',
    5432: 'PostgreSQL',
    1433: 'MSSQL',
    27017: 'MongoDB',
    6379: 'Redis',
    9200: 'Elasticsearch',
    5672: 'RabbitMQ'
}

# Ports that are generally safe for public access
SAFE_PUBLIC_PORTS = [80, 443]

class SecurityRuleValidator:
    def __init__(self, platform: str):
        self.platform = platform.lower()
        self.findings = []
        self.score = 100

    def load_rules(self, file_path: str) -> Dict:
        """Load security rules from JSON file"""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except FileNotFoundError:
            print(f"❌ Error: Rules file '{file_path}' not found")
            sys.exit(1)
        except json.JSONDecodeError as e:
            print(f"❌ Error: Invalid JSON format - {e}")
            sys.exit(1)

    def validate_aws_sg(self, rules: Dict) -> List[str]:
        """Validate AWS Security Group rules"""
        findings = []
        
        for sg_name, sg_rules in rules.get('security_groups', {}).items():
            ingress_rules = sg_rules.get('ingress', [])
            
            for rule in ingress_rules:
                cidr_blocks = rule.get('cidr_blocks', [])
                from_port = rule.get('from_port', 0)
                to_port = rule.get('to_port', 65535)
                
                # Check for 0.0.0.0/0 with high-risk ports
                if '0.0.0.0/0' in cidr_blocks:
                    for port in range(from_port, min(to_port + 1, from_port + 100)):
                        if port in HIGH_RISK_PORTS:
                            findings.append(
                                f"🔴 CRITICAL [{sg_name}]: High-risk port {port} "
                                f"({HIGH_RISK_PORTS[port]}) open to 0.0.0.0/0"
                            )
                            self.score -= 25
                    
                    # Check for all ports open
                    if from_port == 0 and to_port == 65535:
                        findings.append(
                            f"🔴 CRITICAL [{sg_name}]: All ports (0-65535) open to 0.0.0.0/0"
                        )
                        self.score -= 30
                
                # Check for missing description
                if not rule.get('description'):
                    findings.append(
                        f"🟡 MEDIUM [{sg_name}]: Rule missing description "
                        f"(port {from_port}-{to_port})"
                    )
                    self.score -= 5
        
        return findings

    def validate_azure_nsg(self, rules: Dict) -> List[str]:
        """Validate Azure NSG rules"""
        findings = []
        
        for nsg_name, nsg_rules in rules.get('network_security_groups', {}).items():
            security_rules = nsg_rules.get('security_rules', [])
            
            for rule in security_rules:
                if rule.get('access') != 'Allow':
                    continue
                
                source_prefix = rule.get('source_address_prefix', '*')
                dest_port = rule.get('destination_port_range', '*')
                priority = rule.get('priority', 1000)
                
                # Check for wildcard source with high-risk ports
                if source_prefix in ['*', '0.0.0.0/0']:
                    try:
                        port = int(dest_port)
                        if port in HIGH_RISK_PORTS:
                            findings.append(
                                f"🔴 CRITICAL [{nsg_name}]: High-risk port {port} "
                                f"({HIGH_RISK_PORTS[port]}) open to Internet"
                            )
                            self.score -= 25
                    except (ValueError, TypeError):
                        # Port range or wildcard
                        if dest_port == '*':
                            findings.append(
                                f"🔴 CRITICAL [{nsg_name}]: All ports open to Internet"
                            )
                            self.score -= 30
                
                # Check for low priority (high risk of being overridden)
                if priority > 4000 and rule.get('access') == 'Allow':
                    findings.append(
                        f"🟡 MEDIUM [{nsg_name}]: Allow rule with low priority "
                        f"({priority}) may be overridden"
                    )
                    self.score -= 5
        
        return findings

    def generate_report(self, findings: List[str], filename: str) -> str:
        """Generate validation report"""
        timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        report_name = f"security_validation_{timestamp}.txt"
        
        with open(report_name, 'w', encoding='utf-8') as f:
            f.write(f"Security Rule Validation Report\n")
            f.write(f"================================\n")
            f.write(f"File: {filename}\n")
            f.write(f"Platform: {self.platform.upper()}\n")
            f.write(f"Security Score: {self.score}/100\n")
            f.write(f"Date: {datetime.now().isoformat()}\n\n")
            
            if not findings:
                f.write("✅ No critical security issues detected\n")
            else:
                f.write(f"Found {len(findings)} issue(s):\n\n")
                for finding in findings:
                    f.write(f"- {finding}\n")
        
        return report_name

def main():
    parser = argparse.ArgumentParser(
        description='Security Group & NSG Rule Validator'
    )
    parser.add_argument(
        '--rules', required=True, help='Path to rules JSON file'
    )
    parser.add_argument(
        '--platform', choices=['aws', 'azure'], required=True,
        help='Cloud platform'
    )
    parser.add_argument(
        '--output', help='Optional: Save report to file'
    )
    parser.add_argument(
        '--verbose', action='store_true', help='Show detailed output'
    )
    
    args = parser.parse_args()
    
    validator = SecurityRuleValidator(args.platform)
    rules = validator.load_rules(args.rules)
    
    print(f"🔍 Validating {args.platform.upper()} security rules: {args.rules}")
    print("=" * 60)
    
    if args.platform == 'aws':
        findings = validator.validate_aws_sg(rules)
    elif args.platform == 'azure':
        findings = validator.validate_azure_nsg(rules)
    
    if not findings:
        print("✅ No critical security issues detected")
        print(f"🏆 Security Score: {validator.score}/100")
    else:
        print(f"⚠️ Found {len(findings)} issue(s):")
        for finding in findings:
            print(f"  {finding}")
        print(f"📉 Security Score: {validator.score}/100")
    
    report_file = args.output if args.output else validator.generate_report(
        findings, args.rules
    )
    print(f"📝 Full report saved to: {report_file}")

if __name__ == '__main__':
    main()
