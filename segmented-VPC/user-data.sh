#!/bin/bash
# Bastion Host Hardening Script
# Runs on first boot to secure the bastion instance

set -e

echo "🔐 Starting Bastion Host Hardening..."

# Update system packages
yum update -y

# Install security tools
yum install -y fail2ban awslogs aws-cli

# Configure fail2ban for SSH protection
cat > /etc/fail2ban/jail.local <<EOF
[sshd]
enabled = true
bantime = 3600
findtime = 600
maxretry = 3
EOF

# Start and enable fail2ban
systemctl enable fail2ban
systemctl start fail2ban

# Configure SSH hardening
cat > /etc/ssh/sshd_config.d/hardening.conf <<EOF
# SSH Hardening Configuration
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
X11Forwarding no
MaxAuthTries 3
ClientAliveInterval 300
ClientAliveCountMax 2
AllowTcpForwarding yes
AllowAgentForwarding no
PermitTunnel no
EOF

# Restart SSH service
systemctl restart sshd

# Configure CloudWatch Logs agent
cat > /var/awslogs/etc/awslogs.conf <<EOF
[general]
state_file = /var/awslogs/state/agent-state

[/var/log/secure]
log_group_name = /aws/bastion/secure
log_stream_name = {instance_id}/secure
file = /var/log/secure

[/var/log/bastion-access.log]
log_group_name = /aws/bastion/access
log_stream_name = {instance_id}/access
file = /var/log/bastion-access.log
EOF

# Start AWS Logs agent
systemctl enable awslogsd
systemctl start awslogsd

# Create bastion access logging script
cat > /usr/local/bin/log-bastion-session.sh <<'SCRIPT'
#!/bin/bash
# Log bastion session activity
echo "$(date -Iseconds) - User: $USER - From: $SSH_CONNECTION - Command: $SSH_ORIGINAL_COMMAND" >> /var/log/bastion-access.log
SCRIPT

chmod +x /usr/local/bin/log-bastion-session.sh

# Add to bashrc for all users
echo "PROMPT_COMMAND='/usr/local/bin/log-bastion-session.sh'" >> /etc/bashrc

# Disable unnecessary services
systemctl disable rpcbind
systemctl stop rpcbind

# Set secure file permissions
chmod 600 /etc/ssh/sshd_config.d/hardening.conf

echo "✅ Bastion Host Hardening Complete"
