# Hardened Security Groups & NSGs - Session 2.2
# Builds on insecure baseline from Session 2.1
# Security Best Practices: Least privilege, explicit deny, logging enabled

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

# ============================================
# AWS SECURITY GROUPS (Stateful)
# ============================================

# Web Tier Security Group
resource "aws_security_group" "web_tier" {
  name        = "web-tier-sg"
  description = "Security group for web tier instances"
  vpc_id      = var.aws_vpc_id

  # Inbound: Only HTTPS from Internet (via ALB)
  ingress {
    description = "HTTPS from ALB"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"] # Restrict to VPC only, not 0.0.0.0/0
  }

  # Inbound: HTTP from ALB only (for redirect)
  ingress {
    description = "HTTP from ALB"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }

  # Outbound: Only to App Tier
  egress {
    description = "To App Tier"
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = [var.aws_private_subnet_cidr]
  }

  # Outbound: HTTPS for updates (restricted)
  egress {
    description = "HTTPS for updates"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name        = "Web-Tier-SG"
    Environment = "Lab"
    Session     = "2.2"
    Tier        = "Web"
  }
}

# App Tier Security Group
resource "aws_security_group" "app_tier" {
  name        = "app-tier-sg"
  description = "Security group for application tier"
  vpc_id      = var.aws_vpc_id

  # Inbound: Only from Web Tier
  ingress {
    description     = "From Web Tier"
    from_port       = 8080
    to_port         = 8080
    protocol        = "tcp"
    security_groups = [aws_security_group.web_tier.id]
  }

  # Outbound: Only to Database Tier
  egress {
    description     = "To DB Tier"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.db_tier.id]
  }

  tags = {
    Name        = "App-Tier-SG"
    Environment = "Lab"
    Session     = "2.2"
    Tier        = "App"
  }
}

# Database Tier Security Group
resource "aws_security_group" "db_tier" {
  name        = "db-tier-sg"
  description = "Security group for database tier"
  vpc_id      = var.aws_vpc_id

  # Inbound: Only from App Tier
  ingress {
    description     = "From App Tier"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.app_tier.id]
  }

  # No outbound needed for RDS (managed service)
  # AWS handles this internally

  tags = {
    Name        = "DB-Tier-SG"
    Environment = "Lab"
    Session     = "2.2"
    Tier        = "Database"
  }
}

# ============================================
# AWS NETWORK ACLS (Stateless)
# ============================================

resource "aws_network_acl" "main" {
  vpc_id     = var.aws_vpc_id
  subnet_ids = [var.aws_public_subnet_id, var.aws_private_subnet_id]

  tags = {
    Name = "Main-NACL"
  }
}

# Rule 100: Allow inbound HTTPS
resource "aws_network_acl_rule" "https_inbound" {
  network_acl_id = aws_network_acl.main.id
  rule_number    = 100
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = 443
  to_port        = 443
}

# Rule 110: Allow inbound ephemeral ports (return traffic)
resource "aws_network_acl_rule" "ephemeral_inbound" {
  network_acl_id = aws_network_acl.main.id
  rule_number    = 110
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = 1024
  to_port        = 65535
}

# Rule 100: Allow outbound HTTPS
resource "aws_network_acl_rule" "https_outbound" {
  network_acl_id = aws_network_acl.main.id
  rule_number    = 100
  egress         = true
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = 443
  to_port        = 443
}

# Rule 110: Allow outbound ephemeral ports
resource "aws_network_acl_rule" "ephemeral_outbound" {
  network_acl_id = aws_network_acl.main.id
  rule_number    = 110
  egress         = true
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = 1024
  to_port        = 65535
}

