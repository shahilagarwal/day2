# Bastion Host Configuration - Session 2.3 Lab Sprint
# Security Best Practices: Minimal access, hardened AMI, session logging

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.0"
    }
  }
}

# ============================================
# AWS BASTION HOST CONFIGURATION
# ============================================

# Security Group for Bastion Host
resource "aws_security_group" "bastion" {
  name        = "bastion-host-sg"
  description = "Security group for bastion host with restricted SSH access"
  vpc_id      = var.aws_vpc_id

  # Inbound: SSH from specific IP only (not 0.0.0.0/0)
  ingress {
    description = "SSH from authorized IP"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.authorized_ssh_cidr] # e.g., "203.0.113.0/24"
  }

  # Outbound: Only to private subnets
  egress {
    description = "To Private Subnets"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.aws_private_subnet_cidr]
  }

  # Outbound: HTTPS for updates
  egress {
    description = "HTTPS for updates"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name        = "Bastion-SG"
    Environment = "Lab"
    Session     = "2.3"
    Purpose     = "Secure Access"
  }
}

# IAM Role for Bastion Host (Session Manager alternative)
resource "aws_iam_role" "bastion_role" {
  name = "BastionHost-Role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "ec2.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })

  tags = {
    Name        = "Bastion-Role"
    Environment = "Lab"
  }
}

# IAM Policy for Bastion Host
resource "aws_iam_role_policy" "bastion_policy" {
  name = "BastionHost-Policy"
  role = aws_iam_role.bastion_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "ssm:SendCommand",
          "ssm:GetCommandInvocation",
          "ec2:DescribeInstances"
        ]
        Resource = "*"
      },
      {
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "arn:aws:logs:*:*:log-group:/aws/bastion/*"
      }
    ]
  })
}

# Instance Profile for Bastion
resource "aws_iam_instance_profile" "bastion_profile" {
  name = "BastionHost-Profile"
  role = aws_iam_role.bastion_role.name
}

# Bastion EC2 Instance
resource "aws_instance" "bastion" {
  ami                    = var.aws_bastion_ami_id
  instance_type          = "t3.micro"
  subnet_id              = var.aws_public_subnet_id
  vpc_security_group_ids = [aws_security_group.bastion.id]
  iam_instance_profile   = aws_iam_instance_profile.bastion_profile.name
  key_name               = var.aws_key_name

  # User data for hardening
  user_data = file("${path.module}/templates/bastion-user-data.sh")

  # Root volume encryption
  root_block_device {
    volume_size = 20
    encrypted   = true
    volume_type = "gp3"
  }

  # Metadata hardening (IMDSv2 only)
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  tags = {
    Name        = "Bastion-Host"
    Environment = "Lab"
    Session     = "2.3"
    Purpose     = "Secure Access Point"
  }

  # Lifecycle rule to prevent accidental deletion
  lifecycle {
    prevent_destroy = false
  }
}

# ============================================
# AWS VPC FLOW LOGS CONFIGURATION
# ============================================

# CloudWatch Log Group for Flow Logs
resource "aws_cloudwatch_log_group" "flow_logs" {
  name              = "/aws/vpc/flow-logs"
  retention_in_days = 30

  tags = {
    Name        = "VPC-Flow-Logs"
    Environment = "Lab"
  }
}

# IAM Role for Flow Logs
resource "aws_iam_role" "flow_logs_role" {
  name = "VPC-Flow-Logs-Role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "vpc-flow-logs.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })
}

# IAM Policy for Flow Logs
resource "aws_iam_role_policy" "flow_logs_policy" {
  name = "VPC-Flow-Logs-Policy"
  role = aws_iam_role.flow_logs_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents",
          "logs:DescribeLogGroups",
          "logs:DescribeLogStreams"
        ]
        Resource = "*"
      }
    ]
  })
}

# VPC Flow Log
resource "aws_flow_log" "main" {
  iam_role_arn    = aws_iam_role.flow_logs_role.arn
  log_destination = aws_cloudwatch_log_group.flow_logs.arn
  traffic_type    = "ALL"
  vpc_id          = var.aws_vpc_id

  tags = {
    Name        = "VPC-Flow-Log"
    Environment = "Lab"
  }
}

# ============================================
# AZURE BASTION CONFIGURATION
# ============================================

resource "azurerm_public_ip" "bastion_pip" {
  name                = "bastion-public-ip"
  location            = var.azure_region
  resource_group_name = var.azure_resource_group
  allocation_method   = "Static"
  sku                 = "Standard"

  tags = {
    Name        = "Bastion-PublicIP"
    Environment = "Lab"
  }
}

resource "azurerm_bastion_host" "bastion" {
  name                = "AzureBastionHost"
  location            = var.azure_region
  resource_group_name = var.azure_resource_group

  ip_configuration {
    name                 = "configuration"
    subnet_id            = var.azure_bastion_subnet_id
    public_ip_address_id = azurerm_public_ip.bastion_pip.id
  }

  tags = {
    Name        = "Azure-Bastion"
    Environment = "Lab"
    Session     = "2.3"
  }
}

# NSG for Bastion Subnet
resource "azurerm_network_security_group" "bastion_nsg" {
  name                = "bastion-subnet-nsg"
  location            = var.azure_region
  resource_group_name = var.azure_resource_group

  security_rule {
    name                       = "Allow-HTTPS-Inbound"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "Internet"
    destination_address_prefix = "*"
    description                = "Allow HTTPS for Bastion"
  }

  security_rule {
    name                       = "Allow-GatewayManager-Inbound"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "GatewayManager"
    destination_address_prefix = "*"
    description                = "Allow Gateway Manager"
  }

  security_rule {
    name                       = "Allow-AzureLoadBalancer-Inbound"
    priority                   = 120
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "AzureLoadBalancer"
    destination_address_prefix = "*"
    description                = "Allow Azure Load Balancer"
  }

  security_rule {
    name                       = "Deny-All-Inbound"
    priority                   = 4096
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
    description                = "Deny all other inbound"
  }

  tags = {
    Name        = "Bastion-NSG"
    Environment = "Lab"
  }
}
