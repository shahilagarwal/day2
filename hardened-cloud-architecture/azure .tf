# Hardened Security Groups & NSGs - Session 2.2
# Builds on insecure baseline from Session 2.1
# Security Best Practices: Least privilege, explicit deny, logging enabled

terraform {
  required_providers {
	azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.0"
    }
  }
}

# ============================================
# AZURE NSG (Network Security Group)
# ============================================

resource "azurerm_network_security_group" "web_nsg" {
  name                = "web-tier-nsg"
  location            = var.azure_region
  resource_group_name = var.azure_resource_group

  # Inbound: HTTPS from Internet
  security_rule {
    name                       = "Allow-HTTPS-Inbound"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
    description                = "Allow HTTPS from Internet"
  }

  # Inbound: From App Gateway (if used)
  security_rule {
    name                       = "Allow-AppGateway-Inbound"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "8080"
    source_address_prefix      = "10.0.0.0/16"
    destination_address_prefix = "*"
    description                = "Allow from App Gateway"
  }

  # Outbound: To App Tier
  security_rule {
    name                       = "Allow-AppTier-Outbound"
    priority                   = 100
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "8080"
    source_address_prefix      = "*"
    destination_address_prefix = "10.0.1.0/24"
    description                = "Allow to App Tier"
  }

  # Default Deny All (implicit in Azure, but explicit for documentation)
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
    description                = "Default deny all inbound"
  }

  tags = {
    Environment = "Lab"
    Session     = "2.2"
    Tier        = "Web"
  }
}

resource "azurerm_network_security_group" "db_nsg" {
  name                = "db-tier-nsg"
  location            = var.azure_region
  resource_group_name = var.azure_resource_group

  # Inbound: Only from App Tier
  security_rule {
    name                       = "Allow-AppTier-PostgreSQL"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "5432"
    source_address_prefix      = "10.0.1.0/24"
    destination_address_prefix = "*"
    description                = "Allow PostgreSQL from App Tier"
  }

  # Deny all other inbound
  security_rule {
    name                       = "Deny-All-Other-Inbound"
    priority                   = 4095
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
    description                = "Deny all other inbound traffic"
  }

  tags = {
    Environment = "Lab"
    Session     = "2.2"
    Tier        = "Database"
  }
}
