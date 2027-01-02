# Starter Policy Pack - Azure Non-Compliant Infrastructure Fixture
# Covers all 10 Azure starter policy rules (8 patchable + 2 advisory NSG rules)

resource "azurerm_storage_account" "explicit_bad" {
  name                       = "badstorage01"
  https_traffic_only_enabled = false
  min_tls_version            = "TLS1_0"
}

resource "azurerm_storage_account" "missing_attrs" {
  name = "missingstorage01"
}

resource "azurerm_mssql_server" "explicit_bad" {
  name                = "bad-mssql-srv"
  minimum_tls_version = "1.0"
}

resource "azurerm_mssql_server" "missing_attrs" {
  name = "missing-mssql-srv"
}

resource "azurerm_postgresql_flexible_server" "explicit_bad" {
  name                          = "bad-psql-flex"
  public_network_access_enabled = true
  backup_retention_days         = 3
}

resource "azurerm_postgresql_flexible_server" "missing_attrs" {
  name = "missing-psql-flex"
}

resource "azurerm_key_vault" "explicit_bad" {
  name                       = "bad-kv-01"
  soft_delete_retention_days = 7
  purge_protection_enabled   = false
  enable_rbac_authorization  = false
}

resource "azurerm_key_vault" "missing_attrs" {
  name = "missing-kv-01"
}

resource "azurerm_network_security_group" "explicit_bad" {
  name                = "bad-nsg-01"
  location            = "eastus"
  resource_group_name = "rg-app"

  security_rule {
    name                   = "allow-public-ssh"
    priority               = 100
    direction              = "Inbound"
    access                 = "Allow"
    protocol               = "Tcp"
    source_address_prefix  = "*"
    destination_port_range = "22"
  }

  security_rule {
    name                    = "allow-public-rdp-range"
    priority                = 110
    direction               = "Inbound"
    access                  = "Allow"
    protocol                = "*"
    source_address_prefixes = ["0.0.0.0/0"]
    destination_port_ranges = ["3380-3395"]
  }
}

resource "azurerm_network_security_rule" "explicit_bad_ssh" {
  name                        = "allow-public-ssh-range"
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_address_prefix       = "Internet"
  destination_port_range      = "20-25"
  resource_group_name         = "rg-app"
  network_security_group_name = "bad-nsg-01"
}

resource "azurerm_network_security_rule" "explicit_bad_rdp" {
  name                        = "allow-public-rdp"
  priority                    = 110
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_address_prefix       = "0.0.0.0/0"
  destination_port_range      = "3389"
  resource_group_name         = "rg-app"
  network_security_group_name = "bad-nsg-01"
}

