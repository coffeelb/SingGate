# Copyright (C) 2026 COFFEELB
# SPDX-License-Identifier: GPL-3.0-only
#
# SingGate - minimal LuCI app for sing-box: service control + raw JSON config editor

include $(TOPDIR)/rules.mk

PKG_VERSION:=0.3.5
PKG_RELEASE:=12
PKG_LICENSE:=GPL-3.0-only
PKG_LICENSE_FILES:=LICENSE
PKG_PO_VERSION:=$(PKG_VERSION)-r$(PKG_RELEASE)

LUCI_TITLE:=SingGate - minimal sing-box service control and JSON config editor
LUCI_DEPENDS:=+luci-base +luci-app-firewall +sing-box +kmod-tun +kmod-nft-tproxy +kmod-nft-socket +firewall4 +ca-bundle
LUCI_PKGARCH:=all

include $(TOPDIR)/feeds/luci/luci.mk

define Package/luci-app-singgate/conffiles
/etc/config/singgate
/etc/singgate/
endef

# call BuildPackage - OpenWrt buildroot signature
