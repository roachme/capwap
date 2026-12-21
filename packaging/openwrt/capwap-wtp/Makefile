include $(TOPDIR)/rules.mk

PKG_NAME:=capwap-wtp
PKG_VERSION:=$(strip $(shell cat $(CURDIR)/../../../VERSION 2>/dev/null || echo 0.1.0))
PKG_RELEASE:=1

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk

define Package/capwap-wtp
  SECTION:=net
  CATEGORY:=Network
  TITLE:=CAPWAP WTP Daemon and libcapwap
  DEPENDS:=+libopenssl +libubus +libubox +libuci
endef

define Build/Prepare
    mkdir -p $(PKG_BUILD_DIR)
    $(CP) $(CURDIR)/../../../VERSION $(PKG_BUILD_DIR)/
    $(CP) $(CURDIR)/../../../version.mk $(PKG_BUILD_DIR)/
    $(CP) $(CURDIR)/../../../libcapwap $(PKG_BUILD_DIR)/
    $(CP) $(CURDIR)/../../../common_os $(PKG_BUILD_DIR)/
    $(CP) $(CURDIR)/../../../wtp $(PKG_BUILD_DIR)/
endef

define Build/Compile
    $(MAKE) -C $(PKG_BUILD_DIR)/libcapwap \
            CC="$(TARGET_CC)" AR="$(TARGET_AR)" \
            CFLAGS="$(TARGET_CFLAGS) -I$(PKG_BUILD_DIR)/libcapwap/include"
    $(MAKE) -C $(PKG_BUILD_DIR)/wtp \
            CC="$(TARGET_CC)" \
            CFLAGS="$(TARGET_CFLAGS) -I$(PKG_BUILD_DIR)/libcapwap/include" \
            LDFLAGS="$(TARGET_LDFLAGS) -L$(PKG_BUILD_DIR)/libcapwap -lcapwap"
endef

define Package/capwap-wtp/install
    $(INSTALL_DIR) $(1)/usr/sbin
    $(INSTALL_BIN) $(PKG_BUILD_DIR)/wtp/wtp $(1)/usr/sbin/wtp
    $(INSTALL_DIR) $(1)/usr/lib
    $(CP) $(PKG_BUILD_DIR)/libcapwap/libcapwap.so* $(1)/usr/lib/ 2>/dev/null || true
    $(INSTALL_DIR) $(1)/etc/init.d
    $(INSTALL_BIN) ./files/openwrt-wtp.sh $(1)/etc/init.d/capwap-wtp
endef

$(eval $(call BuildPackage,capwap-wtp))
