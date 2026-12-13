#!/system/bin/sh
# Magisk / KernelSU 安装时回调（此时模块文件已解压到 $MODPATH）

# 告诉 KernelSU：这个模块可以不重启直接生效。
# 新版本目录替换完成后，ksud 会执行 hotinstall.sh（重启 ksv-agent）。
export MODULE_HOT_INSTALL_REQUEST=true
export MODULE_HOT_RUN_SCRIPT=hotinstall.sh

ui_print "- 调一下权限"

# 解压后的默认权限一律是 0644，agent 和脚本要放开执行位
if type set_perm >/dev/null 2>&1; then
  set_perm_recursive "$MODPATH" 0 0 0755 0644
  set_perm "$MODPATH/service.sh" 0 0 0755
  set_perm "$MODPATH/hotinstall.sh" 0 0 0755
  set_perm "$MODPATH/action.sh" 0 0 0755
  [ -f "$MODPATH/bin/ksv-agent" ] && set_perm "$MODPATH/bin/ksv-agent" 0 0 0755
else
  chmod 0755 "$MODPATH/service.sh" "$MODPATH/hotinstall.sh" "$MODPATH/action.sh" "$MODPATH/bin/ksv-agent" 2>/dev/null
fi

ui_print "- 重启后自己就起来了"
