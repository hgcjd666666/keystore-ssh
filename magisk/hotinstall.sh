#!/system/bin/sh
# ======================================================================
#  KeystoreSSH :: 热安装钩子
#
#  KernelSU 热安装时由 ksud 调用（customize.sh 里用
#  MODULE_HOT_RUN_SCRIPT 请求）。此时 /data/adb/modules/keystore-ssh
#  已经是新版本，但还在跑的 ksv-agent 持有旧二进制的 inode，不重启就
#  一直是老代码。KernelSU 不会替模块停旧进程，所以这里自己停、自己拉。
#
#  只在原本就在运行时重启；原本停着就什么都不做，免得把用户手动停掉的
#  服务又拉起来。输出会显示在 KernelSU 的安装界面里。
# ======================================================================

MODDIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
[ -n "$MODDIR" ] && [ -f "$MODDIR/bin/ksv-agent" ] || MODDIR="/data/adb/modules/keystore-ssh"

SOCK="/tmp/ksv-agent.sock"
LOG="/tmp/ksv-agent.log"

agent_pids() {
    pidof ksv-agent 2>/dev/null || pgrep -f 'bin/ksv-agent' 2>/dev/null
}

OLD="$(agent_pids)"
if [ -z "$OLD" ]; then
    echo "- ksv-agent 原本未运行，跳过重启"
    exit 0
fi

kill $OLD 2>/dev/null
i=0
while [ -n "$(agent_pids)" ] && [ "$i" -lt 30 ]; do
    sleep 0.1
    i=$((i + 1))
done

# 还赖着就强杀（此时旧进程可能卡在 socket 上）
LEFT="$(agent_pids)"
[ -n "$LEFT" ] && kill -9 $LEFT 2>/dev/null

if [ ! -x "$MODDIR/bin/ksv-agent" ]; then
    echo "！$MODDIR/bin/ksv-agent 不存在或不可执行"
    exit 0
fi

setsid "$MODDIR/bin/ksv-agent" -s "$SOCK" -l "$LOG" --lock >/dev/null 2>&1 &
sleep 0.3

NEW="$(agent_pids)"
if [ -n "$NEW" ]; then
    echo "- ksv-agent 已切换到新版本（pid $NEW）"
else
    echo "！新版本启动后没有存活，看 $LOG"
fi

exit 0
