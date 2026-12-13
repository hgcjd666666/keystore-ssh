#!/system/bin/sh
# KernelSU/Magisk Action entry: tap without args to toggle the module agent.

MODDIR="${MODDIR:-$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd)}"
BIN="$MODDIR/bin/ksv-agent"
PIDFILE="$MODDIR/ksv-agent.pid"
LOCKFILE="$MODDIR/action.lock"
SOCK="/tmp/ksv-agent.sock"
LOG="/tmp/ksv-agent.log"

if [ -z "$MODDIR" ] || [ ! -x "$BIN" ]; then
    echo "ksv-agent 不存在或不可执行: $BIN"
    exit 1
fi

# Keep the lock inode permanently. The background agent must not inherit fd 9.
exec 9>"$LOCKFILE" || { echo "无法打开 Action 锁文件"; exit 1; }
flock -x -n 9 || { echo "另一个 Action 正在运行"; exit 1; }
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

pid_is_ours() {
    pid="$1"
    case "$pid" in ''|*[!0-9]*) return 1 ;; esac
    [ -r "/proc/$pid/cmdline" ] || return 1
    cmd0="$( { tr '\000' '\n' < "/proc/$pid/cmdline" | sed -n '1p'; } 2>/dev/null)"
    [ "$cmd0" = "$BIN" ]
}

read_pid() {
    [ -r "$PIDFILE" ] || return 1
    read AGENT_PID < "$PIDFILE"
    pid_is_ours "$AGENT_PID"
}

start_agent() {
    if read_pid; then
        echo "ksv-agent 已运行 (pid $AGENT_PID)"
        return 0
    fi
    rm -f "$PIDFILE" 2>/dev/null
    nohup "$BIN" -s "$SOCK" -l "$LOG" --lock 9>&- </dev/null >/dev/null 2>&1 &
    AGENT_PID=$!
    tmp="$PIDFILE.tmp.$$"
    umask 077
    echo "$AGENT_PID" > "$tmp" || { kill "$AGENT_PID" 2>/dev/null; rm -f "$tmp"; return 1; }
    chmod 0600 "$tmp" 2>/dev/null
    mv -f "$tmp" "$PIDFILE" || { kill "$AGENT_PID" 2>/dev/null; rm -f "$tmp"; return 1; }
    sleep 0.3
    if pid_is_ours "$AGENT_PID"; then
        echo "ksv-agent 已启动 (pid $AGENT_PID)"
        return 0
    fi
    rm -f "$PIDFILE"
    echo "ksv-agent 启动失败，请检查 $LOG"
    return 1
}

stop_agent() {
    if ! read_pid; then
        rm -f "$PIDFILE" 2>/dev/null
        echo "ksv-agent 未运行"
        return 0
    fi
    pid="$AGENT_PID"
    kill -TERM "$pid" 2>/dev/null
    i=0
    while pid_is_ours "$pid" && [ "$i" -lt 50 ]; do
        sleep 0.1
        i=$((i + 1))
    done
    if pid_is_ours "$pid"; then
        kill -KILL "$pid" 2>/dev/null
    fi
    if [ -r "$PIDFILE" ]; then
        read current < "$PIDFILE"
        [ "$current" = "$pid" ] && rm -f "$PIDFILE"
    fi
    echo "ksv-agent 已停止"
}

case "${1:-toggle}" in
    start) start_agent ;;
    stop) stop_agent ;;
    restart) stop_agent; start_agent ;;
    status)
        if read_pid; then echo "ksv-agent 运行中 (pid $AGENT_PID)"; else echo "ksv-agent 已停止"; fi
        ;;
    toggle)
        if read_pid; then stop_agent; else start_agent; fi
        ;;
    *) echo "用法: $0 [toggle|start|stop|restart|status]"; exit 2 ;;
esac
