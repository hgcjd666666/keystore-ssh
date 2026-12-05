package com.dsh.keystore

import android.util.Log
import java.text.SimpleDateFormat
import java.util.Date
import java.util.LinkedList
import java.util.Locale

/**
 * 进程内环形日志，供 UI 的日志页展示。
 * 只保留最近 MAX 条，UI 轮询 snapshot() 即可，不需要回调。
 */
object AgentLog {

    private const val MAX = 800
    private val lines = LinkedList<String>()
    private val lock = Any()
    private val fmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    @JvmStatic
    fun add(tag: String, msg: String) {
        val line = fmt.format(Date()) + "  [" + tag + "] " + msg
        synchronized(lock) {
            lines.addLast(line)
            while (lines.size > MAX) lines.removeFirst()
        }
        Log.i(tag, msg)
    }

    @JvmStatic
    fun snapshot(): List<String> = synchronized(lock) { ArrayList(lines) }

    @JvmStatic
    fun clear() {
        synchronized(lock) { lines.clear() }
    }
}
