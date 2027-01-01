package com.helm.app.data

import android.content.Context
import java.util.concurrent.ConcurrentHashMap

/** 热点设备按 MAC 绑定的备注名持久存储接口（单测使用内存实现，真机使用 SharedPreferences）。 */
interface HotspotAliasStore {
    fun loadAll(): Map<String, String>
    fun setAlias(mac: String, alias: String?)
}

/** 将 MAC 字符串规范化为去首尾空白的小写键。 */
fun normalizeMacKey(mac: String): String = mac.trim().lowercase()

private const val MAX_HOTSPOT_ALIAS_LEN = 32

private fun sanitizeAlias(alias: String?): String =
    alias?.trim()?.take(MAX_HOTSPOT_ALIAS_LEN).orEmpty()

/** 纯内存实现（供 JVM 单测与默认构造使用）。 */
class InMemoryHotspotAliasStore(
    initial: Map<String, String> = emptyMap(),
) : HotspotAliasStore {
    private val map = ConcurrentHashMap<String, String>().apply {
        initial.forEach { (mac, alias) ->
            val key = normalizeMacKey(mac)
            val cleaned = sanitizeAlias(alias)
            if (key.isNotEmpty() && cleaned.isNotEmpty()) {
                put(key, cleaned)
            }
        }
    }

    override fun loadAll(): Map<String, String> = map.toMap()

    override fun setAlias(mac: String, alias: String?) {
        val key = normalizeMacKey(mac)
        if (key.isEmpty()) return
        val cleaned = sanitizeAlias(alias)
        if (cleaned.isEmpty()) {
            map.remove(key)
        } else {
            map[key] = cleaned
        }
    }
}

/** Android 端轻量 SharedPreferences 热点设备备注存储（覆盖安装与重启保留）。 */
class SharedPrefsHotspotAliasStore(context: Context) : HotspotAliasStore {
    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    override fun loadAll(): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        prefs.all.forEach { (rawMac, value) ->
            val mac = normalizeMacKey(rawMac)
            val alias = sanitizeAlias(value as? String)
            if (mac.isNotEmpty() && alias.isNotEmpty()) {
                out[mac] = alias
            }
        }
        return out
    }

    override fun setAlias(mac: String, alias: String?) {
        val key = normalizeMacKey(mac)
        if (key.isEmpty()) return
        val cleaned = sanitizeAlias(alias)
        val editor = prefs.edit()
        if (cleaned.isEmpty()) {
            editor.remove(key)
        } else {
            editor.putString(key, cleaned)
        }
        editor.apply()
    }

    companion object {
        private const val PREFS_NAME = "helm_hotspot_aliases"
    }
}
