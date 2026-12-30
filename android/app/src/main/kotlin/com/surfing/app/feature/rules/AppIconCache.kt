package com.surfing.app.feature.rules

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.util.LruCache
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import java.util.Collections
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * 轻量级应用真实图标内存缓存（40dp 缩放位图 + 128 项 LruCache + 负缓存）：
 * - 命中缓存时主线程同步返回，120Hz 滚动零闪烁；
 * - 未命中时在 Dispatchers.IO 异步加载，未授权或失败平滑回退首字母圆角占位。
 */
object AppIconCache {
    private val cache = LruCache<String, ImageBitmap>(128)
    private val missing = Collections.synchronizedSet(HashSet<String>())

    fun getCached(packageName: String): ImageBitmap? = cache.get(packageName)

    fun isKnownMissing(packageName: String): Boolean = packageName in missing

    fun clearMissing() {
        missing.clear()
    }

    suspend fun loadIcon(
        context: Context,
        packageName: String,
        sizePx: Int,
    ): ImageBitmap? {
        cache.get(packageName)?.let { return it }
        if (packageName in missing) return null

        val loaded = withContext(Dispatchers.IO) {
            runCatching {
                val drawable = context.packageManager.getApplicationIcon(packageName)
                val target = sizePx.coerceIn(48, 192)
                val bitmap = Bitmap.createBitmap(target, target, Bitmap.Config.ARGB_8888)
                val canvas = Canvas(bitmap)
                drawable.setBounds(0, 0, target, target)
                drawable.draw(canvas)
                bitmap.asImageBitmap()
            }.getOrNull()
        }

        if (loaded != null) {
            cache.put(packageName, loaded)
        } else {
            missing.add(packageName)
        }
        return loaded
    }
}
