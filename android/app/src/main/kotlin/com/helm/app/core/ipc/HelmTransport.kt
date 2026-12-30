package com.helm.app.core.ipc

import java.io.Closeable
import java.io.IOException

/** 当前与 `helmd` 通信采用的传输通道模式。 */
enum class TransportMode(val label: String) {
    UDS_DIRECT("UDS 直连（免 Root）"),
    ROOT_STDIO("Root Stdio 降级"),
    ROOT_STDIO_OFFLINE("Root 离线排障兜底"),
    DISCONNECTED("未连接"),
}

/** 单条已建立的全双工帧传输连接抽象（便于真机 UDS/Root 切换与 JVM 单测注入）。 */
interface HelmConnection : Closeable {
    val mode: TransportMode
    val isOpen: Boolean

    @Throws(IOException::class)
    fun writeFrame(jsonPayload: String)

    @Throws(IOException::class)
    fun readFrame(): String?
}

/** 创建底层连接的工厂接口。 */
fun interface HelmTransportFactory {
    @Throws(IOException::class)
    fun open(): HelmConnection
}
