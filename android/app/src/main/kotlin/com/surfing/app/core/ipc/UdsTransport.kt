package com.surfing.app.core.ipc

import android.net.LocalSocket
import android.net.LocalSocketAddress
import com.surfing.app.core.proto.FrameCodec
import java.io.BufferedInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 主通道：使用 Android [LocalSocket]（`Namespace.FILESYSTEM`，禁用 Abstract Socket）
 * 直连 `/dev/.surfing/surfd.sock`，由内核 `SO_PEERCRED` 完成免 Root 鉴权。
 */
class UdsTransportFactory(
    private val socketPath: String = FrameCodec.DEFAULT_SOCKET_PATH,
    private val soTimeoutMs: Int = 0,
) : SurfTransportFactory {

    override fun open(): SurfConnection {
        val socket = LocalSocket(LocalSocket.SOCKET_STREAM)
        try {
            val address = LocalSocketAddress(socketPath, LocalSocketAddress.Namespace.FILESYSTEM)
            socket.connect(address)
            if (soTimeoutMs > 0) {
                socket.soTimeout = soTimeoutMs
            }
            return UdsSurfConnection(socket)
        } catch (t: Throwable) {
            runCatching { socket.close() }
            if (t is IOException) throw t
            throw IOException("连接 UDS `$socketPath` 失败：${t.message}", t)
        }
    }
}

private class UdsSurfConnection(
    private val socket: LocalSocket,
) : SurfConnection {
    private val openFlag = AtomicBoolean(true)
    private val input: InputStream = BufferedInputStream(socket.inputStream, 16 * 1024)
    private val output: OutputStream = socket.outputStream

    override val mode: TransportMode = TransportMode.UDS_DIRECT
    override val isOpen: Boolean get() = openFlag.get() && socket.isConnected

    override fun writeFrame(jsonPayload: String) {
        if (!openFlag.get()) throw IOException("UDS 连接已关闭")
        FrameCodec.writeFrame(output, jsonPayload)
    }

    override fun readFrame(): String? {
        if (!openFlag.get()) return null
        return FrameCodec.readFrame(input)
    }

    override fun close() {
        if (openFlag.compareAndSet(true, false)) {
            runCatching { socket.shutdownInput() }
            runCatching { socket.shutdownOutput() }
            runCatching { socket.close() }
        }
    }
}
