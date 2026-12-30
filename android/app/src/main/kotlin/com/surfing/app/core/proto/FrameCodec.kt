package com.surfing.app.core.proto

import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

/**
 * 与一期 Rust `surf-proto/src/frame.rs` 1:1 对齐的二进制帧编解码器：
 * `[4 字节 Big-Endian u32 长度][UTF-8 JSON 负载]`，单帧上限 4 MiB。
 */
object FrameCodec {
    const val PROTO_VERSION: Int = 1
    const val MAX_FRAME_SIZE: Int = 4 * 1024 * 1024
    const val DEFAULT_SOCKET_PATH: String = "/dev/.surfing/surfd.sock"
    const val DEFAULT_SURFCTL_PATH: String = "/data/adb/modules/Surfing/bin/surfctl"

    /** 将 UTF-8 JSON 字符串编码为带 4 字节大端长度头的完整帧字节数组。 */
    fun encode(jsonPayload: String): ByteArray {
        val body = jsonPayload.toByteArray(Charsets.UTF_8)
        if (body.isEmpty()) {
            throw FrameException.EmptyFrame()
        }
        if (body.size > MAX_FRAME_SIZE) {
            throw FrameException.OversizedFrame(body.size.toLong())
        }
        val frame = ByteArray(4 + body.size)
        val len = body.size
        frame[0] = ((len ushr 24) and 0xFF).toByte()
        frame[1] = ((len ushr 16) and 0xFF).toByte()
        frame[2] = ((len ushr 8) and 0xFF).toByte()
        frame[3] = (len and 0xFF).toByte()
        System.arraycopy(body, 0, frame, 4, len)
        return frame
    }

    /** 将单帧写入输出流并立即 flush。 */
    @Throws(IOException::class)
    fun writeFrame(output: OutputStream, jsonPayload: String) {
        output.write(encode(jsonPayload))
        output.flush()
    }

    /**
     * 从输入流读取一帧 UTF-8 JSON 负载：
     * - 帧首即遇到 EOF 返回 `null`（表示对端优雅关闭连接）；
     * - 长度头或负载中途截断、长度为 0 或超过 4 MiB 抛出 [FrameException]。
     */
    @Throws(IOException::class)
    fun readFrame(input: InputStream): String? {
        val firstByte = input.read()
        if (firstByte == -1) {
            return null
        }
        val header = ByteArray(4)
        header[0] = firstByte.toByte()
        readExact(input, header, 1, 3)

        val unsignedLen: Long =
            ((header[0].toLong() and 0xFF) shl 24) or
                ((header[1].toLong() and 0xFF) shl 16) or
                ((header[2].toLong() and 0xFF) shl 8) or
                (header[3].toLong() and 0xFF)

        if (unsignedLen == 0L) {
            throw FrameException.EmptyFrame()
        }
        if (unsignedLen > MAX_FRAME_SIZE.toLong()) {
            throw FrameException.OversizedFrame(unsignedLen)
        }

        val payload = ByteArray(unsignedLen.toInt())
        readExact(input, payload, 0, payload.size)
        return String(payload, Charsets.UTF_8)
    }

    private fun readExact(input: InputStream, buffer: ByteArray, offset: Int, count: Int) {
        var readTotal = 0
        while (readTotal < count) {
            val n = input.read(buffer, offset + readTotal, count - readTotal)
            if (n == -1) {
                throw FrameException.TruncatedFrame(expected = count, actual = readTotal)
            }
            readTotal += n
        }
    }
}

sealed class FrameException(message: String, cause: Throwable? = null) : IOException(message, cause) {
    class EmptyFrame : FrameException("非法空帧：长度不能为 0")

    class OversizedFrame(val length: Long) :
        FrameException("帧长度 $length 超过上限 ${FrameCodec.MAX_FRAME_SIZE} 字节")

    class TruncatedFrame(val expected: Int, val actual: Int) :
        FrameException("连接中断导致帧数据截断（期望 $expected 字节，实际 $actual 字节）", EOFException())
}
