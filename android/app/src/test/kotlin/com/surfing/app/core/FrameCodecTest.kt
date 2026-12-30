package com.surfing.app.core

import com.surfing.app.core.proto.FrameCodec
import com.surfing.app.core.proto.FrameException
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class FrameCodecTest {
    @Test
    fun roundtripsMultipleUtf8FramesWithChineseAndEmoji() {
        val out = ByteArrayOutputStream()
        val msg1 = """{"v":1,"id":1,"method":"hello","params":{"note":"澎湃OS4 🇭🇰 香港"}}"""
        val msg2 = """{"v":1,"id":2,"method":"status.get"}"""

        FrameCodec.writeFrame(out, msg1)
        FrameCodec.writeFrame(out, msg2)

        val input = ByteArrayInputStream(out.toByteArray())
        assertEquals(msg1, FrameCodec.readFrame(input))
        assertEquals(msg2, FrameCodec.readFrame(input))
        assertNull("帧首 EOF 应返回 null", FrameCodec.readFrame(input))
    }

    @Test
    fun rejectsEmptyAndOversizedAndHighBitUnsignedLengths() {
        // 空负载
        assertThrows(FrameException.EmptyFrame::class.java) {
            FrameCodec.encode("")
        }
        assertThrows(FrameException.EmptyFrame::class.java) {
            FrameCodec.readFrame(ByteArrayInputStream(byteArrayOf(0, 0, 0, 0)))
        }

        // 超过 4 MiB（4_194_305 = 0x00400001）
        val over4M = byteArrayOf(0x00, 0x40, 0x00, 0x01)
        assertThrows(FrameException.OversizedFrame::class.java) {
            FrameCodec.readFrame(ByteArrayInputStream(over4M))
        }

        // 最高位为 1 的无符号长度（0x80000001），防止有符号负数绕过校验
        val highBitLen = byteArrayOf(0x80.toByte(), 0x00, 0x00, 0x01)
        assertThrows(FrameException.OversizedFrame::class.java) {
            FrameCodec.readFrame(ByteArrayInputStream(highBitLen))
        }
    }

    @Test
    fun detectsTruncatedHeaderAndBody() {
        assertThrows(FrameException.TruncatedFrame::class.java) {
            FrameCodec.readFrame(ByteArrayInputStream(byteArrayOf(0x00, 0x00)))
        }

        // 声明 10 字节，但只给 3 字节负载
        val truncatedBody = byteArrayOf(0x00, 0x00, 0x00, 0x0A, '{'.code.toByte(), '}'.code.toByte(), ' '.code.toByte())
        assertThrows(FrameException.TruncatedFrame::class.java) {
            FrameCodec.readFrame(ByteArrayInputStream(truncatedBody))
        }
    }
}
