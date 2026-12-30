package com.surfing.app.core.ipc

import com.surfing.app.core.proto.FrameCodec
import java.io.BufferedInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/**
 * 降级与离线排障通道：通过 `su -c "surfctl rpc-stdio --socket <path>"` 走标准输入输出帧桥接。
 *
 * 当 `/dev/.surfing/surfd.sock` 不存在（`surfd` 未启动或崩溃）时，`surfctl rpc-stdio` 会自动进入
 * 进程内离线兜底模式，继续支持 `config.get`、`config.snapshots`、`config.rollback`、`logs.tail`
 * 与 `firewall.emergency_clean`。
 */
class RootStdioTransportFactory(
    private val socketPath: String = FrameCodec.DEFAULT_SOCKET_PATH,
    private val surfctlCandidates: List<String> = DEFAULT_SURFCTL_CANDIDATES,
    private val suBinary: String = "su",
) : SurfTransportFactory {

    override fun open(): SurfConnection {
        val cmdScript = buildShellCommand(socketPath, surfctlCandidates)
        val process = try {
            ProcessBuilder(suBinary, "-c", cmdScript)
                .redirectErrorStream(false)
                .start()
        } catch (e: IOException) {
            throw IOException("启动 Root 降级通道 (`$suBinary`) 失败：${e.message}", e)
        }

        return RootStdioSurfConnection(process, TransportMode.ROOT_STDIO)
    }

    companion object {
        val DEFAULT_SURFCTL_CANDIDATES: List<String> = listOf(
            FrameCodec.DEFAULT_SURFCTL_PATH,
            "/data/adb/box_bll/bin/surfctl",
            "/data/adb/modules/Surfing/bin/surfd",
        )

        internal fun buildShellCommand(socketPath: String, candidates: List<String>): String {
            require(candidates.isNotEmpty()) { "surfctlCandidates 不能为空" }
            val safeSock = shellSingleQuote(socketPath)
            val sb = StringBuilder()
            candidates.forEachIndexed { idx, rawPath ->
                val quoted = shellSingleQuote(rawPath)
                val args = if (rawPath.endsWith("/surfd")) {
                    "ctl rpc-stdio --socket $safeSock"
                } else {
                    "rpc-stdio --socket $safeSock"
                }
                val kw = if (idx == 0) "if" else "elif"
                sb.append("$kw [ -x $quoted ]; then exec $quoted $args; ")
            }
            sb.append("else echo 'surfctl binary not found' >&2; exit 127; fi")
            return sb.toString()
        }

        private fun shellSingleQuote(value: String): String =
            "'" + value.replace("'", "'\\''") + "'"
    }
}

private class RootStdioSurfConnection(
    private val process: Process,
    override val mode: TransportMode,
) : SurfConnection {
    private val openFlag = AtomicBoolean(true)
    private val input: InputStream = BufferedInputStream(process.inputStream, 16 * 1024)
    private val output: OutputStream = process.outputStream
    private val stderrLock = Any()
    private val stderrTail = StringBuilder()

    init {
        // 持续排空子进程 stderr 防止 64KB 管道写满导致子进程死锁，同时保留尾部 2KB 供排错展示
        thread(isDaemon = true, name = "surf-root-stderr-drain") {
            val buf = ByteArray(1024)
            runCatching {
                val errIn = process.errorStream
                while (true) {
                    val n = errIn.read(buf)
                    if (n <= 0) break
                    val chunk = String(buf, 0, n, StandardCharsets.UTF_8)
                    synchronized(stderrLock) {
                        stderrTail.append(chunk)
                        if (stderrTail.length > 2048) {
                            stderrTail.delete(0, stderrTail.length - 2048)
                        }
                    }
                }
            }
        }
    }

    override val isOpen: Boolean get() = openFlag.get() && process.isAlive

    override fun writeFrame(jsonPayload: String) {
        if (!openFlag.get()) throw IOException("Root Stdio 连接已关闭")
        FrameCodec.writeFrame(output, jsonPayload)
    }

    override fun readFrame(): String? {
        if (!openFlag.get()) return null
        val frame = FrameCodec.readFrame(input)
        if (frame == null) {
            val errSnippet = synchronized(stderrLock) {
                stderrTail.toString().trim().takeLast(512)
            }
            if (errSnippet.isNotEmpty()) {
                throw IOException("Root Stdio 通道异常退出：$errSnippet")
            }
        }
        return frame
    }

    override fun close() {
        if (openFlag.compareAndSet(true, false)) {
            runCatching { output.close() }
            runCatching { input.close() }
            runCatching { process.errorStream.close() }
            runCatching {
                process.destroy()
                if (!process.waitFor(100, TimeUnit.MILLISECONDS) && process.isAlive) {
                    process.destroyForcibly()
                }
            }
        }
    }
}
