package com.helm.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class HelmdTomlPatcherTest {
    private val sampleToml = """
        # 用户头部注释
        schema_version = 1

        [proxy]
        method = "TPROXY" # 透明代理方式
        mode = "blacklist"

        [routing]
        ipv6 = true

        [network_control]
        enable = false
    """.trimIndent() + "\n"

    @Test
    fun readsAndPatchesValuesWhilePreservingComments() {
        assertEquals("TPROXY", HelmdTomlPatcher.readValue(sampleToml, "proxy", "method"))
        assertEquals("blacklist", HelmdTomlPatcher.readValue(sampleToml, "proxy", "mode"))
        assertEquals("true", HelmdTomlPatcher.readValue(sampleToml, "routing", "ipv6"))

        val patched = HelmdTomlPatcher.patchValues(
            sampleToml,
            listOf(
                Triple("proxy", "method", "\"REDIRECT\""),
                Triple("routing", "ipv6", "false"),
                Triple("network_control", "enable", "true"),
            ),
        )

        assertTrue("应保留头部用户注释", patched.contains("# 用户头部注释"))
        assertEquals("REDIRECT", HelmdTomlPatcher.readValue(patched, "proxy", "method"))
        assertEquals("false", HelmdTomlPatcher.readValue(patched, "routing", "ipv6"))
        assertEquals("true", HelmdTomlPatcher.readValue(patched, "network_control", "enable"))
    }

    @Test
    fun insertsMissingSectionOrKeyCleanly() {
        val minimal = "[proxy]\nmethod = \"TPROXY\"\n"
        val withMode = HelmdTomlPatcher.patchSingleValue(minimal, "proxy", "mode", "\"core\"")
        assertEquals("core", HelmdTomlPatcher.readValue(withMode, "proxy", "mode"))

        val withNewSection = HelmdTomlPatcher.patchSingleValue(withMode, "network_control", "enable", "true")
        assertEquals("true", HelmdTomlPatcher.readValue(withNewSection, "network_control", "enable"))
    }

    @Test
    fun avoidsTrailingBlankLineBloatAndHandlesCommentedSectionAndEscapes() {
        val tricky = """
            [proxy] # 代理配置段
            method = "TPROXY"
            note = "a\\b\tc" # 含反斜杠与制表符

            [[extra]]
            method = "OTHER"
        """.trimIndent() + "\n"

        val patched = HelmdTomlPatcher.patchValues(
            tricky,
            listOf(
                Triple("proxy", "method", "\"REDIRECT\""),
                Triple("proxy", "mode", "\"whitelist\""),
                Triple("proxy", "note", HelmdTomlPatcher.formatString("x\\y\tz")),
            ),
        )

        assertTrue("不应在末尾堆积多余空行", patched.endsWith("\n") && !patched.endsWith("\n\n"))
        assertEquals("应仅存在一个 [proxy] 段", 1, Regex("""\[proxy]""").findAll(patched).count())
        assertEquals("REDIRECT", HelmdTomlPatcher.readValue(patched, "proxy", "method"))
        assertEquals("whitelist", HelmdTomlPatcher.readValue(patched, "proxy", "mode"))
        assertEquals("x\\y\tz", HelmdTomlPatcher.readValue(patched, "proxy", "note"))
        assertTrue("[[extra]] 内容不应被篡改", patched.contains("method = \"OTHER\""))
    }
}
