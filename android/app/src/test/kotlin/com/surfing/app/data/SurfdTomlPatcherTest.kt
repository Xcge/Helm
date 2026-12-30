package com.surfing.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SurfdTomlPatcherTest {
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
        assertEquals("TPROXY", SurfdTomlPatcher.readValue(sampleToml, "proxy", "method"))
        assertEquals("blacklist", SurfdTomlPatcher.readValue(sampleToml, "proxy", "mode"))
        assertEquals("true", SurfdTomlPatcher.readValue(sampleToml, "routing", "ipv6"))

        val patched = SurfdTomlPatcher.patchValues(
            sampleToml,
            listOf(
                Triple("proxy", "method", "\"REDIRECT\""),
                Triple("routing", "ipv6", "false"),
                Triple("network_control", "enable", "true"),
            ),
        )

        assertTrue("应保留头部用户注释", patched.contains("# 用户头部注释"))
        assertEquals("REDIRECT", SurfdTomlPatcher.readValue(patched, "proxy", "method"))
        assertEquals("false", SurfdTomlPatcher.readValue(patched, "routing", "ipv6"))
        assertEquals("true", SurfdTomlPatcher.readValue(patched, "network_control", "enable"))
    }

    @Test
    fun insertsMissingSectionOrKeyCleanly() {
        val minimal = "[proxy]\nmethod = \"TPROXY\"\n"
        val withMode = SurfdTomlPatcher.patchSingleValue(minimal, "proxy", "mode", "\"core\"")
        assertEquals("core", SurfdTomlPatcher.readValue(withMode, "proxy", "mode"))

        val withNewSection = SurfdTomlPatcher.patchSingleValue(withMode, "network_control", "enable", "true")
        assertEquals("true", SurfdTomlPatcher.readValue(withNewSection, "network_control", "enable"))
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

        val patched = SurfdTomlPatcher.patchValues(
            tricky,
            listOf(
                Triple("proxy", "method", "\"REDIRECT\""),
                Triple("proxy", "mode", "\"whitelist\""),
                Triple("proxy", "note", SurfdTomlPatcher.formatString("x\\y\tz")),
            ),
        )

        assertTrue("不应在末尾堆积多余空行", patched.endsWith("\n") && !patched.endsWith("\n\n"))
        assertEquals("应仅存在一个 [proxy] 段", 1, Regex("""\[proxy]""").findAll(patched).count())
        assertEquals("REDIRECT", SurfdTomlPatcher.readValue(patched, "proxy", "method"))
        assertEquals("whitelist", SurfdTomlPatcher.readValue(patched, "proxy", "mode"))
        assertEquals("x\\y\tz", SurfdTomlPatcher.readValue(patched, "proxy", "note"))
        assertTrue("[[extra]] 内容不应被篡改", patched.contains("method = \"OTHER\""))
    }
}
