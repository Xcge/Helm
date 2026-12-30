package com.surfing.app.data

import android.content.Context
import android.content.pm.PackageManager
import java.security.MessageDigest

/** 当前 APK 自身身份与签名证书指纹信息（小写 64 位 SHA-256，与 `surfd` `apk_cert.rs` 对齐）。 */
data class AppSigningIdentity(
    val packageName: String,
    val certSha256List: List<String>,
    val error: String? = null,
) {
    val primarySha256: String? get() = certSha256List.firstOrNull()
}

/** 抽象签名信息读取接口，便于 JVM 单元测试注入固定证书数据。 */
interface SigningInfoProvider {
    fun currentAppIdentity(): AppSigningIdentity
}

/**
 * 证书 SHA-256 指纹归一化、格式化工具（规则与 `rust/crates/surfd/src/apk_cert.rs` 保持 100% 一致）。
 */
object CertFingerprintUtils {
    /** 计算字节数组（如 X.509 DER 证书）的小写 64 位 SHA-256 十六进制字符串。 */
    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val out = StringBuilder(digest.size * 2)
        for (b in digest) {
            out.append(String.format("%02x", b.toInt() and 0xFF))
        }
        return out.toString()
    }

    /**
     * 归一化 SHA-256 十六进制指纹：剔除空白、`:`、`-` 并转小写；
     * 非 64 位合法十六进制字符串返回 `null`。
     */
    fun normalizeSha256Hex(raw: String): String? {
        val cleaned = buildString(raw.length) {
            for (c in raw) {
                if (!c.isWhitespace() && c != ':' && c != '-') {
                    append(c.lowercaseChar())
                }
            }
        }
        if (cleaned.length != 64) return null
        if (!cleaned.all { it in '0'..'9' || it in 'a'..'f' }) return null
        return cleaned
    }

    /** 将 64 位 SHA-256 格式化为标准大写冒号分隔格式（如 `AB:CD:EF:...`）。 */
    fun formatColonUpper(rawHex: String): String {
        val norm = normalizeSha256Hex(rawHex) ?: return rawHex
        return norm.uppercase().chunked(2).joinToString(":")
    }

    /** 紧凑摘要显示（适合窄屏/卡片展示，保留首尾各 4 字节）。 */
    fun shortDisplay(rawHex: String): String {
        val colon = formatColonUpper(rawHex)
        if (colon.length <= 28) return colon
        return "${colon.take(11)} ··· ${colon.takeLast(11)}"
    }
}

/** Android 13~17 实机签名读取器，使用 `PackageManager.GET_SIGNING_CERTIFICATES`（进程级缓存）。 */
class AndroidAppSigningProvider(
    private val context: Context,
) : SigningInfoProvider {
    private val cachedIdentity: AppSigningIdentity by lazy { readIdentity() }

    override fun currentAppIdentity(): AppSigningIdentity = cachedIdentity

    private fun readIdentity(): AppSigningIdentity {
        val pkg = context.packageName
        return runCatching {
            val flags = PackageManager.PackageInfoFlags.of(
                PackageManager.GET_SIGNING_CERTIFICATES.toLong(),
            )
            val pkgInfo = context.packageManager.getPackageInfo(pkg, flags)
            val signingInfo = pkgInfo.signingInfo
                ?: return AppSigningIdentity(
                    packageName = pkg,
                    certSha256List = emptyList(),
                    error = "系统未返回 APK signingInfo",
                )
            val signers = signingInfo.apkContentsSigners
                ?.takeIf { it.isNotEmpty() }
                ?: signingInfo.signingCertificateHistory
                ?: emptyArray()

            val hashes = signers
                .map { sig -> CertFingerprintUtils.sha256Hex(sig.toByteArray()) }
                .distinct()

            AppSigningIdentity(
                packageName = pkg,
                certSha256List = hashes,
                error = if (hashes.isEmpty()) "未解析到有效签名证书" else null,
            )
        }.getOrElse { err ->
            AppSigningIdentity(
                packageName = pkg,
                certSha256List = emptyList(),
                error = err.message ?: "读取 APK 签名证书失败",
            )
        }
    }
}

/** 当前 APK 在 `surfd.toml` `[ipc]` 安全白名单中的核验状态。 */
data class IpcWhitelistStatus(
    val appPackage: String,
    val appCertSha256: String?,
    val appCertSha256Colon: String?,
    val configuredPackages: List<String>,
    val configuredCertSha256s: List<String>,
    val packageAllowed: Boolean,
    val certAllowed: Boolean,
    val certPinningEnabled: Boolean,
    val surfdSha256: String,
    val signingError: String? = null,
) {
    /** 包名与证书 SHA-256 均已命中白名单，达成生产级双因子免 Root 鉴权闭环。 */
    val isFullyPinned: Boolean get() = packageAllowed && certPinningEnabled && certAllowed
}

/** `surfd.toml` `[ipc]` 白名单字段的无损解析与写入器。 */
object IpcWhitelistPatcher {
    fun inspectFromToml(
        surfdToml: String,
        surfdSha256: String,
        identity: AppSigningIdentity,
    ): IpcWhitelistStatus {
        val configuredPkgs = SurfdTomlPatcher.readStringArray(
            surfdToml,
            "ipc",
            "allowed_apk_packages",
        )
        val configuredCerts = SurfdTomlPatcher.readStringArray(
            surfdToml,
            "ipc",
            "allowed_apk_cert_sha256",
        ).mapNotNull { CertFingerprintUtils.normalizeSha256Hex(it) }.distinct()

        val primaryCert = identity.primarySha256?.let { CertFingerprintUtils.normalizeSha256Hex(it) }
        val pkgAllowed = identity.packageName in configuredPkgs
        val certPinning = configuredCerts.isNotEmpty()
        val certMatched = primaryCert != null && primaryCert in configuredCerts

        return IpcWhitelistStatus(
            appPackage = identity.packageName,
            appCertSha256 = primaryCert,
            appCertSha256Colon = primaryCert?.let { CertFingerprintUtils.formatColonUpper(it) },
            configuredPackages = configuredPkgs,
            configuredCertSha256s = configuredCerts,
            packageAllowed = pkgAllowed,
            certAllowed = certMatched,
            certPinningEnabled = certPinning,
            surfdSha256 = surfdSha256,
            signingError = identity.error,
        )
    }

    /**
     * 将目标包名与可选 SHA-256 证书指纹无损并入 `[ipc]` 白名单，去重且完整保留其余配置与注释。
     */
    fun patchWhitelistIntoToml(
        surfdToml: String,
        packageName: String,
        certSha256: String?,
    ): String {
        val existingPkgs = SurfdTomlPatcher.readStringArray(
            surfdToml,
            "ipc",
            "allowed_apk_packages",
        )
        val mergedPkgs = (existingPkgs + packageName).map { it.trim() }.filter { it.isNotEmpty() }.distinct()

        val updates = mutableListOf(
            Triple("ipc", "allowed_apk_packages", SurfdTomlPatcher.formatStringArray(mergedPkgs)),
        )

        val normalizedCert = certSha256?.let { CertFingerprintUtils.normalizeSha256Hex(it) }
        if (normalizedCert != null) {
            val existingRawCerts = SurfdTomlPatcher.readStringArray(
                surfdToml,
                "ipc",
                "allowed_apk_cert_sha256",
            )
            val seen = linkedMapOf<String, String>()
            for (item in existingRawCerts) {
                val norm = CertFingerprintUtils.normalizeSha256Hex(item)
                if (norm != null) {
                    seen.putIfAbsent(norm, norm)
                }
            }
            seen.putIfAbsent(normalizedCert, normalizedCert)
            updates.add(
                Triple(
                    "ipc",
                    "allowed_apk_cert_sha256",
                    SurfdTomlPatcher.formatStringArray(seen.values.toList()),
                ),
            )
        }

        return SurfdTomlPatcher.patchValues(surfdToml, updates)
    }
}
