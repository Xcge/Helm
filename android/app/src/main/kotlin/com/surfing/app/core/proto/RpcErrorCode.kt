package com.surfing.app.core.proto

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * 与 `surf-proto/src/error.rs` 1:1 对应的 12 个跨语言稳定 RPC 错误码。
 */
@Serializable
enum class RpcErrorCode(val wireName: String, val userMessage: String) {
    @SerialName("E_UNAUTHORIZED")
    E_UNAUTHORIZED("E_UNAUTHORIZED", "未授权访问守护进程，请将本应用加入白名单或使用 Root 降级通道"),

    @SerialName("E_INVALID_REQUEST")
    E_INVALID_REQUEST("E_INVALID_REQUEST", "请求帧格式非法或已损坏"),

    @SerialName("E_INVALID_PARAM")
    E_INVALID_PARAM("E_INVALID_PARAM", "参数缺失或取值不合法"),

    @SerialName("E_METHOD_NOT_FOUND")
    E_METHOD_NOT_FOUND("E_METHOD_NOT_FOUND", "守护进程不支持该接口，请检查 surfd 版本"),

    @SerialName("E_UNSUPPORTED_VERSION")
    E_UNSUPPORTED_VERSION("E_UNSUPPORTED_VERSION", "IPC 协议版本不兼容，请更新模块或应用"),

    @SerialName("E_CONFIG_VALIDATION_FAILED")
    E_CONFIG_VALIDATION_FAILED("E_CONFIG_VALIDATION_FAILED", "配置校验或 mihomo -t 预检未通过，原配置未改动"),

    @SerialName("E_CONFIG_ROLLED_BACK")
    E_CONFIG_ROLLED_BACK("E_CONFIG_ROLLED_BACK", "配置热重载失败，已自动回滚至上一份安全快照"),

    @SerialName("E_CONFIG_ROLLBACK_FAILED")
    E_CONFIG_ROLLBACK_FAILED("E_CONFIG_ROLLBACK_FAILED", "配置快照不存在或回滚失败"),

    @SerialName("E_LOCK_BUSY")
    E_LOCK_BUSY("E_LOCK_BUSY", "后台正在执行另一项操作，请稍后重试"),

    @SerialName("E_CORE_UNAVAILABLE")
    E_CORE_UNAVAILABLE("E_CORE_UNAVAILABLE", "mihomo 核心未运行或私有控制面不可达"),

    @SerialName("E_FIREWALL_FAILED")
    E_FIREWALL_FAILED("E_FIREWALL_FAILED", "防火墙规则构建或自检失败，已触发防断网保护"),

    @SerialName("E_INTERNAL")
    E_INTERNAL("E_INTERNAL", "守护进程内部错误"),

    UNKNOWN("E_UNKNOWN", "未知错误");

    companion object {
        fun fromWire(code: String?): RpcErrorCode =
            entries.firstOrNull { it.wireName == code } ?: UNKNOWN
    }
}
