//! IPC 统一错误码与结构化错误响应定义。

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 跨语言（Rust / Kotlin）稳定的 RPC 错误码枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RpcErrorCode {
    /// 对端 UID / 包名 / 签名校验未通过。
    EUnauthorized,
    /// 请求帧结构非法或版本不受支持。
    EInvalidRequest,
    /// 参数缺失、类型错误或业务语义非法。
    EInvalidParam,
    /// 请求的方法名不存在。
    EMethodNotFound,
    /// 客户端协议版本与服务端不兼容。
    EUnsupportedVersion,
    /// 配置语义校验或 `mihomo -t` 预检失败。
    EConfigValidationFailed,
    /// 配置提交后探活失败，已执行自动回滚。
    EConfigRolledBack,
    /// 配置快照不存在或回滚失败。
    EConfigRollbackFailed,
    /// 内核锁被占用或并发操作冲突。
    ELockBusy,
    /// `mihomo` 核心未运行或控制面不可达。
    ECoreUnavailable,
    /// 防火墙规则构建、检查或清理失败。
    EFirewallFailed,
    /// 未分类的守护内部错误。
    EInternal,
}

impl RpcErrorCode {
    /// 返回稳定的字符串错误码（与序列化结果一致）。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EUnauthorized => "E_UNAUTHORIZED",
            Self::EInvalidRequest => "E_INVALID_REQUEST",
            Self::EInvalidParam => "E_INVALID_PARAM",
            Self::EMethodNotFound => "E_METHOD_NOT_FOUND",
            Self::EUnsupportedVersion => "E_UNSUPPORTED_VERSION",
            Self::EConfigValidationFailed => "E_CONFIG_VALIDATION_FAILED",
            Self::EConfigRolledBack => "E_CONFIG_ROLLED_BACK",
            Self::EConfigRollbackFailed => "E_CONFIG_ROLLBACK_FAILED",
            Self::ELockBusy => "E_LOCK_BUSY",
            Self::ECoreUnavailable => "E_CORE_UNAVAILABLE",
            Self::EFirewallFailed => "E_FIREWALL_FAILED",
            Self::EInternal => "E_INTERNAL",
        }
    }
}

/// 标准化 RPC 错误负载。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcError {
    pub code: RpcErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

impl RpcError {
    /// 构造不带附加详情的错误对象。
    pub fn new(code: RpcErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: None,
        }
    }

    /// 构造附带结构化诊断详情的错误对象。
    pub fn with_details(code: RpcErrorCode, message: impl Into<String>, details: Value) -> Self {
        Self {
            code,
            message: message.into(),
            details: Some(details),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn error_code_serializes_with_e_prefix() {
        let err = RpcError::with_details(
            RpcErrorCode::EConfigValidationFailed,
            "mihomo -t 校验失败",
            json!({ "line": 42 }),
        );
        let serialized = serde_json::to_value(&err).expect("序列化应成功");
        assert_eq!(serialized["code"], "E_CONFIG_VALIDATION_FAILED");
        assert_eq!(
            RpcErrorCode::EConfigValidationFailed.as_str(),
            "E_CONFIG_VALIDATION_FAILED"
        );
        assert_eq!(serialized["details"]["line"], 42);

        let decoded: RpcError = serde_json::from_value(serialized).expect("反序列化应成功");
        assert_eq!(decoded, err);
    }
}
