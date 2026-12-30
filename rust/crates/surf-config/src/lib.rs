//! Surfing v8 强类型配置模型、`config.yaml` 订阅块无损提取/回填、策略组兼容层、动态规则与原子配置事务引擎。

pub mod clash_group_compat;
pub mod clash_sub;
pub mod dynamic_rules;
pub mod model;
pub mod tx;

pub use clash_group_compat::{
    ensure_dynamic_rules_in_clash_yaml, normalize_clash_config, normalize_clash_url_test_groups,
    ClashNormalizeOutcome, AUTO_INNER_MARKER, AUTO_INNER_SUFFIX, DYNAMIC_DIRECT_PROVIDER,
    DYNAMIC_PROXY_PROVIDER,
};
pub use clash_sub::{
    audit_clash_config, extract_subscription_block, restore_subscription_block, ClashAuditReport,
    ClashPortSnapshot, ClashSubError,
};
pub use dynamic_rules::{
    format_rule_line, matches_connection, DynamicAction, DynamicApplyRequest, DynamicAuditEntry,
    DynamicListSnapshot, DynamicMatchType, DynamicResetOutcome, DynamicRuleError, DynamicRuleStore,
    DynamicUndoOutcome,
};
pub use model::{
    ConfigValidationError, ConfigWarning, CoreConfig, CoreEngine, HotspotConfig, IpcConfig,
    LoggingConfig, NetworkControlConfig, PathsConfig, PortsConfig, ProxyConfig, ProxyMethod,
    ProxyMode, RoutingConfig, SurfdConfig, WifiListMode, CONFIG_SCHEMA_VERSION,
};
pub use tx::{
    harden_dir_permissions, harden_file_permissions, sha256_hex, ConfigTxManager, ConfigValidator,
    NoopValidator, RollbackOutcome, SnapshotMeta, SurfdTomlValidator, TxApplyOptions,
    TxCommitOutcome, TxError, DEFAULT_MAX_SNAPSHOTS, NET_ADMIN_GID,
};
