#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RUST_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET="aarch64-unknown-linux-musl"

if ! command -v cargo >/dev/null 2>&1 && [ -f "${HOME}/dev-env/env.sh" ]; then
  # shellcheck disable=SC1091
  source "${HOME}/dev-env/env.sh"
fi

if ! command -v cargo >/dev/null 2>&1; then
  echo "错误：未找到 cargo，请先加载 Rust 工具链环境。" >&2
  exit 1
fi

cd "${RUST_DIR}"

echo "==> 1/4 格式检查 (cargo fmt --check)"
cargo fmt --all -- --check

echo "==> 2/4 静态检查 (cargo clippy -D warnings)"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> 3/4 单元测试 (cargo test --workspace)"
cargo test --workspace

echo "==> 4/4 静态交叉编译 (${TARGET})"
cargo build --release --target "${TARGET}" --bin helmd

BIN_PATH="${RUST_DIR}/target/${TARGET}/release/helmd"
echo "==> 构建产物验证："
ls -lh "${BIN_PATH}"
file "${BIN_PATH}"
