#!/bin/bash
# 清理测试生成的中间文件和结果文件

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SHARED_DIR="$SCRIPT_DIR/shared"
RESULTS_DIR="$SCRIPT_DIR/results"

echo "=== 清理测试文件 ==="
echo ""

# 统计文件数量
keys_count=$(find "$SHARED_DIR/keys" -type f 2>/dev/null | wc -l)
sigs_count=$(find "$SHARED_DIR/signatures" -type f 2>/dev/null | wc -l)
cts_count=$(find "$SHARED_DIR/ciphertexts" -type f 2>/dev/null | wc -l)
results_count=$(find "$RESULTS_DIR" -name "cross_verify_*.json" -type f 2>/dev/null | wc -l)

echo "待清理文件:"
echo "  shared/keys/        : $keys_count 个文件"
echo "  shared/signatures/  : $sigs_count 个文件"
echo "  shared/ciphertexts/ : $cts_count 个文件"
echo "  results/            : $results_count 个 JSON 文件"
echo ""

total=$((keys_count + sigs_count + cts_count + results_count))

if [ "$total" -eq 0 ]; then
    echo "没有需要清理的文件。"
    exit 0
fi

# 确认清理
if [ "$1" != "-y" ] && [ "$1" != "--yes" ]; then
    read -p "确认清理以上 $total 个文件? [y/N] " confirm
    if [ "$confirm" != "y" ] && [ "$confirm" != "Y" ]; then
        echo "已取消。"
        exit 0
    fi
fi

echo ""
echo "正在清理..."

# 清理 shared 目录
rm -f "$SHARED_DIR/keys/"* 2>/dev/null
rm -f "$SHARED_DIR/signatures/"* 2>/dev/null
rm -f "$SHARED_DIR/ciphertexts/"* 2>/dev/null

# 清理 results 目录 (只删除 cross_verify_*.json，保留 analysis_report.md)
rm -f "$RESULTS_DIR/cross_verify_"*.json 2>/dev/null

echo ""
echo "✓ 清理完成!"
echo ""

# 显示清理后状态
echo "清理后状态:"
echo "  shared/keys/        : $(find "$SHARED_DIR/keys" -type f 2>/dev/null | wc -l) 个文件"
echo "  shared/signatures/  : $(find "$SHARED_DIR/signatures" -type f 2>/dev/null | wc -l) 个文件"
echo "  shared/ciphertexts/ : $(find "$SHARED_DIR/ciphertexts" -type f 2>/dev/null | wc -l) 个文件"
echo "  results/            : $(find "$RESULTS_DIR" -name "cross_verify_*.json" -type f 2>/dev/null | wc -l) 个 JSON 文件"
