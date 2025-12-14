#!/bin/bash
# OpenSSL 3.6 PQC 操作脚本 (原生支持 ML-DSA/ML-KEM)

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHARED_DIR="$SCRIPT_DIR/../shared"

# OpenSSL 3.6 路径
OPENSSL_BIN="/usr/local/openssl-3.6/bin/openssl"
export LD_LIBRARY_PATH="/usr/local/openssl-3.6/lib64:$LD_LIBRARY_PATH"

# 确保目录存在
mkdir -p "$SHARED_DIR/keys" "$SHARED_DIR/signatures" "$SHARED_DIR/ciphertexts"

# 检查 OpenSSL 版本
check_openssl_version() {
    local version=$($OPENSSL_BIN version 2>/dev/null | grep -oP '\d+\.\d+\.\d+')
    if [[ -z "$version" ]]; then
        echo "错误: OpenSSL 3.6 未找到"
        return 1
    fi
    echo "OpenSSL 版本: $version"
    return 0
}

# 算法名称映射
map_kem_algorithm() {
    case "$1" in
        "ML-KEM-512"|"mlkem512") echo "ML-KEM-512" ;;
        "ML-KEM-768"|"mlkem768") echo "ML-KEM-768" ;;
        "ML-KEM-1024"|"mlkem1024") echo "ML-KEM-1024" ;;
        *) echo "$1" ;;
    esac
}

map_sig_algorithm() {
    case "$1" in
        "ML-DSA-44"|"mldsa44") echo "ML-DSA-44" ;;
        "ML-DSA-65"|"mldsa65") echo "ML-DSA-65" ;;
        "ML-DSA-87"|"mldsa87") echo "ML-DSA-87" ;;
        *) echo "$1" ;;
    esac
}

# ==================== 签名操作 ====================

sig_keygen() {
    local algorithm="$1"
    local key_id="$2"
    local ossl_alg=$(map_sig_algorithm "$algorithm")
    
    echo "[OpenSSL] 生成签名密钥对: $algorithm ($ossl_alg)"
    
    # 生成私钥
    $OPENSSL_BIN genpkey -algorithm "$ossl_alg" \
        -out "$SHARED_DIR/keys/sig_${key_id}_openssl.pem"
    
    # 提取公钥 (PEM)
    $OPENSSL_BIN pkey -in "$SHARED_DIR/keys/sig_${key_id}_openssl.pem" \
        -pubout -out "$SHARED_DIR/keys/sig_${key_id}_openssl_pub.pem"
    
    # 导出公钥 (DER 格式，用于跨库验证)
    $OPENSSL_BIN pkey -in "$SHARED_DIR/keys/sig_${key_id}_openssl.pem" \
        -pubout -outform DER -out "$SHARED_DIR/keys/sig_${key_id}_openssl.der"
    
    # 创建 JSON 格式密钥文件 (与 liboqs 兼容)
    local pubkey_b64=$(base64 -w0 "$SHARED_DIR/keys/sig_${key_id}_openssl.der")
    cat > "$SHARED_DIR/keys/sig_${key_id}_openssl.json" << EOF
{
  "algorithm": "$ossl_alg",
  "library": "openssl",
  "public_key": "$pubkey_b64",
  "public_key_format": "X.509"
}
EOF
    
    echo "  私钥: $SHARED_DIR/keys/sig_${key_id}_openssl.pem"
    echo "  公钥: $SHARED_DIR/keys/sig_${key_id}_openssl_pub.pem"
    echo "  ✓ 密钥生成成功"
}

sig_sign() {
    local algorithm="$1"
    local key_id="$2"
    local message="$3"
    
    echo "[OpenSSL] 签名消息"
    
    # 写入消息
    echo -n "$message" > "$SHARED_DIR/signatures/message_${key_id}.txt"
    
    # 签名
    $OPENSSL_BIN pkeyutl -sign \
        -inkey "$SHARED_DIR/keys/sig_${key_id}_openssl.pem" \
        -in "$SHARED_DIR/signatures/message_${key_id}.txt" \
        -out "$SHARED_DIR/signatures/sig_${key_id}_openssl.bin"
    
    # 创建 JSON 格式签名文件
    local sig_b64=$(base64 -w0 "$SHARED_DIR/signatures/sig_${key_id}_openssl.bin")
    local msg_b64=$(echo -n "$message" | base64 -w0)
    cat > "$SHARED_DIR/signatures/sig_${key_id}_openssl.json" << EOF
{
  "algorithm": "$algorithm",
  "library": "openssl",
  "signature": "$sig_b64",
  "message": "$msg_b64"
}
EOF
    
    echo "  签名文件: $SHARED_DIR/signatures/sig_${key_id}_openssl.json"
    echo "  ✓ 签名成功"
}

sig_verify() {
    local algorithm="$1"
    local key_id="$2"
    local source="$3"
    local signer="$4"
    
    echo "[OpenSSL] 验证签名 (签名者: $signer, 公钥来源: $source)"
    
    local pubkey_pem="$SHARED_DIR/keys/sig_${key_id}_${source}_pub.pem"
    local sig_file="$SHARED_DIR/signatures/sig_${key_id}_${signer}.bin"
    local msg_file="$SHARED_DIR/signatures/message_${key_id}.txt"
    
    # 如果 JSON 存在，总是从 JSON 重新生成 PEM (确保使用最新的转换结果)
    if [ -f "$SHARED_DIR/keys/sig_${key_id}_${source}.json" ]; then
        echo "  从 JSON 提取公钥..."
        local json_file="$SHARED_DIR/keys/sig_${key_id}_${source}.json"
        local pubkey_b64=$(python3 -c "import json; print(json.load(open('$json_file'))['public_key'])")
        local der_file="$SHARED_DIR/keys/sig_${key_id}_${source}.der"
        echo "$pubkey_b64" | base64 -d > "$der_file"
        
        # 使用 Python 将 DER 转换为 PEM (添加 PEM 头尾)
        python3 -c "
import base64
with open('$der_file', 'rb') as f:
    der_data = f.read()
pem_data = '-----BEGIN PUBLIC KEY-----\n'
pem_data += base64.encodebytes(der_data).decode()
pem_data += '-----END PUBLIC KEY-----\n'
with open('$pubkey_pem', 'w') as f:
    f.write(pem_data)
print('  PEM 公钥已生成')
"
    fi
    
    # 如果签名 JSON 存在，从中提取签名和消息
    if [ -f "$SHARED_DIR/signatures/sig_${key_id}_${signer}.json" ]; then
        echo "  从 JSON 提取签名和消息..."
        local sig_json="$SHARED_DIR/signatures/sig_${key_id}_${signer}.json"
        python3 -c "
import json, base64
with open('$sig_json') as f:
    d = json.load(f)
# 提取签名
with open('$sig_file', 'wb') as f:
    f.write(base64.b64decode(d['signature']))
# 提取消息
with open('$msg_file', 'wb') as f:
    f.write(base64.b64decode(d['message']))
print('  签名和消息已提取')
"
    fi
    
    if [ ! -f "$pubkey_pem" ]; then
        echo "错误: 找不到公钥文件"
        return 1
    fi
    
    if [ ! -f "$sig_file" ]; then
        echo "错误: 找不到签名文件 $sig_file"
        return 1
    fi
    
    if $OPENSSL_BIN pkeyutl -verify \
        -pubin -inkey "$pubkey_pem" \
        -in "$msg_file" \
        -sigfile "$sig_file" 2>/dev/null; then
        echo "  验证结果: ✓ 通过"
        return 0
    else
        echo "  验证结果: ✗ 失败"
        return 1
    fi
}

# ==================== KEM 操作 ====================

kem_keygen() {
    local algorithm="$1"
    local key_id="$2"
    local ossl_alg=$(map_kem_algorithm "$algorithm")
    
    echo "[OpenSSL] 生成 KEM 密钥对: $algorithm ($ossl_alg)"
    
    # 生成私钥
    $OPENSSL_BIN genpkey -algorithm "$ossl_alg" \
        -out "$SHARED_DIR/keys/kem_${key_id}_openssl.pem"
    
    # 提取公钥
    $OPENSSL_BIN pkey -in "$SHARED_DIR/keys/kem_${key_id}_openssl.pem" \
        -pubout -out "$SHARED_DIR/keys/kem_${key_id}_openssl_pub.pem"
    
    # 导出 DER 格式公钥
    $OPENSSL_BIN pkey -in "$SHARED_DIR/keys/kem_${key_id}_openssl.pem" \
        -pubout -outform DER -out "$SHARED_DIR/keys/kem_${key_id}_openssl.der"
    
    # 提取原始公钥 (去除 X.509 头)
    local raw_pubkey=$(python3 -c "
import sys
sys.path.insert(0, '$SCRIPT_DIR/..')
from key_converter import x509_to_raw_pubkey
import base64
with open('$SHARED_DIR/keys/kem_${key_id}_openssl.der', 'rb') as f:
    x509_key = f.read()
raw_key = x509_to_raw_pubkey(x509_key)
print(base64.b64encode(raw_key).decode())
")
    
    # JSON 格式 (保存原始格式公钥，便于与 liboqs/pqmagic 互操作)
    cat > "$SHARED_DIR/keys/kem_${key_id}_openssl.json" << EOF
{
  "algorithm": "$ossl_alg",
  "library": "openssl",
  "public_key": "$raw_pubkey",
  "public_key_format": "raw"
}
EOF
    
    echo "  ✓ 密钥生成成功"
}

kem_encaps() {
    local algorithm="$1"
    local key_id="$2"
    local source="$3"
    local ossl_alg=$(map_kem_algorithm "$algorithm")
    
    echo "[OpenSSL] KEM 封装"
    echo "  公钥来源: $source"
    
    local pubkey_pem="$SHARED_DIR/keys/kem_${key_id}_${source}_pub.pem"
    
    # 如果源是 liboqs 或 pqmagic，需要转换公钥格式
    if [ "$source" != "openssl" ]; then
        echo "  从 JSON 转换公钥..."
        local json_file="$SHARED_DIR/keys/kem_${key_id}_${source}.json"
        python3 -c "
import json, base64
sys_path = '$SCRIPT_DIR/..'
import sys
sys.path.insert(0, sys_path)
from key_converter import raw_to_x509_pubkey

with open('$json_file') as f:
    data = json.load(f)

raw_pubkey = base64.b64decode(data['public_key'])
x509_pubkey = raw_to_x509_pubkey(raw_pubkey, '$algorithm', target_lib='openssl')

# 写入 DER
with open('$SHARED_DIR/keys/kem_${key_id}_${source}.der', 'wb') as f:
    f.write(x509_pubkey)

# 转换为 PEM
pem_data = '-----BEGIN PUBLIC KEY-----\n'
pem_data += base64.encodebytes(x509_pubkey).decode()
pem_data += '-----END PUBLIC KEY-----\n'
with open('$pubkey_pem', 'w') as f:
    f.write(pem_data)
print('  公钥转换完成')
"
    fi
    
    # 封装 - 生成密文和共享密钥
    local ct_file="$SHARED_DIR/ciphertexts/kem_${key_id}_${source}_by_openssl.bin"
    local ss_file="$SHARED_DIR/ciphertexts/kem_${key_id}_${source}_by_openssl_ss.bin"
    
    $OPENSSL_BIN pkeyutl -encap -inkey "$pubkey_pem" -pubin \
        -out "$ct_file" -secret "$ss_file"
    
    # 保存为 JSON
    local ct_b64=$(base64 -w0 "$ct_file")
    local ss_b64=$(base64 -w0 "$ss_file")
    cat > "$SHARED_DIR/ciphertexts/kem_${key_id}_${source}_by_openssl.json" << EOF
{
  "algorithm": "$ossl_alg",
  "library": "openssl",
  "ciphertext": "$ct_b64",
  "shared_secret": "$ss_b64",
  "key_source": "$source"
}
EOF
    
    echo "  共享密钥: $(cat $ss_file | xxd -p | head -c 64)..."
    echo "  ✓ 封装成功"
}

kem_decaps() {
    local algorithm="$1"
    local key_id="$2"
    local encapper="$3"
    local ossl_alg=$(map_kem_algorithm "$algorithm")
    
    echo "[OpenSSL] KEM 解封装"
    echo "  封装者: $encapper"
    
    local privkey_pem="$SHARED_DIR/keys/kem_${key_id}_openssl.pem"
    local ct_file="$SHARED_DIR/ciphertexts/kem_${key_id}_openssl_by_${encapper}.bin"
    local ss_file="$SHARED_DIR/ciphertexts/kem_${key_id}_openssl_by_${encapper}_decap_ss.bin"
    
    # 如果密文来自其他库，从 JSON 提取
    if [ "$encapper" != "openssl" ]; then
        local ct_json="$SHARED_DIR/ciphertexts/kem_${key_id}_openssl_by_${encapper}.json"
        if [ -f "$ct_json" ]; then
            python3 -c "
import json, base64
with open('$ct_json') as f:
    data = json.load(f)
with open('$ct_file', 'wb') as f:
    f.write(base64.b64decode(data['ciphertext']))
"
        fi
    fi
    
    # 解封装
    $OPENSSL_BIN pkeyutl -decap -inkey "$privkey_pem" \
        -in "$ct_file" -secret "$ss_file"
    
    # 保存解封装后的共享密钥为 JSON
    local ss_b64=$(base64 -w0 "$ss_file")
    cat > "$SHARED_DIR/ciphertexts/kem_${key_id}_openssl_by_${encapper}_decap.json" << EOF
{
  "algorithm": "$ossl_alg",
  "decapsulator": "openssl",
  "encapsulator": "$encapper",
  "shared_secret": "$ss_b64"
}
EOF
    
    echo "  共享密钥: $(cat $ss_file | xxd -p | head -c 64)..."
    echo "  ✓ 解封装成功"
}

# ==================== 主入口 ====================

case "$1" in
    check)
        check_openssl_version
        ;;
    list)
        echo "=== OpenSSL 3.6 PQC 算法 ==="
        check_openssl_version
        echo ""
        echo "签名算法:"
        $OPENSSL_BIN list -signature-algorithms 2>/dev/null | grep -i -E "(ML-DSA|mldsa)" || echo "  (无)"
        echo ""
        echo "KEM 算法:"
        $OPENSSL_BIN list -kem-algorithms 2>/dev/null | grep -i -E "(ML-KEM|mlkem)" || echo "  (无)"
        ;;
    sig-keygen)
        shift
        algorithm="ML-DSA-65"
        key_id=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -a|--algorithm) algorithm="$2"; shift 2 ;;
                -i|--key-id) key_id="$2"; shift 2 ;;
                *) shift ;;
            esac
        done
        if [ -z "$key_id" ]; then
            echo "错误: 需要指定 -i/--key-id"
            exit 1
        fi
        sig_keygen "$algorithm" "$key_id"
        ;;
    sig-sign)
        shift
        algorithm="ML-DSA-65"
        key_id=""
        message=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -a|--algorithm) algorithm="$2"; shift 2 ;;
                -i|--key-id) key_id="$2"; shift 2 ;;
                -m|--message) message="$2"; shift 2 ;;
                *) shift ;;
            esac
        done
        if [ -z "$key_id" ]; then
            echo "错误: 需要指定 -i/--key-id"
            exit 1
        fi
        sig_sign "$algorithm" "$key_id" "$message"
        ;;
    sig-verify)
        shift
        algorithm="ML-DSA-65"
        key_id=""
        source="openssl"
        signer="openssl"
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -a|--algorithm) algorithm="$2"; shift 2 ;;
                -i|--key-id) key_id="$2"; shift 2 ;;
                -s|--source) source="$2"; shift 2 ;;
                --signer) signer="$2"; shift 2 ;;
                *) shift ;;
            esac
        done
        if [ -z "$key_id" ]; then
            echo "错误: 需要指定 -i/--key-id"
            exit 1
        fi
        sig_verify "$algorithm" "$key_id" "$source" "$signer"
        ;;
    kem-keygen)
        shift
        algorithm="ML-KEM-768"
        key_id=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -a|--algorithm) algorithm="$2"; shift 2 ;;
                -i|--key-id) key_id="$2"; shift 2 ;;
                *) shift ;;
            esac
        done
        if [ -z "$key_id" ]; then
            echo "错误: 需要指定 -i/--key-id"
            exit 1
        fi
        kem_keygen "$algorithm" "$key_id"
        ;;
    kem-encaps)
        shift
        algorithm="ML-KEM-768"
        key_id=""
        source="openssl"
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -a|--algorithm) algorithm="$2"; shift 2 ;;
                -i|--key-id) key_id="$2"; shift 2 ;;
                -s|--source) source="$2"; shift 2 ;;
                *) shift ;;
            esac
        done
        if [ -z "$key_id" ]; then
            echo "错误: 需要指定 -i/--key-id"
            exit 1
        fi
        kem_encaps "$algorithm" "$key_id" "$source"
        ;;
    kem-decaps)
        shift
        algorithm="ML-KEM-768"
        key_id=""
        encapper="openssl"
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -a|--algorithm) algorithm="$2"; shift 2 ;;
                -i|--key-id) key_id="$2"; shift 2 ;;
                -e|--encapper) encapper="$2"; shift 2 ;;
                *) shift ;;
            esac
        done
        if [ -z "$key_id" ]; then
            echo "错误: 需要指定 -i/--key-id"
            exit 1
        fi
        kem_decaps "$algorithm" "$key_id" "$encapper"
        ;;
    *)
        echo "用法: $0 <命令> [选项]"
        echo ""
        echo "命令:"
        echo "  check                    检查 OpenSSL 版本"
        echo "  list                     列出支持的 PQC 算法"
        echo "  sig-keygen               生成签名密钥对"
        echo "  sig-sign                 签名消息"
        echo "  sig-verify               验证签名"
        echo "  kem-keygen               生成 KEM 密钥对"
        echo "  kem-encaps               KEM 封装"
        echo "  kem-decaps               KEM 解封装"
        echo ""
        echo "选项:"
        echo "  -a, --algorithm ALG      算法名称"
        echo "  -i, --key-id ID          密钥标识"
        echo "  -m, --message MSG        消息内容"
        echo "  -s, --source SRC         公钥来源库"
        echo "  -e, --encapper ENC       封装者库"
        echo "  --signer SIGNER          签名者库"
        ;;
esac
