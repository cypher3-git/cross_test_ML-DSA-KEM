#!/bin/bash
# liboqs 交叉验证环境安装脚本

set -e

echo "=========================================="
echo "liboqs 交叉验证环境安装"
echo "=========================================="

# 颜色输出
RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'

print_status() {
    echo -e "${GREEN}[✓]${NC} $1"
}

print_error() {
    echo -e "${RED}[✗]${NC} $1"
}

# 1. 安装 Python 依赖
echo ""
echo ">>> 步骤 1: 安装 Python 依赖 (liboqs-python)"
echo "-------------------------------------------"

if pip3 show liboqs-python > /dev/null 2>&1; then
    print_status "liboqs-python 已安装"
else
    echo "正在安装 liboqs-python..."
    pip3 install liboqs-python
    print_status "liboqs-python 安装完成"
fi

# 2. 检查/安装 OpenSSL oqs-provider
echo ""
echo ">>> 步骤 2: 检查 OpenSSL oqs-provider"
echo "-------------------------------------------"

if openssl list -providers 2>/dev/null | grep -q oqs; then
    print_status "oqs-provider 已安装"
else
    print_error "oqs-provider 未安装"
    echo ""
    echo "请手动安装 oqs-provider:"
    echo "  git clone https://github.com/open-quantum-safe/oqs-provider.git"
    echo "  cd oqs-provider && mkdir build && cd build"
    echo "  cmake -DOPENSSL_ROOT_DIR=/usr/local/openssl .. && make && sudo make install"
    echo ""
    echo "或者使用预编译包 (如果可用)"
fi

# 3. 检查/安装 Java 和 Bouncy Castle
echo ""
echo ">>> 步骤 3: 检查 Java 环境"
echo "-------------------------------------------"

if command -v java &> /dev/null; then
    print_status "Java 已安装: $(java -version 2>&1 | head -1)"
else
    print_error "Java 未安装"
    echo "请安装 Java: sudo apt install default-jdk"
fi

# 4. 下载 Bouncy Castle JAR
echo ""
echo ">>> 步骤 4: 下载 Bouncy Castle 库"
echo "-------------------------------------------"

BC_DIR="bouncycastle_test/lib"
mkdir -p "$BC_DIR"

BC_PROV="bcprov-jdk18on-1.78.1.jar"
BC_PQC="bcpqc-jdk18on-1.78.1.jar"
BC_UTIL="bcutil-jdk18on-1.78.1.jar"

if [ -f "$BC_DIR/$BC_PROV" ] && [ -f "$BC_DIR/$BC_PQC" ]; then
    print_status "Bouncy Castle JAR 已存在"
else
    echo "正在下载 Bouncy Castle..."
    wget -q -P "$BC_DIR" "https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/1.78.1/$BC_PROV" || print_error "下载 bcprov 失败"
    wget -q -P "$BC_DIR" "https://repo1.maven.org/maven2/org/bouncycastle/bcpqc-jdk18on/1.78.1/$BC_PQC" || print_error "下载 bcpqc 失败"
    wget -q -P "$BC_DIR" "https://repo1.maven.org/maven2/org/bouncycastle/bcutil-jdk18on/1.78.1/$BC_UTIL" || print_error "下载 bcutil 失败"
    print_status "Bouncy Castle 下载完成"
fi

echo ""
echo "=========================================="
echo "环境检查完成"
echo "=========================================="
echo ""
echo "下一步: 运行 python3 cross_verify.py 进行交叉验证"
