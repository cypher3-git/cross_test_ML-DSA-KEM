# 后量子密码算法交叉验证项目

本项目用于验证 **liboqs** 库与 **OpenSSL 3.6** 和 **PQMagic** 的后量子密码算法互操作性。

## 支持的算法

### FIPS 203 ML-KEM (密钥封装机制)
| 参数集 | 安全级别 | 公钥大小 | 密文大小 |
|--------|----------|----------|----------|
| ML-KEM-512 | 1 (128-bit) | 800 bytes | 768 bytes |
| ML-KEM-768 | 3 (192-bit) | 1184 bytes | 1088 bytes |
| ML-KEM-1024 | 5 (256-bit) | 1568 bytes | 1568 bytes |

### FIPS 204 ML-DSA (数字签名)
| 参数集 | 安全级别 | 公钥大小 | 签名大小 |
|--------|----------|----------|----------|
| ML-DSA-44 | 2 (128-bit) | 1312 bytes | 2420 bytes |
| ML-DSA-65 | 3 (192-bit) | 1952 bytes | 3293 bytes |
| ML-DSA-87 | 5 (256-bit) | 2592 bytes | 4595 bytes |

## 测试库

| 库 | 版本 | 说明 |
|---|---|---|
| **liboqs** | 0.15.0 | Open Quantum Safe 项目，C 语言实现 |
| **OpenSSL** | 3.6.0 | 原生支持 ML-KEM/ML-DSA |
| **PQMagic** | - | 上海交通大学开发，支持 FIPS 203/204/205 |

## 目录结构

```
cross_test/
├── cross_verify.py        # 主交叉验证脚本
├── key_converter.py       # 密钥格式转换工具
├── clean.sh               # 清理测试生成的中间文件
├── liboqs_test/           # liboqs 操作脚本
│   └── pqc_ops.py
├── openssl_test/          # OpenSSL 操作脚本
│   └── pqc_ops.sh
├── pqmagic_test/          # PQMagic 操作脚本
│   └── pqc_ops.py
├── shared/                # 库间交换数据
│   ├── keys/              # 公钥/私钥文件
│   ├── signatures/        # 签名文件
│   └── ciphertexts/       # KEM 密文文件
└── results/               # 测试结果 (JSON)
```

## 安装依赖

### 1. liboqs + liboqs-python
```bash
# 编译 liboqs (启用 ML-KEM)
git clone https://github.com/open-quantum-safe/liboqs.git
cd liboqs && mkdir build && cd build
cmake -DBUILD_SHARED_LIBS=ON -DOQS_ENABLE_KEM_ML_KEM=ON -DOQS_ENABLE_SIG_ML_DSA=ON ..
make -j$(nproc) && sudo make install && sudo ldconfig

# 安装 Python 绑定
pip3 install liboqs-python
```

### 2. OpenSSL 3.6
```bash
# 从源码编译 OpenSSL 3.6
wget https://www.openssl.org/source/openssl-3.6.0.tar.gz
tar xzf openssl-3.6.0.tar.gz && cd openssl-3.6.0
./config --prefix=/usr/local/openssl-3.6
make -j$(nproc) && sudo make install
```

### 3. PQMagic
```bash
pip3 install pqmagic
```

## 运行测试

### 基本用法
```bash
# 默认测试 (ML-KEM-768 + ML-DSA-65)
python3 cross_verify.py

# 只测试 KEM
python3 cross_verify.py --kem ML-KEM-768 --no-sig

# 只测试签名
python3 cross_verify.py --sig ML-DSA-65 --no-kem
```

### 测试多个参数集
```bash
# 测试所有 KEM 参数集
python3 cross_verify.py --all-kem --no-sig

# 测试所有签名参数集
python3 cross_verify.py --all-sig --no-kem

# 测试所有算法的所有参数集
python3 cross_verify.py --all

# 指定特定参数集
python3 cross_verify.py --kem ML-KEM-512 ML-KEM-1024 --no-sig
python3 cross_verify.py --sig ML-DSA-44 ML-DSA-87 --no-kem
```

### 命令行参数
| 参数 | 说明 |
|------|------|
| `--kem ALG [ALG ...]` | 指定 KEM 算法 |
| `--sig ALG [ALG ...]` | 指定签名算法 |
| `--all-kem` | 测试所有 KEM 参数集 |
| `--all-sig` | 测试所有签名参数集 |
| `--all` | 测试所有算法 |
| `--no-kem` | 跳过 KEM 测试 |
| `--no-sig` | 跳过签名测试 |
| `-q, --quiet` | 安静模式 |

## 测试流程

### KEM 交叉验证
```
库A 生成密钥对 → 库B 使用公钥封装 → 库A 使用私钥解封装 → 比较共享密钥
```

### 签名交叉验证
```
库A 生成密钥对 → 库A 签名消息 → 库B 验证签名
```

## 测试结果示例

```
============================================================
KEM 交叉验证 (ML-KEM-768)
============================================================

--- KEM 测试: liboqs 生成密钥 → openssl 封装 → liboqs 解封装 ---
[1] liboqs 生成密钥对...
  ✓ 密钥生成成功
[2] openssl 进行封装...
  ✓ 封装成功
[3] liboqs 进行解封装...
  ✓ 解封装成功
[4] 比较共享密钥...
  ✓ 共享密钥一致 - 测试通过!

============================================================
测试结果总结
============================================================

总计: 5/5 测试通过

  [✓ PASS] KEM ML-KEM-768: liboqs → liboqs
  [✓ PASS] KEM ML-KEM-768: liboqs → pqmagic
  [✓ PASS] KEM ML-KEM-768: pqmagic → liboqs
  [✓ PASS] KEM ML-KEM-768: liboqs → openssl
  [✓ PASS] KEM ML-KEM-768: openssl → liboqs
```

## 密钥格式

| 库 | 公钥格式 | 说明 |
|---|---|---|
| liboqs | 原始 (raw) | 纯公钥字节 |
| PQMagic | 原始 (raw) | 纯公钥字节 |
| OpenSSL | X.509 SubjectPublicKeyInfo | 包含 OID 和 ASN.1 结构 |

`key_converter.py` 提供格式转换功能，自动处理跨库密钥格式差异。

## 参考资料

- [NIST FIPS 203 - ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 - ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [liboqs](https://github.com/open-quantum-safe/liboqs)
- [PQMagic](https://github.com/pqcrypto-cn/PQMagic)
- [OpenSSL 3.6](https://github.com/openssl/openssl/releases/tag/openssl-3.6.0)

## License

MIT License
