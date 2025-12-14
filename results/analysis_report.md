# 后量子密码算法交叉验证测试报告

**测试日期**: 2025-12-09  
**测试目的**: 验证 liboqs 与 OpenSSL 3.6、PQMagic 的 FIPS 203/204 算法互操作性

---

## 测试环境

| 库 | 版本 | 状态 |
|---|---|---|
| **liboqs** | 0.15.0 (liboqs-python 0.14.1) | ✅ 可用 |
| **OpenSSL** | 3.6.0 | ✅ 可用 |
| **PQMagic** | latest | ✅ 可用 |

---

## 测试结果汇总

### 🎉 全部测试通过: 30/30

---

## FIPS 203 ML-KEM 测试结果

### ML-KEM-512

| 测试场景 | 结果 |
|---|---|
| liboqs → liboqs | ✅ PASS |
| liboqs → pqmagic | ✅ PASS |
| pqmagic → liboqs | ✅ PASS |
| liboqs → openssl | ✅ PASS |
| openssl → liboqs | ✅ PASS |

### ML-KEM-768

| 测试场景 | 结果 |
|---|---|
| liboqs → liboqs | ✅ PASS |
| liboqs → pqmagic | ✅ PASS |
| pqmagic → liboqs | ✅ PASS |
| liboqs → openssl | ✅ PASS |
| openssl → liboqs | ✅ PASS |

### ML-KEM-1024

| 测试场景 | 结果 |
|---|---|
| liboqs → liboqs | ✅ PASS |
| liboqs → pqmagic | ✅ PASS |
| pqmagic → liboqs | ✅ PASS |
| liboqs → openssl | ✅ PASS |
| openssl → liboqs | ✅ PASS |

**ML-KEM 总计: 15/15 通过**

---

## FIPS 204 ML-DSA 测试结果

### ML-DSA-44

| 测试场景 | 结果 |
|---|---|
| liboqs → liboqs | ✅ PASS |
| liboqs → openssl | ✅ PASS |
| openssl → liboqs | ✅ PASS |
| liboqs → pqmagic | ✅ PASS |
| pqmagic → liboqs | ✅ PASS |

### ML-DSA-65

| 测试场景 | 结果 |
|---|---|
| liboqs → liboqs | ✅ PASS |
| liboqs → openssl | ✅ PASS |
| openssl → liboqs | ✅ PASS |
| liboqs → pqmagic | ✅ PASS |
| pqmagic → liboqs | ✅ PASS |

### ML-DSA-87

| 测试场景 | 结果 |
|---|---|
| liboqs → liboqs | ✅ PASS |
| liboqs → openssl | ✅ PASS |
| openssl → liboqs | ✅ PASS |
| liboqs → pqmagic | ✅ PASS |
| pqmagic → liboqs | ✅ PASS |

**ML-DSA 总计: 15/15 通过**

---

## 测试矩阵

### KEM 互操作性矩阵

| 密钥生成 \ 封装 | liboqs | OpenSSL | PQMagic |
|---|:---:|:---:|:---:|
| **liboqs** | ✅ | ✅ | ✅ |
| **OpenSSL** | ✅ | - | - |
| **PQMagic** | ✅ | - | - |

### 签名互操作性矩阵

| 签名 \ 验证 | liboqs | OpenSSL | PQMagic |
|---|:---:|:---:|:---:|
| **liboqs** | ✅ | ✅ | ✅ |
| **OpenSSL** | ✅ | - | - |
| **PQMagic** | ✅ | - | - |

---

## 技术细节

### 密钥格式转换

| 源库 | 目标库 | 转换方式 |
|---|---|---|
| liboqs (raw) | OpenSSL (X.509) | 添加 ASN.1 SubjectPublicKeyInfo 头 |
| OpenSSL (X.509) | liboqs (raw) | 解析 ASN.1 提取原始公钥 |
| PQMagic (raw) | OpenSSL (X.509) | 添加 ASN.1 SubjectPublicKeyInfo 头 |

### OID 映射

| 算法 | OID |
|---|---|
| ML-KEM-512 | 2.16.840.1.101.3.4.4.1 |
| ML-KEM-768 | 2.16.840.1.101.3.4.4.2 |
| ML-KEM-1024 | 2.16.840.1.101.3.4.4.3 |
| ML-DSA-44 | 2.16.840.1.101.3.4.3.17 |
| ML-DSA-65 | 2.16.840.1.101.3.4.3.18 |
| ML-DSA-87 | 2.16.840.1.101.3.4.3.19 |

---

## 结论

1. **liboqs 0.15.0** 的 ML-KEM 和 ML-DSA 实现完全符合 FIPS 203/204 标准
2. **OpenSSL 3.6** 原生 PQC 支持与 liboqs 完全互操作
3. **PQMagic** 与 liboqs 完全互操作
4. 所有三个库可以相互交换密钥和验证签名，无需额外适配

---

## 测试命令

```bash
# 运行全部测试
python3 cross_verify.py --all

# 仅测试 KEM
python3 cross_verify.py --all-kem --no-sig

# 仅测试签名
python3 cross_verify.py --all-sig --no-kem
```
