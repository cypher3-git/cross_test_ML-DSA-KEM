#!/usr/bin/env python3
"""
密钥格式转换工具
在 liboqs (原始格式) 和 Bouncy Castle (X.509/PKCS#8 格式) 之间转换
"""

import json
import base64
import struct
from pathlib import Path

# ML-DSA (Dilithium) OID: 2.16.840.1.101.3.4.3.17 (ML-DSA-65)
# 参考: https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration

# Dilithium OIDs (Bouncy Castle 使用)
DILITHIUM_OIDS = {
    "DILITHIUM2": bytes.fromhex("060b2b0601040102820b0c0402"),  # 1.3.6.1.4.1.2.267.12.4.2
    "DILITHIUM3": bytes.fromhex("060b2b0601040102820b0c0605"),  # 1.3.6.1.4.1.2.267.12.6.5
    "DILITHIUM5": bytes.fromhex("060b2b0601040102820b0c0806"),  # 1.3.6.1.4.1.2.267.12.8.6
}

# ML-DSA OIDs (NIST 标准) - 正确的 DER 编码
# OID 2.16.840.1.101.3.4.3.x 编码为 9 字节
MLDSA_OIDS = {
    "ML-DSA-44": bytes.fromhex("0609608648016503040311"),  # 2.16.840.1.101.3.4.3.17
    "ML-DSA-65": bytes.fromhex("0609608648016503040312"),  # 2.16.840.1.101.3.4.3.18
    "ML-DSA-87": bytes.fromhex("0609608648016503040313"),  # 2.16.840.1.101.3.4.3.19
}

# ML-KEM OIDs (NIST 标准 FIPS 203)
# OID 2.16.840.1.101.3.4.4.x
MLKEM_OIDS = {
    "ML-KEM-512": bytes.fromhex("0609608648016503040401"),   # 2.16.840.1.101.3.4.4.1
    "ML-KEM-768": bytes.fromhex("0609608648016503040402"),   # 2.16.840.1.101.3.4.4.2
    "ML-KEM-1024": bytes.fromhex("0609608648016503040403"),  # 2.16.840.1.101.3.4.4.3
}

# 公钥长度
PUBKEY_LENGTHS = {
    "DILITHIUM2": 1312,
    "DILITHIUM3": 1952,
    "DILITHIUM5": 2592,
    "ML-DSA-44": 1312,
    "ML-DSA-65": 1952,
    "ML-DSA-87": 2592,
    "ML-KEM-512": 800,
    "ML-KEM-768": 1184,
    "ML-KEM-1024": 1568,
}


def encode_length(length):
    """ASN.1 DER 长度编码"""
    if length < 128:
        return bytes([length])
    elif length < 256:
        return bytes([0x81, length])
    elif length < 65536:
        return bytes([0x82, (length >> 8) & 0xff, length & 0xff])
    else:
        return bytes([0x83, (length >> 16) & 0xff, (length >> 8) & 0xff, length & 0xff])


def decode_length(data, offset):
    """ASN.1 DER 长度解码"""
    if data[offset] < 128:
        return data[offset], offset + 1
    num_bytes = data[offset] & 0x7f
    length = 0
    for i in range(num_bytes):
        length = (length << 8) | data[offset + 1 + i]
    return length, offset + 1 + num_bytes


def raw_to_x509_pubkey(raw_pubkey: bytes, algorithm: str, target_lib: str = "openssl") -> bytes:
    """
    将原始公钥转换为 X.509 SubjectPublicKeyInfo 格式
    
    SubjectPublicKeyInfo ::= SEQUENCE {
        algorithm AlgorithmIdentifier,
        subjectPublicKey BIT STRING
    }
    
    AlgorithmIdentifier ::= SEQUENCE {
        algorithm OBJECT IDENTIFIER,
        parameters ANY DEFINED BY algorithm OPTIONAL
    }
    
    target_lib: "openssl" 使用 ML-DSA OID, "bc" 使用 Dilithium OID
    """
    # 根据算法类型选择 OID
    if algorithm in MLKEM_OIDS:
        # ML-KEM 算法
        oid = MLKEM_OIDS[algorithm]
    elif target_lib == "bc":
        # BC 使用 Dilithium OID
        if algorithm in DILITHIUM_OIDS:
            oid = DILITHIUM_OIDS[algorithm]
        elif algorithm == "ML-DSA-44":
            oid = DILITHIUM_OIDS["DILITHIUM2"]
        elif algorithm == "ML-DSA-65":
            oid = DILITHIUM_OIDS["DILITHIUM3"]
        elif algorithm == "ML-DSA-87":
            oid = DILITHIUM_OIDS["DILITHIUM5"]
        else:
            raise ValueError(f"不支持的算法: {algorithm}")
    else:
        # OpenSSL 使用 ML-DSA OID
        if algorithm in MLDSA_OIDS:
            oid = MLDSA_OIDS[algorithm]
        elif algorithm == "DILITHIUM2":
            oid = MLDSA_OIDS["ML-DSA-44"]
        elif algorithm == "DILITHIUM3":
            oid = MLDSA_OIDS["ML-DSA-65"]
        elif algorithm == "DILITHIUM5":
            oid = MLDSA_OIDS["ML-DSA-87"]
        else:
            raise ValueError(f"不支持的算法: {algorithm}")
    
    # AlgorithmIdentifier: SEQUENCE { OID, NULL (可选) }
    # 对于 Dilithium，没有参数
    alg_id_content = oid
    alg_id = bytes([0x30]) + encode_length(len(alg_id_content)) + alg_id_content
    
    # BIT STRING: 前面加一个字节表示未使用的位数 (0)
    bit_string_content = bytes([0x00]) + raw_pubkey
    bit_string = bytes([0x03]) + encode_length(len(bit_string_content)) + bit_string_content
    
    # SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier, BIT STRING }
    spki_content = alg_id + bit_string
    spki = bytes([0x30]) + encode_length(len(spki_content)) + spki_content
    
    return spki


def x509_to_raw_pubkey(x509_pubkey: bytes) -> bytes:
    """
    从 X.509 SubjectPublicKeyInfo 格式提取原始公钥
    """
    # 解析外层 SEQUENCE
    if x509_pubkey[0] != 0x30:
        raise ValueError("无效的 X.509 公钥格式")
    
    seq_len, offset = decode_length(x509_pubkey, 1)
    
    # 跳过 AlgorithmIdentifier SEQUENCE
    if x509_pubkey[offset] != 0x30:
        raise ValueError("无效的 AlgorithmIdentifier")
    alg_len, alg_offset = decode_length(x509_pubkey, offset + 1)
    offset = alg_offset + alg_len
    
    # 解析 BIT STRING
    if x509_pubkey[offset] != 0x03:
        raise ValueError("无效的 BIT STRING")
    bit_len, bit_offset = decode_length(x509_pubkey, offset + 1)
    
    # 跳过未使用位数字节
    if x509_pubkey[bit_offset] != 0x00:
        raise ValueError("BIT STRING 有未使用的位")
    
    raw_pubkey = x509_pubkey[bit_offset + 1:bit_offset + bit_len]
    return raw_pubkey


def convert_liboqs_to_bc(key_file: Path, output_file: Path, algorithm: str):
    """将 liboqs 密钥文件转换为 BC 兼容格式"""
    with open(key_file) as f:
        data = json.load(f)
    
    raw_pubkey = base64.b64decode(data["public_key"])
    x509_pubkey = raw_to_x509_pubkey(raw_pubkey, algorithm)
    
    # 更新数据
    data["public_key"] = base64.b64encode(x509_pubkey).decode()
    data["public_key_format"] = "X.509"
    data["original_format"] = "raw"
    
    with open(output_file, "w") as f:
        json.dump(data, f, indent=2)
    
    print(f"转换完成: {key_file} -> {output_file}")
    print(f"  原始公钥长度: {len(raw_pubkey)} bytes")
    print(f"  X.509 公钥长度: {len(x509_pubkey)} bytes")


def convert_bc_to_liboqs(key_file: Path, output_file: Path):
    """将 BC 密钥文件转换为 liboqs 兼容格式"""
    with open(key_file) as f:
        data = json.load(f)
    
    x509_pubkey = base64.b64decode(data["public_key"])
    raw_pubkey = x509_to_raw_pubkey(x509_pubkey)
    
    # 更新数据
    data["public_key"] = base64.b64encode(raw_pubkey).decode()
    data["public_key_format"] = "raw"
    data["original_format"] = "X.509"
    
    with open(output_file, "w") as f:
        json.dump(data, f, indent=2)
    
    print(f"转换完成: {key_file} -> {output_file}")
    print(f"  X.509 公钥长度: {len(x509_pubkey)} bytes")
    print(f"  原始公钥长度: {len(raw_pubkey)} bytes")


if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="密钥格式转换工具")
    parser.add_argument("direction", choices=["liboqs-to-bc", "bc-to-liboqs"])
    parser.add_argument("input_file", type=Path)
    parser.add_argument("output_file", type=Path)
    parser.add_argument("-a", "--algorithm", default="DILITHIUM3")
    
    args = parser.parse_args()
    
    if args.direction == "liboqs-to-bc":
        convert_liboqs_to_bc(args.input_file, args.output_file, args.algorithm)
    else:
        convert_bc_to_liboqs(args.input_file, args.output_file)
