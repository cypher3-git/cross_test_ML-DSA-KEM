#!/usr/bin/env python3
"""
liboqs PQC 操作模块
提供 KEM 和签名的密钥生成、封装/解封装、签名/验签功能
"""

import os
import sys
import json
import base64
import argparse
from pathlib import Path

try:
    import oqs
except ImportError:
    print("错误: 请先安装 liboqs-python: pip3 install liboqs-python")
    sys.exit(1)

# 支持的算法
SUPPORTED_KEMS = ["Kyber768", "Kyber1024", "Kyber512"]
SUPPORTED_SIGS = ["Dilithium3", "Dilithium5", "Falcon-512", "Falcon-1024", "SPHINCS+-SHA2-128f-simple"]

SHARED_DIR = Path(__file__).parent.parent / "shared"


def ensure_dirs():
    """确保共享目录存在"""
    (SHARED_DIR / "keys").mkdir(parents=True, exist_ok=True)
    (SHARED_DIR / "signatures").mkdir(parents=True, exist_ok=True)
    (SHARED_DIR / "ciphertexts").mkdir(parents=True, exist_ok=True)


def list_algorithms():
    """列出所有支持的算法"""
    print("=== liboqs 支持的算法 ===")
    print("\nKEM 算法:")
    for alg in oqs.get_enabled_kem_mechanisms():
        marker = " [推荐]" if alg in SUPPORTED_KEMS else ""
        print(f"  - {alg}{marker}")
    
    print("\n签名算法:")
    for alg in oqs.get_enabled_sig_mechanisms():
        marker = " [推荐]" if alg in SUPPORTED_SIGS else ""
        print(f"  - {alg}{marker}")


# ==================== KEM 操作 ====================

def kem_keygen(algorithm: str, key_id: str):
    """生成 KEM 密钥对"""
    ensure_dirs()
    
    with oqs.KeyEncapsulation(algorithm) as kem:
        public_key = kem.generate_keypair()
        secret_key = kem.export_secret_key()
    
    # 保存密钥
    key_data = {
        "algorithm": algorithm,
        "key_id": key_id,
        "source": "liboqs",
        "public_key": base64.b64encode(public_key).decode(),
        "secret_key": base64.b64encode(secret_key).decode()
    }
    
    key_file = SHARED_DIR / "keys" / f"kem_{key_id}_liboqs.json"
    with open(key_file, "w") as f:
        json.dump(key_data, f, indent=2)
    
    # 单独保存公钥 (供其他库使用)
    pub_file = SHARED_DIR / "keys" / f"kem_{key_id}_liboqs.pub"
    with open(pub_file, "wb") as f:
        f.write(public_key)
    
    print(f"[liboqs] KEM 密钥对已生成: {key_file}")
    print(f"  算法: {algorithm}")
    print(f"  公钥长度: {len(public_key)} bytes")
    print(f"  私钥长度: {len(secret_key)} bytes")
    
    return public_key, secret_key


def kem_encapsulate(algorithm: str, key_id: str, source: str = "liboqs"):
    """使用公钥进行封装"""
    ensure_dirs()
    
    # 读取公钥
    pub_file = SHARED_DIR / "keys" / f"kem_{key_id}_{source}.pub"
    if not pub_file.exists():
        # 尝试从 JSON 读取
        key_file = SHARED_DIR / "keys" / f"kem_{key_id}_{source}.json"
        if key_file.exists():
            with open(key_file) as f:
                key_data = json.load(f)
            public_key = base64.b64decode(key_data["public_key"])
        else:
            print(f"错误: 找不到公钥文件 {pub_file}")
            return None, None
    else:
        with open(pub_file, "rb") as f:
            public_key = f.read()
    
    # 封装
    with oqs.KeyEncapsulation(algorithm) as kem:
        ciphertext, shared_secret = kem.encap_secret(public_key)
    
    # 保存密文和共享密钥
    encap_data = {
        "algorithm": algorithm,
        "key_id": key_id,
        "encapsulator": "liboqs",
        "key_source": source,
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "shared_secret": base64.b64encode(shared_secret).decode()
    }
    
    ct_file = SHARED_DIR / "ciphertexts" / f"kem_{key_id}_{source}_by_liboqs.json"
    with open(ct_file, "w") as f:
        json.dump(encap_data, f, indent=2)
    
    print(f"[liboqs] KEM 封装完成: {ct_file}")
    print(f"  密文长度: {len(ciphertext)} bytes")
    print(f"  共享密钥长度: {len(shared_secret)} bytes")
    
    return ciphertext, shared_secret


def kem_decapsulate(algorithm: str, key_id: str, encapsulator: str = "liboqs"):
    """使用私钥进行解封装"""
    ensure_dirs()
    
    # 读取私钥
    key_file = SHARED_DIR / "keys" / f"kem_{key_id}_liboqs.json"
    if not key_file.exists():
        print(f"错误: 找不到私钥文件 {key_file}")
        return None
    
    with open(key_file) as f:
        key_data = json.load(f)
    secret_key = base64.b64decode(key_data["secret_key"])
    
    # 读取密文
    ct_file = SHARED_DIR / "ciphertexts" / f"kem_{key_id}_liboqs_by_{encapsulator}.json"
    if not ct_file.exists():
        print(f"错误: 找不到密文文件 {ct_file}")
        return None
    
    with open(ct_file) as f:
        encap_data = json.load(f)
    ciphertext = base64.b64decode(encap_data["ciphertext"])
    
    # 解封装
    with oqs.KeyEncapsulation(algorithm, secret_key) as kem:
        shared_secret = kem.decap_secret(ciphertext)
    
    # 保存解封装后的共享密钥
    decap_file = SHARED_DIR / "ciphertexts" / f"kem_{key_id}_liboqs_by_{encapsulator}_decap.json"
    with open(decap_file, "w") as f:
        json.dump({
            "algorithm": algorithm,
            "decapsulator": "liboqs",
            "encapsulator": encapsulator,
            "shared_secret": base64.b64encode(shared_secret).decode()
        }, f, indent=2)
    
    print(f"[liboqs] KEM 解封装完成")
    print(f"  共享密钥长度: {len(shared_secret)} bytes")
    print(f"  共享密钥 (hex): {shared_secret.hex()[:64]}...")
    
    return shared_secret


# ==================== 签名操作 ====================

def sig_keygen(algorithm: str, key_id: str):
    """生成签名密钥对"""
    ensure_dirs()
    
    with oqs.Signature(algorithm) as sig:
        public_key = sig.generate_keypair()
        secret_key = sig.export_secret_key()
    
    # 保存密钥
    key_data = {
        "algorithm": algorithm,
        "key_id": key_id,
        "source": "liboqs",
        "public_key": base64.b64encode(public_key).decode(),
        "secret_key": base64.b64encode(secret_key).decode()
    }
    
    key_file = SHARED_DIR / "keys" / f"sig_{key_id}_liboqs.json"
    with open(key_file, "w") as f:
        json.dump(key_data, f, indent=2)
    
    # 单独保存公钥
    pub_file = SHARED_DIR / "keys" / f"sig_{key_id}_liboqs.pub"
    with open(pub_file, "wb") as f:
        f.write(public_key)
    
    print(f"[liboqs] 签名密钥对已生成: {key_file}")
    print(f"  算法: {algorithm}")
    print(f"  公钥长度: {len(public_key)} bytes")
    print(f"  私钥长度: {len(secret_key)} bytes")
    
    return public_key, secret_key


def sig_sign(algorithm: str, key_id: str, message: bytes):
    """签名消息"""
    ensure_dirs()
    
    # 读取私钥
    key_file = SHARED_DIR / "keys" / f"sig_{key_id}_liboqs.json"
    if not key_file.exists():
        print(f"错误: 找不到私钥文件 {key_file}")
        return None
    
    with open(key_file) as f:
        key_data = json.load(f)
    secret_key = base64.b64decode(key_data["secret_key"])
    
    # 签名
    with oqs.Signature(algorithm, secret_key) as sig:
        signature = sig.sign(message)
    
    # 保存签名
    sig_data = {
        "algorithm": algorithm,
        "key_id": key_id,
        "signer": "liboqs",
        "message": base64.b64encode(message).decode(),
        "signature": base64.b64encode(signature).decode()
    }
    
    sig_file = SHARED_DIR / "signatures" / f"sig_{key_id}_liboqs.json"
    with open(sig_file, "w") as f:
        json.dump(sig_data, f, indent=2)
    
    print(f"[liboqs] 签名完成: {sig_file}")
    print(f"  签名长度: {len(signature)} bytes")
    
    return signature


def sig_verify(algorithm: str, key_id: str, source: str, signer: str):
    """验证签名"""
    ensure_dirs()
    
    # 读取公钥
    pub_file = SHARED_DIR / "keys" / f"sig_{key_id}_{source}.pub"
    if not pub_file.exists():
        key_file = SHARED_DIR / "keys" / f"sig_{key_id}_{source}.json"
        if key_file.exists():
            with open(key_file) as f:
                key_data = json.load(f)
            public_key = base64.b64decode(key_data["public_key"])
        else:
            print(f"错误: 找不到公钥文件")
            return False
    else:
        with open(pub_file, "rb") as f:
            public_key = f.read()
    
    # 读取签名
    sig_file = SHARED_DIR / "signatures" / f"sig_{key_id}_{signer}.json"
    if not sig_file.exists():
        print(f"错误: 找不到签名文件 {sig_file}")
        return False
    
    with open(sig_file) as f:
        sig_data = json.load(f)
    message = base64.b64decode(sig_data["message"])
    signature = base64.b64decode(sig_data["signature"])
    
    # 验证
    with oqs.Signature(algorithm) as sig:
        is_valid = sig.verify(message, signature, public_key)
    
    print(f"[liboqs] 签名验证: {'✓ 通过' if is_valid else '✗ 失败'}")
    print(f"  签名者: {signer}")
    print(f"  公钥来源: {source}")
    
    return is_valid


# ==================== 主程序 ====================

def main():
    parser = argparse.ArgumentParser(description="liboqs PQC 操作工具")
    subparsers = parser.add_subparsers(dest="command", help="可用命令")
    
    # list 命令
    subparsers.add_parser("list", help="列出支持的算法")
    
    # kem-keygen 命令
    p = subparsers.add_parser("kem-keygen", help="生成 KEM 密钥对")
    p.add_argument("-a", "--algorithm", default="Kyber768", help="算法名称")
    p.add_argument("-i", "--key-id", required=True, help="密钥标识")
    
    # kem-encap 命令
    p = subparsers.add_parser("kem-encap", help="KEM 封装")
    p.add_argument("-a", "--algorithm", default="Kyber768", help="算法名称")
    p.add_argument("-i", "--key-id", required=True, help="密钥标识")
    p.add_argument("-s", "--source", default="liboqs", help="公钥来源")
    
    # kem-decap 命令
    p = subparsers.add_parser("kem-decap", help="KEM 解封装")
    p.add_argument("-a", "--algorithm", default="Kyber768", help="算法名称")
    p.add_argument("-i", "--key-id", required=True, help="密钥标识")
    p.add_argument("-e", "--encapsulator", default="liboqs", help="封装者")
    
    # sig-keygen 命令
    p = subparsers.add_parser("sig-keygen", help="生成签名密钥对")
    p.add_argument("-a", "--algorithm", default="Dilithium3", help="算法名称")
    p.add_argument("-i", "--key-id", required=True, help="密钥标识")
    
    # sig-sign 命令
    p = subparsers.add_parser("sig-sign", help="签名")
    p.add_argument("-a", "--algorithm", default="Dilithium3", help="算法名称")
    p.add_argument("-i", "--key-id", required=True, help="密钥标识")
    p.add_argument("-m", "--message", default="Hello, PQC!", help="消息内容")
    
    # sig-verify 命令
    p = subparsers.add_parser("sig-verify", help="验证签名")
    p.add_argument("-a", "--algorithm", default="Dilithium3", help="算法名称")
    p.add_argument("-i", "--key-id", required=True, help="密钥标识")
    p.add_argument("-s", "--source", default="liboqs", help="公钥来源")
    p.add_argument("--signer", default="liboqs", help="签名者")
    
    args = parser.parse_args()
    
    if args.command == "list":
        list_algorithms()
    elif args.command == "kem-keygen":
        kem_keygen(args.algorithm, args.key_id)
    elif args.command == "kem-encap":
        kem_encapsulate(args.algorithm, args.key_id, args.source)
    elif args.command == "kem-decap":
        kem_decapsulate(args.algorithm, args.key_id, args.encapsulator)
    elif args.command == "sig-keygen":
        sig_keygen(args.algorithm, args.key_id)
    elif args.command == "sig-sign":
        sig_sign(args.algorithm, args.key_id, args.message.encode())
    elif args.command == "sig-verify":
        sig_verify(args.algorithm, args.key_id, args.source, args.signer)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
