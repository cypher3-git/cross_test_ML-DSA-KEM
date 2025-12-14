#!/usr/bin/env python3
"""
PQMagic PQC 操作模块
支持 FIPS 203 (ML-KEM) 和 FIPS 204 (ML-DSA)
"""

import os
import sys
import json
import base64
import argparse
from pathlib import Path

try:
    from pqmagic import Kem, Sig
except ImportError:
    print("错误: pqmagic 未安装，请运行: pip3 install pqmagic")
    sys.exit(1)

SCRIPT_DIR = Path(__file__).parent
SHARED_DIR = SCRIPT_DIR.parent / "shared"

# 算法名称映射 (标准名称 -> PQMagic 名称)
SIG_ALG_MAP = {
    "ML-DSA-44": "ML_DSA_44",
    "ML-DSA-65": "ML_DSA_65",
    "ML-DSA-87": "ML_DSA_87",
}

KEM_ALG_MAP = {
    "ML-KEM-512": "ML_KEM_512",
    "ML-KEM-768": "ML_KEM_768",
    "ML-KEM-1024": "ML_KEM_1024",
}


def ensure_dirs():
    """确保目录存在"""
    (SHARED_DIR / "keys").mkdir(parents=True, exist_ok=True)
    (SHARED_DIR / "signatures").mkdir(parents=True, exist_ok=True)
    (SHARED_DIR / "ciphertexts").mkdir(parents=True, exist_ok=True)


# ==================== 签名操作 ====================

def sig_keygen(algorithm: str, key_id: str):
    """生成签名密钥对"""
    pqm_alg = SIG_ALG_MAP.get(algorithm, algorithm)
    
    print(f"[PQMagic] 生成签名密钥对: {algorithm} ({pqm_alg})")
    
    sig = Sig(pqm_alg)
    pk, sk = sig.keypair()
    
    # 保存密钥 (原始格式)
    key_data = {
        "algorithm": algorithm,
        "library": "pqmagic",
        "public_key": base64.b64encode(pk).decode(),
        "secret_key": base64.b64encode(sk).decode(),
        "public_key_format": "raw",
        "public_key_size": len(pk),
        "secret_key_size": len(sk),
    }
    
    key_file = SHARED_DIR / "keys" / f"sig_{key_id}_pqmagic.json"
    with open(key_file, "w") as f:
        json.dump(key_data, f, indent=2)
    
    print(f"  公钥大小: {len(pk)} bytes")
    print(f"  私钥大小: {len(sk)} bytes")
    print(f"  密钥文件: {key_file}")
    print(f"  ✓ 密钥生成成功")


def sig_sign(algorithm: str, key_id: str, message: str):
    """签名消息"""
    pqm_alg = SIG_ALG_MAP.get(algorithm, algorithm)
    
    print(f"[PQMagic] 签名消息")
    
    # 读取私钥
    key_file = SHARED_DIR / "keys" / f"sig_{key_id}_pqmagic.json"
    with open(key_file) as f:
        key_data = json.load(f)
    
    sk = base64.b64decode(key_data["secret_key"])
    msg = message.encode('utf-8')
    
    # 签名
    sig = Sig(pqm_alg)
    signature = sig.sign(msg, b'', sk)  # sign(m, ctx, sk)
    
    # 保存签名
    sig_data = {
        "algorithm": algorithm,
        "library": "pqmagic",
        "signature": base64.b64encode(signature).decode(),
        "message": base64.b64encode(msg).decode(),
        "signature_size": len(signature),
    }
    
    sig_file = SHARED_DIR / "signatures" / f"sig_{key_id}_pqmagic.json"
    with open(sig_file, "w") as f:
        json.dump(sig_data, f, indent=2)
    
    # 同时保存原始签名文件
    sig_bin_file = SHARED_DIR / "signatures" / f"sig_{key_id}_pqmagic.bin"
    with open(sig_bin_file, "wb") as f:
        f.write(signature)
    
    print(f"  签名大小: {len(signature)} bytes")
    print(f"  签名文件: {sig_file}")
    print(f"  ✓ 签名成功")


def sig_verify(algorithm: str, key_id: str, source: str, signer: str):
    """验证签名"""
    pqm_alg = SIG_ALG_MAP.get(algorithm, algorithm)
    
    print(f"[PQMagic] 签名验证")
    print(f"  签名者: {signer}")
    print(f"  公钥来源: {source}")
    
    # 读取公钥
    key_file = SHARED_DIR / "keys" / f"sig_{key_id}_{source}.json"
    with open(key_file) as f:
        key_data = json.load(f)
    
    pk = base64.b64decode(key_data["public_key"])
    
    # 读取签名和消息
    sig_file = SHARED_DIR / "signatures" / f"sig_{key_id}_{signer}.json"
    with open(sig_file) as f:
        sig_data = json.load(f)
    
    signature = base64.b64decode(sig_data["signature"])
    message = base64.b64decode(sig_data["message"])
    
    # 验证
    sig = Sig(pqm_alg)
    
    # 检查公钥长度
    if len(pk) != sig.public_key_size:
        print(f"  警告: 公钥长度不匹配 (期望 {sig.public_key_size}, 实际 {len(pk)})")
        print(f"  [PQMagic] 签名验证: ✗ 失败")
        return False
    
    # verify(sig, m, ctx, pk)
    is_valid = sig.verify(signature, message, b'', pk)
    
    if is_valid:
        print(f"  [PQMagic] 签名验证: ✓ 通过")
    else:
        print(f"  [PQMagic] 签名验证: ✗ 失败")
    
    return is_valid


# ==================== KEM 操作 ====================

def kem_keygen(algorithm: str, key_id: str):
    """生成 KEM 密钥对"""
    pqm_alg = KEM_ALG_MAP.get(algorithm, algorithm)
    
    print(f"[PQMagic] 生成 KEM 密钥对: {algorithm} ({pqm_alg})")
    
    kem = Kem(pqm_alg)
    pk, sk = kem.keypair()
    
    # 保存密钥
    key_data = {
        "algorithm": algorithm,
        "library": "pqmagic",
        "public_key": base64.b64encode(pk).decode(),
        "secret_key": base64.b64encode(sk).decode(),
        "public_key_format": "raw",
        "public_key_size": len(pk),
        "secret_key_size": len(sk),
    }
    
    key_file = SHARED_DIR / "keys" / f"kem_{key_id}_pqmagic.json"
    with open(key_file, "w") as f:
        json.dump(key_data, f, indent=2)
    
    print(f"  公钥大小: {len(pk)} bytes")
    print(f"  私钥大小: {len(sk)} bytes")
    print(f"  ✓ 密钥生成成功")


def kem_encaps(algorithm: str, key_id: str, source: str):
    """KEM 封装"""
    pqm_alg = KEM_ALG_MAP.get(algorithm, algorithm)
    
    print(f"[PQMagic] KEM 封装")
    
    # 读取公钥
    key_file = SHARED_DIR / "keys" / f"kem_{key_id}_{source}.json"
    with open(key_file) as f:
        key_data = json.load(f)
    
    pk = base64.b64decode(key_data["public_key"])
    
    # 封装
    kem = Kem(pqm_alg)
    ct, ss = kem.encaps(pk)
    
    # 保存密文和共享密钥
    ct_data = {
        "algorithm": algorithm,
        "library": "pqmagic",
        "ciphertext": base64.b64encode(ct).decode(),
        "shared_secret": base64.b64encode(ss).decode(),
        "key_source": source,
    }
    
    ct_file = SHARED_DIR / "ciphertexts" / f"kem_{key_id}_{source}_by_pqmagic.json"
    with open(ct_file, "w") as f:
        json.dump(ct_data, f, indent=2)
    
    print(f"  密文大小: {len(ct)} bytes")
    print(f"  共享密钥: {ss.hex()[:32]}...")
    print(f"  ✓ 封装成功")


def kem_decaps(algorithm: str, key_id: str, encapper: str):
    """KEM 解封装"""
    pqm_alg = KEM_ALG_MAP.get(algorithm, algorithm)
    
    print(f"[PQMagic] KEM 解封装")
    
    # 读取私钥
    key_file = SHARED_DIR / "keys" / f"kem_{key_id}_pqmagic.json"
    with open(key_file) as f:
        key_data = json.load(f)
    
    sk = base64.b64decode(key_data["secret_key"])
    
    # 读取密文
    ct_file = SHARED_DIR / "ciphertexts" / f"kem_{key_id}_pqmagic_by_{encapper}.json"
    with open(ct_file) as f:
        ct_data = json.load(f)
    
    ct = base64.b64decode(ct_data["ciphertext"])
    
    # 解封装
    kem = Kem(pqm_alg)
    ss = kem.decaps(ct, sk)
    
    # 保存解封装后的共享密钥
    decap_file = SHARED_DIR / "ciphertexts" / f"kem_{key_id}_pqmagic_by_{encapper}_decap.json"
    with open(decap_file, "w") as f:
        json.dump({
            "algorithm": algorithm,
            "decapsulator": "pqmagic",
            "encapsulator": encapper,
            "shared_secret": base64.b64encode(ss).decode()
        }, f, indent=2)
    
    print(f"  共享密钥: {ss.hex()[:32]}...")
    print(f"  ✓ 解封装成功")
    
    return ss


# ==================== 列出算法 ====================

def list_algorithms():
    """列出支持的算法"""
    print("=== PQMagic 支持的算法 ===")
    print()
    print("签名算法 (FIPS 204 ML-DSA):")
    for std_name, pqm_name in SIG_ALG_MAP.items():
        try:
            sig = Sig(pqm_name)
            print(f"  {std_name}: pk={sig.public_key_size}, sk={sig.secret_key_size}, sig={sig.signature_size}")
        except:
            print(f"  {std_name}: 不可用")
    
    print()
    print("KEM 算法 (FIPS 203 ML-KEM):")
    for std_name, pqm_name in KEM_ALG_MAP.items():
        try:
            kem = Kem(pqm_name)
            print(f"  {std_name}: pk={kem.public_key_size}, sk={kem.secret_key_size}, ct={kem.ciphertext_size}")
        except:
            print(f"  {std_name}: 不可用")


# ==================== 主入口 ====================

def main():
    ensure_dirs()
    
    parser = argparse.ArgumentParser(description="PQMagic PQC 操作工具")
    subparsers = parser.add_subparsers(dest="command")
    
    # list
    subparsers.add_parser("list", help="列出支持的算法")
    
    # sig-keygen
    p = subparsers.add_parser("sig-keygen", help="生成签名密钥对")
    p.add_argument("-a", "--algorithm", default="ML-DSA-65")
    p.add_argument("-i", "--key-id", required=True)
    
    # sig-sign
    p = subparsers.add_parser("sig-sign", help="签名消息")
    p.add_argument("-a", "--algorithm", default="ML-DSA-65")
    p.add_argument("-i", "--key-id", required=True)
    p.add_argument("-m", "--message", required=True)
    
    # sig-verify
    p = subparsers.add_parser("sig-verify", help="验证签名")
    p.add_argument("-a", "--algorithm", default="ML-DSA-65")
    p.add_argument("-i", "--key-id", required=True)
    p.add_argument("-s", "--source", required=True, help="公钥来源")
    p.add_argument("--signer", required=True, help="签名者")
    
    # kem-keygen
    p = subparsers.add_parser("kem-keygen", help="生成 KEM 密钥对")
    p.add_argument("-a", "--algorithm", default="ML-KEM-768")
    p.add_argument("-i", "--key-id", required=True)
    
    # kem-encaps
    p = subparsers.add_parser("kem-encaps", help="KEM 封装")
    p.add_argument("-a", "--algorithm", default="ML-KEM-768")
    p.add_argument("-i", "--key-id", required=True)
    p.add_argument("-s", "--source", required=True, help="公钥来源")
    
    # kem-decaps
    p = subparsers.add_parser("kem-decaps", help="KEM 解封装")
    p.add_argument("-a", "--algorithm", default="ML-KEM-768")
    p.add_argument("-i", "--key-id", required=True)
    p.add_argument("--encapper", required=True, help="封装者")
    
    args = parser.parse_args()
    
    if args.command == "list":
        list_algorithms()
    elif args.command == "sig-keygen":
        sig_keygen(args.algorithm, args.key_id)
    elif args.command == "sig-sign":
        sig_sign(args.algorithm, args.key_id, args.message)
    elif args.command == "sig-verify":
        sig_verify(args.algorithm, args.key_id, args.source, args.signer)
    elif args.command == "kem-keygen":
        kem_keygen(args.algorithm, args.key_id)
    elif args.command == "kem-encaps":
        kem_encaps(args.algorithm, args.key_id, args.source)
    elif args.command == "kem-decaps":
        kem_decaps(args.algorithm, args.key_id, args.encapper)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
