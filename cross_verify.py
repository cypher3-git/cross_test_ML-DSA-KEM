#!/usr/bin/env python3
"""
liboqs 交叉验证主脚本
协调 liboqs、OpenSSL (oqs-provider) 和 Bouncy Castle 之间的互操作性测试
"""

import os
import sys
import json
import base64
import subprocess
import argparse
from pathlib import Path
from datetime import datetime
from typing import Optional, Tuple, List, Dict

# 导入密钥转换模块
from key_converter import raw_to_x509_pubkey, x509_to_raw_pubkey

# 路径配置
SCRIPT_DIR = Path(__file__).parent
SHARED_DIR = SCRIPT_DIR / "shared"
RESULTS_DIR = SCRIPT_DIR / "results"
LIBOQS_SCRIPT = SCRIPT_DIR / "liboqs_test" / "pqc_ops.py"
OPENSSL_SCRIPT = SCRIPT_DIR / "openssl_test" / "pqc_ops.sh"
BC_SCRIPT = SCRIPT_DIR / "bouncycastle_test" / "compile_and_run.sh"
PQMAGIC_SCRIPT = SCRIPT_DIR / "pqmagic_test" / "pqc_ops.py"

# 测试配置
TEST_MESSAGE = "Hello, Post-Quantum Cryptography! 你好，后量子密码学！"

# 算法映射 (统一名称 -> 各库名称)
KEM_ALGORITHMS = {
    "ML-KEM-512": {
        "liboqs": "ML-KEM-512",
        "openssl": "ML-KEM-512",
        "pqmagic": "ML-KEM-512",
    },
    "ML-KEM-768": {
        "liboqs": "ML-KEM-768",
        "openssl": "ML-KEM-768",
        "pqmagic": "ML-KEM-768",
    },
    "ML-KEM-1024": {
        "liboqs": "ML-KEM-1024",
        "openssl": "ML-KEM-1024",
        "pqmagic": "ML-KEM-1024",
    },
}

SIG_ALGORITHMS = {
    "ML-DSA-65": {
        "liboqs": "ML-DSA-65",
        "openssl": "ML-DSA-65",
        "pqmagic": "ML-DSA-65",
    },
    "ML-DSA-44": {
        "liboqs": "ML-DSA-44",
        "openssl": "ML-DSA-44",
        "pqmagic": "ML-DSA-44",
    },
    "ML-DSA-87": {
        "liboqs": "ML-DSA-87",
        "openssl": "ML-DSA-87",
        "pqmagic": "ML-DSA-87",
    }
}


class CrossValidator:
    """交叉验证器"""
    
    def __init__(self, verbose: bool = True):
        self.verbose = verbose
        self.results: List[Dict] = []
        self.ensure_dirs()
        
    def ensure_dirs(self):
        """确保目录存在"""
        (SHARED_DIR / "keys").mkdir(parents=True, exist_ok=True)
        (SHARED_DIR / "signatures").mkdir(parents=True, exist_ok=True)
        (SHARED_DIR / "ciphertexts").mkdir(parents=True, exist_ok=True)
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    
    def log(self, msg: str):
        """输出日志"""
        if self.verbose:
            print(msg)
    
    def run_liboqs(self, *args) -> Tuple[bool, str]:
        """运行 liboqs 命令"""
        cmd = ["python3", str(LIBOQS_SCRIPT)] + list(args)
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            return result.returncode == 0, result.stdout + result.stderr
        except Exception as e:
            return False, str(e)
    
    def run_openssl(self, *args) -> Tuple[bool, str]:
        """运行 OpenSSL 命令"""
        cmd = [str(OPENSSL_SCRIPT)] + list(args)
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            return result.returncode == 0, result.stdout + result.stderr
        except Exception as e:
            return False, str(e)
    
    def run_pqmagic(self, *args) -> Tuple[bool, str]:
        """运行 PQMagic 命令"""
        cmd = ["python3", str(PQMAGIC_SCRIPT)] + list(args)
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            return result.returncode == 0, result.stdout + result.stderr
        except Exception as e:
            return False, str(e)
    
    def check_environments(self) -> Dict[str, bool]:
        """检查各环境是否可用"""
        self.log("\n" + "=" * 60)
        self.log("检查测试环境")
        self.log("=" * 60)
        
        status = {}
        
        # 检查 liboqs
        try:
            import oqs
            status["liboqs"] = True
            self.log("✓ liboqs-python 可用")
        except ImportError:
            status["liboqs"] = False
            self.log("✗ liboqs-python 不可用 (pip3 install liboqs-python)")
        
        # 检查 OpenSSL 3.6+
        success, output = self.run_openssl("check")
        status["openssl"] = success and "3.6" in output
        if status["openssl"]:
            self.log("✓ OpenSSL 3.6 PQC 可用")
        else:
            self.log("✗ OpenSSL 3.6 不可用")
        
        # 检查 PQMagic
        try:
            from pqmagic import Sig, Kem
            status["pqmagic"] = True
            self.log("✓ PQMagic 可用")
        except ImportError:
            status["pqmagic"] = False
            self.log("✗ PQMagic 不可用 (pip3 install pqmagic)")
        
        return status
    
    # ==================== KEM 交叉验证 ====================
    
    def test_kem_cross(self, algorithm: str, key_id: str,
                       keygen_lib: str, encap_lib: str) -> bool:
        """
        KEM 交叉测试
        keygen_lib 生成密钥对，encap_lib 进行封装，keygen_lib 进行解封装
        """
        self.log(f"\n--- KEM 测试: {keygen_lib} 生成密钥 → {encap_lib} 封装 → {keygen_lib} 解封装 ---")
        
        alg_map = KEM_ALGORITHMS.get(algorithm, {})
        
        # 1. 生成密钥对
        self.log(f"[1] {keygen_lib} 生成密钥对...")
        if keygen_lib == "liboqs":
            success, output = self.run_liboqs("kem-keygen", "-a", alg_map.get("liboqs", algorithm), "-i", key_id)
        elif keygen_lib == "pqmagic":
            success, output = self.run_pqmagic("kem-keygen", "-a", alg_map.get("pqmagic", algorithm), "-i", key_id)
        elif keygen_lib == "openssl":
            success, output = self.run_openssl("kem-keygen", "-a", alg_map.get("openssl", algorithm), "-i", key_id)
        else:
            self.log(f"  不支持的库: {keygen_lib}")
            return False
        
        if not success:
            self.log(f"  密钥生成失败: {output}")
            return False
        self.log(f"  ✓ 密钥生成成功")
        
        # 2. 封装
        self.log(f"[2] {encap_lib} 进行封装...")
        if encap_lib == "liboqs":
            success, output = self.run_liboqs("kem-encap", "-a", alg_map.get("liboqs", algorithm), 
                                              "-i", key_id, "-s", keygen_lib)
        elif encap_lib == "pqmagic":
            success, output = self.run_pqmagic("kem-encaps", "-a", alg_map.get("pqmagic", algorithm),
                                               "-i", key_id, "-s", keygen_lib)
        elif encap_lib == "openssl":
            success, output = self.run_openssl("kem-encaps", "-a", alg_map.get("openssl", algorithm),
                                               "-i", key_id, "-s", keygen_lib)
        else:
            self.log(f"  不支持的库: {encap_lib}")
            return False
        
        if not success:
            self.log(f"  封装失败: {output}")
            return False
        self.log(f"  ✓ 封装成功")
        
        # 3. 解封装
        self.log(f"[3] {keygen_lib} 进行解封装...")
        if keygen_lib == "liboqs":
            success, output = self.run_liboqs("kem-decap", "-a", alg_map.get("liboqs", algorithm),
                                              "-i", key_id, "-e", encap_lib)
        elif keygen_lib == "pqmagic":
            success, output = self.run_pqmagic("kem-decaps", "-a", alg_map.get("pqmagic", algorithm),
                                               "-i", key_id, "--encapper", encap_lib)
        elif keygen_lib == "openssl":
            success, output = self.run_openssl("kem-decaps", "-a", alg_map.get("openssl", algorithm),
                                               "-i", key_id, "-e", encap_lib)
        else:
            return False
        
        if not success:
            self.log(f"  解封装失败: {output}")
            return False
        self.log(f"  ✓ 解封装成功")
        
        # 4. 比较共享密钥
        self.log(f"[4] 比较共享密钥...")
        match = self.compare_shared_secrets(key_id, keygen_lib, encap_lib)
        
        if match:
            self.log(f"  ✓ 共享密钥一致 - 测试通过!")
        else:
            self.log(f"  ✗ 共享密钥不一致 - 测试失败!")
        
        return match
    
    def compare_shared_secrets(self, key_id: str, keygen_lib: str, encap_lib: str) -> bool:
        """比较两个库产生的共享密钥"""
        try:
            # 读取封装方的共享密钥
            encap_file = SHARED_DIR / "ciphertexts" / f"kem_{key_id}_{keygen_lib}_by_{encap_lib}.json"
            with open(encap_file) as f:
                encap_data = json.load(f)
            encap_secret = base64.b64decode(encap_data["shared_secret"])
            
            # 读取解封装方的共享密钥
            decap_file = SHARED_DIR / "ciphertexts" / f"kem_{key_id}_{keygen_lib}_by_{encap_lib}_decap.json"
            with open(decap_file) as f:
                decap_data = json.load(f)
            decap_secret = base64.b64decode(decap_data["shared_secret"])
            
            # 输出两边的密钥
            self.log(f"    封装方 ({encap_lib:>8}) 密钥: {encap_secret.hex()[:48]}...")
            self.log(f"    解封装方 ({keygen_lib:>8}) 密钥: {decap_secret.hex()[:48]}...")
            
            # 比较
            if encap_secret == decap_secret:
                return True
            else:
                self.log(f"    ✗ 密钥不匹配!")
                return False
            
        except Exception as e:
            self.log(f"    比较失败: {e}")
            return False
    
    # ==================== 密钥格式转换 ====================
    
    def convert_key_format(self, key_id: str, signer_lib: str, verifier_lib: str, 
                          algorithm: str, key_type: str = "sig") -> bool:
        """
        转换密钥格式以实现跨库兼容
        liboqs 使用原始格式，BC 使用 X.509/PKCS#8 格式
        """
        if signer_lib == verifier_lib:
            return True  # 同库不需要转换
        
        alg_map = SIG_ALGORITHMS.get(algorithm, {})
        key_file = SHARED_DIR / "keys" / f"{key_type}_{key_id}_{signer_lib}.json"
        converted_file = SHARED_DIR / "keys" / f"{key_type}_{key_id}_{signer_lib}_for_{verifier_lib}.json"
        
        try:
            with open(key_file) as f:
                data = json.load(f)
            
            pubkey = base64.b64decode(data["public_key"])
            
            # 判断源格式: liboqs 和 pqmagic 使用原始格式，openssl 使用 X.509
            raw_libs = ("liboqs", "pqmagic")
            x509_libs = ("openssl",)
            
            if signer_lib in raw_libs and verifier_lib in x509_libs:
                # 原始格式 -> X.509
                converted_pubkey = raw_to_x509_pubkey(pubkey, algorithm, target_lib=verifier_lib)
            elif signer_lib in x509_libs and verifier_lib in raw_libs:
                # X.509 -> 原始格式
                converted_pubkey = x509_to_raw_pubkey(pubkey)
            elif signer_lib in raw_libs and verifier_lib in raw_libs:
                # liboqs <-> pqmagic: 都是原始格式，无需转换
                converted_pubkey = pubkey
            else:
                return True
            
            # 保存转换后的密钥
            data["public_key"] = base64.b64encode(converted_pubkey).decode()
            data["converted_from"] = signer_lib
            data["converted_for"] = verifier_lib
            
            with open(converted_file, "w") as f:
                json.dump(data, f, indent=2)
            
            # 同时更新签名文件中的来源标记
            return True
            
        except Exception as e:
            self.log(f"  [转换失败] {e}")
            return False
    
    # ==================== 签名交叉验证 ====================
    
    def test_sig_cross(self, algorithm: str, key_id: str,
                       signer_lib: str, verifier_lib: str) -> bool:
        """
        签名交叉测试
        signer_lib 生成密钥并签名，verifier_lib 验证签名
        """
        self.log(f"\n--- 签名测试: {signer_lib} 签名 → {verifier_lib} 验签 ---")
        
        alg_map = SIG_ALGORITHMS.get(algorithm, {})
        
        # 1. 生成密钥对
        self.log(f"[1] {signer_lib} 生成密钥对...")
        if signer_lib == "liboqs":
            success, output = self.run_liboqs("sig-keygen", "-a", alg_map.get("liboqs", algorithm), "-i", key_id)
        elif signer_lib == "openssl":
            success, output = self.run_openssl("sig-keygen", "-a", alg_map.get("openssl", algorithm), "-i", key_id)
        elif signer_lib == "pqmagic":
            success, output = self.run_pqmagic("sig-keygen", "-a", alg_map.get("pqmagic", algorithm), "-i", key_id)
        else:
            self.log(f"  不支持的库: {signer_lib}")
            return False
        
        if not success:
            self.log(f"  密钥生成失败: {output}")
            return False
        self.log(f"  ✓ 密钥生成成功")
        
        # 2. 签名
        self.log(f"[2] {signer_lib} 签名消息...")
        if signer_lib == "liboqs":
            success, output = self.run_liboqs("sig-sign", "-a", alg_map.get("liboqs", algorithm),
                                              "-i", key_id, "-m", TEST_MESSAGE)
        elif signer_lib == "openssl":
            success, output = self.run_openssl("sig-sign", "-a", alg_map.get("openssl", algorithm),
                                               "-i", key_id, "-m", TEST_MESSAGE)
        elif signer_lib == "pqmagic":
            success, output = self.run_pqmagic("sig-sign", "-a", alg_map.get("pqmagic", algorithm),
                                               "-i", key_id, "-m", TEST_MESSAGE)
        else:
            return False
        
        if not success:
            self.log(f"  签名失败: {output}")
            return False
        self.log(f"  ✓ 签名成功")
        
        # 2.5 如果跨库验证，需要转换密钥格式 (后台自动完成)
        key_source = signer_lib
        if signer_lib != verifier_lib:
            if self.convert_key_format(key_id, signer_lib, verifier_lib, algorithm, "sig"):
                key_source = f"{signer_lib}_for_{verifier_lib}"
            else:
                self.log(f"  密钥格式转换失败")
                return False
        
        # 3. 验证签名
        self.log(f"[3] {verifier_lib} 验证签名...")
        if verifier_lib == "liboqs":
            success, output = self.run_liboqs("sig-verify", "-a", alg_map.get("liboqs", algorithm),
                                              "-i", key_id, "-s", key_source, "--signer", signer_lib)
        elif verifier_lib == "openssl":
            success, output = self.run_openssl("sig-verify", "-a", alg_map.get("openssl", algorithm),
                                               "-i", key_id, "-s", key_source, "--signer", signer_lib)
        elif verifier_lib == "pqmagic":
            success, output = self.run_pqmagic("sig-verify", "-a", alg_map.get("pqmagic", algorithm),
                                               "-i", key_id, "-s", key_source, "--signer", signer_lib)
        else:
            self.log(f"  不支持的库: {verifier_lib}")
            return False
        
        if success and ("通过" in output or "✓" in output):
            self.log(f"  ✓ 签名验证通过 - 测试成功!")
            return True
        else:
            self.log(f"  ✗ 签名验证失败: {output}")
            return False
    
    # ==================== 完整测试套件 ====================
    
    def run_full_test(self, kem_alg: str = "Kyber768", sig_alg: str = "Dilithium3"):
        """运行完整的交叉验证测试"""
        
        self.log("\n" + "=" * 60)
        self.log("liboqs 交叉验证测试")
        self.log(f"时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        self.log("=" * 60)
        
        # 检查环境
        env_status = self.check_environments()
        available_libs = [lib for lib, ok in env_status.items() if ok]
        
        if len(available_libs) < 1:
            self.log("\n错误: 没有可用的库")
            return
        
        if len(available_libs) < 2:
            self.log("\n警告: 只有一个库可用，将进行自测试")
            self.log("安装更多库以进行交叉验证:")
        
        self.log(f"\n可用库: {', '.join(available_libs)}")
        
        results = []
        
        # KEM 交叉测试
        if kem_alg:
            self.log("\n" + "=" * 60)
            self.log(f"KEM 交叉验证 ({kem_alg})")
            self.log("=" * 60)
            
            test_pairs = []
            # liboqs <-> pqmagic
            if "liboqs" in available_libs and "pqmagic" in available_libs:
                test_pairs.extend([
                    ("liboqs", "pqmagic"),
                    ("pqmagic", "liboqs"),
                ])
            # liboqs <-> openssl
            if "liboqs" in available_libs and "openssl" in available_libs:
                test_pairs.extend([
                    ("liboqs", "openssl"),
                    ("openssl", "liboqs"),
                ])
            
            for keygen, encap in test_pairs:
                key_id = f"kem_{keygen}_{encap}"
                success = self.test_kem_cross(kem_alg, key_id, keygen, encap)
                results.append({
                    "type": "KEM",
                    "algorithm": kem_alg,
                    "keygen": keygen,
                    "encap": encap,
                    "success": success
                })
        
        # 签名交叉测试 (只测试 liboqs 与其他库的互操作)
        if sig_alg:
            self.log("\n" + "=" * 60)
            self.log(f"签名交叉验证 ({sig_alg})")
            self.log("=" * 60)
            
            test_pairs = []
            # liboqs <-> openssl
            if "liboqs" in available_libs and "openssl" in available_libs:
                test_pairs.extend([
                    ("liboqs", "openssl"),
                    ("openssl", "liboqs"),
                ])
            # liboqs <-> pqmagic
            if "liboqs" in available_libs and "pqmagic" in available_libs:
                test_pairs.extend([
                    ("liboqs", "pqmagic"),
                    ("pqmagic", "liboqs"),
                ])
            
            for signer, verifier in test_pairs:
                key_id = f"sig_{signer}_{verifier}"
                success = self.test_sig_cross(sig_alg, key_id, signer, verifier)
                results.append({
                    "type": "Signature",
                    "algorithm": sig_alg,
                    "signer": signer,
                    "verifier": verifier,
                    "success": success
                })
        
        # 输出总结
        self.log("\n" + "=" * 60)
        self.log("测试结果总结")
        self.log("=" * 60)
        
        passed = sum(1 for r in results if r["success"])
        total = len(results)
        
        self.log(f"\n总计: {passed}/{total} 测试通过\n")
        
        for r in results:
            status = "✓ PASS" if r["success"] else "✗ FAIL"
            if r["type"] == "KEM":
                self.log(f"  [{status}] KEM {r['algorithm']}: {r['keygen']} → {r['encap']}")
            else:
                self.log(f"  [{status}] SIG {r['algorithm']}: {r['signer']} → {r['verifier']}")
        
        # 保存结果
        result_file = RESULTS_DIR / f"cross_verify_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(result_file, "w") as f:
            json.dump({
                "timestamp": datetime.now().isoformat(),
                "environments": env_status,
                "results": results,
                "summary": {"passed": passed, "total": total}
            }, f, indent=2)
        
        self.log(f"\n结果已保存: {result_file}")
        
        return results


def main():
    parser = argparse.ArgumentParser(description="liboqs 交叉验证工具")
    parser.add_argument("--kem", nargs='*', default=None, 
                        help="KEM 算法，可指定多个 (如: --kem ML-KEM-512 ML-KEM-768 ML-KEM-1024)")
    parser.add_argument("--sig", nargs='*', default=None,
                        help="签名算法，可指定多个 (如: --sig ML-DSA-44 ML-DSA-65 ML-DSA-87)")
    parser.add_argument("--all-kem", action="store_true", help="测试所有 KEM 参数集")
    parser.add_argument("--all-sig", action="store_true", help="测试所有签名参数集")
    parser.add_argument("--all", action="store_true", help="测试所有算法的所有参数集")
    parser.add_argument("--no-kem", action="store_true", help="跳过 KEM 测试")
    parser.add_argument("--no-sig", action="store_true", help="跳过签名测试")
    parser.add_argument("-q", "--quiet", action="store_true", help="安静模式")
    
    args = parser.parse_args()
    
    # 确定要测试的 KEM 算法
    kem_algs = []
    if args.all or args.all_kem:
        kem_algs = list(KEM_ALGORITHMS.keys())
    elif args.kem is not None:
        kem_algs = args.kem if args.kem else ["ML-KEM-768"]  # 空列表时使用默认值
    elif not args.no_kem:
        kem_algs = ["ML-KEM-768"]  # 默认值
    
    # 确定要测试的签名算法
    sig_algs = []
    if args.all or args.all_sig:
        sig_algs = list(SIG_ALGORITHMS.keys())
    elif args.sig is not None:
        sig_algs = args.sig if args.sig else ["ML-DSA-65"]
    elif not args.no_sig:
        sig_algs = ["ML-DSA-65"]
    
    if args.no_kem:
        kem_algs = []
    if args.no_sig:
        sig_algs = []
    
    validator = CrossValidator(verbose=not args.quiet)
    
    all_results = []
    
    # 依次测试每个算法
    for kem_alg in kem_algs:
        results = validator.run_full_test(kem_alg=kem_alg, sig_alg=None)
        all_results.extend(results)
    
    for sig_alg in sig_algs:
        results = validator.run_full_test(kem_alg=None, sig_alg=sig_alg)
        all_results.extend(results)
    
    # 最终总结
    if len(kem_algs) + len(sig_algs) > 1:
        print("\n" + "=" * 60)
        print("全部测试总结")
        print("=" * 60)
        passed = sum(1 for r in all_results if r["success"])
        total = len(all_results)
        print(f"\n总计: {passed}/{total} 测试通过")
        
        if passed == total:
            print("\n 所有测试全部通过！")


if __name__ == "__main__":
    main()
