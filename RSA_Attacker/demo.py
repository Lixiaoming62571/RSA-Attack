import math
from fractions import Fraction
from Crypto.Util.number import getPrime, inverse, long_to_bytes, bytes_to_long
import random


class WienerAttack:
    def __init__(self, n, e):
        self.n = n
        self.e = e
        self.d = None
        self.p = None
        self.q = None

    def continued_fraction(self, a, b):
        """
        计算连分数展开
        """
        cf = []
        while b:
            cf.append(a // b)
            a, b = b, a % b
        return cf

    def convergents(self, cf):
        """
        计算连分数的收敛值
        """
        num, den = [], []
        for i in range(len(cf)):
            if i == 0:
                num.append(cf[0])
                den.append(1)
            elif i == 1:
                num.append(cf[0] * cf[1] + 1)
                den.append(cf[1])
            else:
                num.append(cf[i] * num[i - 1] + num[i - 2])
                den.append(cf[i] * den[i - 1] + den[i - 2])
            yield (num[i], den[i])

    def is_perfect_square(self, n):
        """
        判断一个数是否为完全平方数
        """
        root = math.isqrt(n)
        return root * root == n

    def wiener_attack(self):
        """
        执行Wiener攻击
        """
        cf = self.continued_fraction(self.e, self.n)
        convergents_list = list(self.convergents(cf))

        for k, d in convergents_list:
            if k == 0:
                continue

            # 检查是否满足条件
            phi = (self.e * d - 1) // k

            # 解二次方程 x^2 - (n - phi + 1)x + n = 0
            b = self.n - phi + 1
            discriminant = b * b - 4 * self.n

            if discriminant >= 0 and self.is_perfect_square(discriminant):
                root = math.isqrt(discriminant)
                if (b - root) % 2 == 0 and (b + root) % 2 == 0:
                    p = (b - root) // 2
                    q = (b + root) // 2

                    if p * q == self.n:
                        self.d = d
                        self.p = p
                        self.q = q
                        return True
        return False

    def decrypt(self, ciphertext):
        """
        使用找到的私钥解密
        """
        if self.d is None:
            raise ValueError("私钥尚未找到，请先执行攻击")

        plaintext = pow(ciphertext, self.d, self.n)
        return plaintext


def generate_vulnerable_rsa_key(bits=512):
    """
    生成一个易受Wiener攻击的RSA密钥对
    """
    while True:
        # 生成两个大素数
        p = getPrime(bits // 2)
        q = getPrime(bits // 2)
        n = p * q
        phi = (p - 1) * (q - 1)

        # 选择一个小的d值（确保Wiener攻击有效）
        d_bits = bits // 4  # d的大小约为n的1/4，满足Wiener攻击条件
        d = getPrime(d_bits)

        try:
            e = inverse(d, phi)
            # 验证e是否小于n（RSA标准要求）
            if e < n:
                return n, e, d, p, q
        except:
            continue


def test_wiener_attack():
    """
    测试Wiener攻击
    """
    print("生成易受Wiener攻击的512位RSA密钥对...")
    n, e, d_real, p_real, q_real = generate_vulnerable_rsa_key(512)

    print(f"n = {n}")
    print(f"e = {e}")
    print(f"真实的d = {d_real}")
    print(f"n的位数: {n.bit_length()}")
    print(f"d的位数: {d_real.bit_length()}")
    print()

    # 创建测试消息
    message = b"Hello, Wiener Attack! This is a test message for RSA cracking."
    m = bytes_to_long(message)

    # 加密消息
    ciphertext = pow(m, e, n)
    print(f"原始消息: {message}")
    print(f"加密后的密文: {ciphertext}")
    print()

    # 执行Wiener攻击
    print("开始Wiener攻击...")
    attack = WienerAttack(n, e)

    if attack.wiener_attack():
        print("✓ Wiener攻击成功!")
        print(f"找到的d = {attack.d}")
        print(f"找到的p = {attack.p}")
        print(f"找到的q = {attack.q}")
        print()

        # 验证找到的私钥
        if attack.d == d_real:
            print("✓ 找到的私钥与真实私钥完全匹配!")
        else:
            # 检查是否等价
            if pow(pow(2, e, n), attack.d, n) == 2:
                print("✓ 找到的私钥功能上等价!")
            else:
                print("✗ 找到的私钥不正确")
                return False

        # 解密消息
        decrypted = attack.decrypt(ciphertext)
        decrypted_message = long_to_bytes(decrypted)

        print(f"解密后的消息: {decrypted_message}")

        if decrypted_message == message:
            print("✓ 解密成功! 消息完全匹配!")
        else:
            print("✗ 解密失败")
            return False

    else:
        print("✗ Wiener攻击失败")
        return False

    return True


def analyze_vulnerability():
    """
    分析RSA密钥对是否易受Wiener攻击
    """
    print("\n" + "=" * 50)
    print("RSA Wiener攻击漏洞分析")
    print("=" * 50)

    # Wiener攻击的条件：d < n^(1/4) / 3
    n, e, d, p, q = generate_vulnerable_rsa_key(512)

    wiener_bound = math.isqrt(math.isqrt(n)) // 3
    is_vulnerable = d < wiener_bound

    print(f"n的位数: {n.bit_length()}")
    print(f"d的位数: {d.bit_length()}")
    print(f"Wiener攻击边界: {wiener_bound.bit_length()} 位")
    print(f"实际d值: {d}")
    print(f"Wiener边界值: {wiener_bound}")
    print(f"是否易受攻击: {'是' if is_vulnerable else '否'}")

    if is_vulnerable:
        print("警告: 此RSA密钥对易受Wiener攻击!")
    else:
        print("此RSA密钥对相对安全，不受Wiener攻击影响。")

    return is_vulnerable


if __name__ == "__main__":
    print("RSA Wiener攻击演示")
    print("=" * 50)

    # 运行攻击测试
    success = test_wiener_attack()

    if success:
        print("\n🎉 Wiener攻击演示成功完成!")
    else:
        print("\n❌ Wiener攻击演示失败")

    # 分析漏洞
    analyze_vulnerability()

    print("\n防御建议:")
    print("1. 使用足够大的私钥指数d (d > n^(1/4))")
    print("2. 使用标准的RSA密钥生成方法")
    print("3. 定期更新密钥对")
    print("4. 使用更长的密钥长度 (2048位或以上)")