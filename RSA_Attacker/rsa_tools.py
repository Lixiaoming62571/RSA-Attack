import math
from fractions import Fraction
from Crypto.Util.number import getPrime, inverse, long_to_bytes, bytes_to_long
import random
def egcd(a: int, b: int):
    if b == 0:
        return (a, 1, 0)
    g, x, y = egcd(b, a % b)
    return (g, y, x - (a // b) * y)

def invmod(a: int, m: int) -> Optional[int]:
    g, x, y = egcd(a, m)
    if g != 1:
        return None
    return x % m

def gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return abs(a)

def is_probable_prime(n: int, k: int = 40) -> bool:
    if n < 2:
        return False
    small_primes = [2,3,5,7,11,13,17,19,23,29,31,37]
    for p in small_primes:
        if n % p == 0:
            return n == p
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    for _ in range(k):
        a = random.randrange(2, n - 2)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True

def get_prime(bits: int) -> int:
    while True:
        cand = random.getrandbits(bits) | 1 | (1 << (bits - 1))
        if is_probable_prime(cand):
            return cand

# ---------- Continued Fractions (Wiener) ----------
def continued_fraction(numer: int, denom: int):
    while denom:
        a = numer // denom
        yield a
        numer, denom = denom, numer - a * denom

def convergents(cf):
    p0, p1 = 1, 0
    q0, q1 = 0, 1
    for a in cf:
        p0, p1 = p1, a * p1 + p0
        q0, q1 = q1, a * q1 + q0
        yield (p1, q1)

def is_perfect_square(n: int) -> bool:
    if n < 0:
        return False
    x = math.isqrt(n)
    return x * x == n

# ---------- RSA Key Generation (normal & weak) ----------
def gen_rsa_normal(bits: int, e: int = 65537):
    p = get_prime(bits // 2)
    q = get_prime(bits // 2)
    while p == q:
        q = get_prime(bits // 2)
    n = p * q
    phi = (p - 1) * (q - 1)
    while gcd(e, phi) != 1:
        e += 2
    d = invmod(e, phi)
    assert d is not None
    return (n, e, d, p, q)

def gen_rsa_close_primes(bits: int, e: int = 65537, gap_bits: int = 16):
    half = bits // 2
    p = get_prime(half)
    delta = (random.getrandbits(gap_bits) | 1)
    sign = 1 if random.getrandbits(1) else -1
    q = p + sign * delta
    while not is_probable_prime(q) or q == p:
        delta = (random.getrandbits(gap_bits) | 1)
        sign = 1 if random.getrandbits(1) else -1
        q = p + sign * delta
    n = p * q
    phi = (p - 1) * (q - 1)
    while gcd(e, phi) != 1:
        e += 2
    d = invmod(e, phi)
    assert d is not None
    return (n, e, d, p, q)

def gen_rsa_small_d(bits: int, small_d_bits: int = 40, max_tries: int = 20000):
    """Random-sample a small odd d (<=2^small_d_bits), co-prime to phi; set e = d^{-1} mod phi."""
    p = get_prime(bits // 2)
    q = get_prime(bits // 2)
    while p == q:
        q = get_prime(bits // 2)
    n = p * q
    phi = (p - 1) * (q - 1)
    tries = 0
    while tries < max_tries:
        d = (random.getrandbits(small_d_bits) | 1)
        if d <= 3:
            d = 5
        if gcd(d, phi) == 1:
            e = invmod(d, phi)
            if e is not None:
                return (n, e, d, p, q)
        tries += 1
    return gen_rsa_small_d(bits, small_d_bits=min(small_d_bits+8, 64), max_tries=max_tries)

def gen_rsa_shared_prime(bits: int, e: int = 65537):
    half = bits // 2
    p = get_prime(half)
    q1 = get_prime(half)
    while q1 == p:
        q1 = get_prime(half)
    q2 = get_prime(half)
    while q2 == p or q2 == q1:
        q2 = get_prime(half)
    n1, n2 = p*q1, p*q2
    phi1 = (p-1)*(q1-1); phi2 = (p-1)*(q2-1)
    while gcd(e, phi1) != 1:
        e += 2
    while gcd(e, phi2) != 1:
        e += 2
    d1 = invmod(e, phi1); d2 = invmod(e, phi2)
    assert d1 is not None and d2 is not None
    return (n1,e,d1,p,q1), (n2,e,d2,p,q2)

# ---------- Attacks ----------
def wiener_attack(e: int, n: int) -> Optional[int]:
    for (k, d) in convergents(continued_fraction(e, n)):
        if k == 0:
            continue
        if (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1
        disc = s*s - 4*n
        if disc >= 0 and is_perfect_square(disc):
            return d
    return None

def fermat_factor(n: int, max_iters: int = 1_000_000):
    a = math.isqrt(n)
    if a*a < n:
        a += 1
    for _ in range(max_iters):
        b2 = a*a - n
        b = math.isqrt(b2)
        if b*b == b2:
            p, q = a-b, a+b
            if p*q == n and p != 1 and q != 1:
                return (p, q)
        a += 1
    return None

def pollards_p1(n: int, B: int = 100000) -> Optional[int]:
    a = 2
    for j in range(2, B):
        a = pow(a, j, n)
        d = gcd(a-1, n)
        if 1 < d < n:
            return d
    return None

def pollard_rho(n: int, seed: int = 2, c: int = 1, max_iters: int = 200000) -> Optional[int]:
    if n % 2 == 0:
        return 2
    f = lambda x: (x*x + c) % n
    x, y, d = seed, seed, 1
    for _ in range(max_iters):
        x = f(x)
        y = f(f(y))
        d = gcd(abs(x - y), n)
        if d == n:
            return None
        if d > 1:
            return d
    return None

def attack_suite(n: int, e: int) -> dict:
    res = {}
    d_w = wiener_attack(e, n)
    if d_w:
        res["wiener_d"] = int(d_w)
    fac = fermat_factor(n, max_iters=1_000_000)
    if fac:
        p, q = fac
        res["fermat_pq"] = (int(p), int(q))
    d = pollards_p1(n, B=200000)
    if d and d != n:
        res["pollard_p1_factor"] = int(d)
    d2 = pollard_rho(n, max_iters=200000)
    if d2 and d2 != n:
        res["pollard_rho_factor"] = int(d2)
    return res

def gcd_shared_prime_attack(moduli: List[int]):
    for i in range(len(moduli)):
        for j in range(i+1, len(moduli)):
            g = gcd(moduli[i], moduli[j])
            if g != 1 and g != moduli[i] and g != moduli[j]:
                return (i, j, g)
    return None
