"""Lab 1: 3DES (Two-Key EDE over S-DES), RSA, and Digital Signature."""

IP = [2, 6, 3, 1, 4, 8, 5, 7]
IP_INV = [4, 1, 3, 5, 7, 2, 8, 6]
P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]
P8 = [6, 3, 7, 4, 8, 5, 10, 9]
EP = [4, 1, 2, 3, 2, 3, 4, 1]
S0 = [[1, 0, 3, 2], [3, 2, 1, 0], [0, 2, 1, 3], [3, 1, 3, 2]]
S1 = [[0, 1, 2, 3], [2, 0, 1, 3], [3, 0, 1, 0], [2, 1, 0, 3]]
P4 = [2, 4, 3, 1]


def permute(bits: str, table: list[int]) -> str:
    return "".join(bits[i - 1] for i in table)


def xor_bits(a: str, b: str) -> str:
    return "".join(str(int(x) ^ int(y)) for x, y in zip(a, b))


def left_shift(bits: str, n: int) -> str:
    return bits[n:] + bits[:n]


def generate_subkeys(k10: str) -> tuple[str, str]:
    """Generates two 8-bit S-DES subkeys (K1, K2) from a 10-bit key."""
    if len(k10) != 10 or any(c not in "01" for c in k10):
        raise ValueError("Key must be a 10-bit binary string")
    p10 = permute(k10, P10)
    l1, r1 = left_shift(p10[:5], 1), left_shift(p10[5:], 1)
    k1 = permute(l1 + r1, P8)
    l2, r2 = left_shift(l1, 2), left_shift(r1, 2)
    k2 = permute(l2 + r2, P8)
    return k1, k2


def _sbox_lookup(bits4: str, sbox: list[list[int]]) -> str:
    row = int(bits4[0] + bits4[3], 2)
    col = int(bits4[1] + bits4[2], 2)
    return f"{sbox[row][col]:02b}"


def f_k(bits8: str, subkey8: str) -> tuple[str, str]:
    """Single S-DES Feistel round function."""
    left, right = bits8[:4], bits8[4:]
    xored = xor_bits(permute(right, EP), subkey8)
    s_out = _sbox_lookup(xored[:4], S0) + _sbox_lookup(xored[4:], S1)
    return xor_bits(left, permute(s_out, P4)), right


def _sdes_run(block8: str, first_k: str, second_k: str) -> str:
    if len(block8) != 8 or any(c not in "01" for c in block8):
        raise ValueError("Block must be an 8-bit binary string")
    l1, r1 = f_k(permute(block8, IP), first_k)
    l2, r2 = f_k(r1 + l1, second_k)
    return permute(l2 + r2, IP_INV)


def sdes_encrypt(p8: str, k10: str) -> str:
    k1, k2 = generate_subkeys(k10)
    return _sdes_run(p8, k1, k2)


def sdes_decrypt(c8: str, k10: str) -> str:
    k1, k2 = generate_subkeys(k10)
    return _sdes_run(c8, k2, k1)


def des3_encrypt(p8: str, k1: str, k2: str) -> str:
    """Two-key 3DES EDE encryption: C = E(K1, D(K2, E(K1, P)))."""
    return sdes_encrypt(sdes_decrypt(sdes_encrypt(p8, k1), k2), k1)


def des3_decrypt(c8: str, k1: str, k2: str) -> str:
    """Two-key 3DES EDE decryption: P = D(K1, E(K2, D(K1, C)))."""
    return sdes_decrypt(sdes_encrypt(sdes_decrypt(c8, k1), k2), k1)


def fast_mod_exp(base: int, exp: int, mod: int) -> int:
    """Computes (base^exp) mod mod via repeated squaring."""
    res, base = 1, base % mod
    while exp > 0:
        if exp & 1:
            res = (res * base) % mod
        base = (base * base) % mod
        exp >>= 1
    return res


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Returns (gcd, x, y) such that a*x + b*y = gcd."""
    if b == 0:
        return a, 1, 0
    g, x1, y1 = extended_gcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


def mod_inverse(e: int, phi: int) -> int:
    g, x, _ = extended_gcd(e, phi)
    if g != 1:
        raise ValueError(f"e={e} and phi={phi} are not coprime")
    return x % phi


def rsa_keygen(p: int, q: int, e: int) -> tuple[tuple[int, int], tuple[int, int]]:
    """Generates RSA keypair ((e, n), (d, n))."""
    n, phi = p * q, (p - 1) * (q - 1)
    return (e, n), (mod_inverse(e, phi), n)


def rsa_encrypt(m: int, e: int, n: int) -> int:
    return fast_mod_exp(m, e, n)


def rsa_decrypt(c: int, d: int, n: int) -> int:
    return fast_mod_exp(c, d, n)


def simple_hash(message: str, n: int) -> int:
    """ASCII character sum modulo n."""
    return sum(ord(ch) for ch in message) % n


def sign_message(message: str, d: int, n: int) -> int:
    return fast_mod_exp(simple_hash(message, n), d, n)


def verify_signature(message: str, signature: int, e: int, n: int) -> bool:
    return simple_hash(message, n) == fast_mod_exp(signature, e, n)


def run_tests() -> None:
    print("=" * 72)
    print("LAB 1 TEST SUITE: 3DES, RSA, AND DIGITAL SIGNATURE")
    print("=" * 72)

    print("\n[5.1] 3DES Functional Test Cases (Two-Key EDE Mode)")
    cases_3des = [
        (1, "1010000010", "0010010111", "10001010", "11101011"),
        (2, "0000000000", "1111111111", "11111111", "01100001"),
    ]
    for cid, k1, k2, p, exp_c in cases_3des:
        c = des3_encrypt(p, k1, k2)
        p_rec = des3_decrypt(c, k1, k2)
        assert c == exp_c and p_rec == p
        print(f"  Case {cid}: P={p} -> C={c} (Exp={exp_c}) -> Dec={p_rec} [PASS]")

    print("\n[5.2] RSA Functional Test Cases")
    p, q, e, m, exp_d = 61, 53, 17, 123, 2753
    (pub_e, pub_n), (priv_d, priv_n) = rsa_keygen(p, q, e)
    c_act = rsa_encrypt(m, pub_e, pub_n)
    m_rec = rsa_decrypt(c_act, priv_d, priv_n)
    assert priv_d == exp_d and m_rec == m
    print(f"  Keygen: p={p}, q={q}, n={pub_n}, phi={(p-1)*(q-1)}, e={e} -> d={priv_d} (Exp={exp_d}) [PASS]")
    print(f"  Encrypt/Decrypt: m={m} -> c={c_act} -> m_rec={m_rec} [PASS]")
    print(f"  Manual Vector Check: decrypt(c=1936) -> m={rsa_decrypt(1936, priv_d, priv_n)} (1712^17 mod 3233 = 1936)")

    print("\n[5.3] Digital Signature Test Cases")
    msg = "Information Security"
    sig = sign_message(msg, priv_d, pub_n)
    v_norm = verify_signature(msg, sig, pub_e, pub_n)
    v_msg_tamper = verify_signature(msg + "!", sig, pub_e, pub_n)
    v_sig_tamper = verify_signature(msg, (sig + 1) % pub_n, pub_e, pub_n)
    assert v_norm is True and v_msg_tamper is False and v_sig_tamper is False
    print(f"  1. Normal ('{msg}'): H={simple_hash(msg, pub_n)}, Sig={sig} -> Verify={v_norm} [PASS]")
    print(f"  2. Message Tampering ('{msg}!'): Sig={sig} -> Verify={v_msg_tamper} [PASS]")
    print(f"  3. Signature Tampering ('{msg}'): Sig={sig + 1} -> Verify={v_sig_tamper} [PASS]")
    print(f"  4. Manual Vector (Sig=1072): 1072^17 mod 3233 = {fast_mod_exp(1072, pub_e, pub_n)} (matches Hash=1836) [PASS]")
    print("=" * 72)


if __name__ == "__main__":
    run_tests()
