import base64
import re
import xml.etree.ElementTree as ET

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, padding, rsa, utils

SHA1 = hashes.SHA1()


def b64(n: int) -> str:
    return base64.b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).decode()


def unb64(s: str) -> int:
    return int.from_bytes(base64.b64decode(re.sub(r"\s+", "", s)), "big")


def to_xml(tag: str, fields: dict) -> str:
    body = "".join(f"<{k}>{v}</{k}>" for k, v in fields.items())
    return f"<{tag}>{body}</{tag}>"


def from_xml(xml: str) -> dict:
    root = ET.fromstring(re.sub(r">\s+<", "><", xml.strip()))
    return {child.tag: unb64(child.text) for child in root}


def digest(message: bytes) -> bytes:
    h = hashes.Hash(SHA1)
    h.update(message)
    return h.finalize()


def parse_signature(text: str) -> bytes:
    s = re.sub(r"[\s-]+", "", text)
    if re.fullmatch(r"[0-9A-Fa-f]+", s) and len(s) % 2 == 0:
        return bytes.fromhex(s)
    return base64.b64decode(s, validate=True)


# ---------------- RSA ----------------

def rsa_generate(bits: int = 1024):
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return rsa_private_xml(key), rsa_public_xml(key.public_key())


def rsa_public_xml(pub) -> str:
    n = pub.public_numbers()
    return to_xml("RSAKeyValue", {"Modulus": b64(n.n), "Exponent": b64(n.e)})


def rsa_private_xml(key) -> str:
    p = key.private_numbers()
    return to_xml("RSAKeyValue", {
        "Modulus": b64(p.public_numbers.n), "Exponent": b64(p.public_numbers.e),
        "P": b64(p.p), "Q": b64(p.q), "DP": b64(p.dmp1), "DQ": b64(p.dmq1),
        "InverseQ": b64(p.iqmp), "D": b64(p.d),
    })


def rsa_load_public(xml: str):
    f = from_xml(xml)
    return rsa.RSAPublicNumbers(f["Exponent"], f["Modulus"]).public_key()


def rsa_load_private(xml: str):
    f = from_xml(xml)
    pub = rsa.RSAPublicNumbers(f["Exponent"], f["Modulus"])
    return rsa.RSAPrivateNumbers(
        f["P"], f["Q"], f["D"], f["DP"], f["DQ"], f["InverseQ"], pub
    ).private_key()


def rsa_sign(private_xml: str, message: bytes) -> bytes:
    key = rsa_load_private(private_xml)
    return key.sign(digest(message), padding.PKCS1v15(), utils.Prehashed(SHA1))


def rsa_verify(public_xml: str, message: bytes, signature: bytes) -> bool:
    pub = rsa_load_public(public_xml)
    try:
        pub.verify(signature, digest(message), padding.PKCS1v15(), utils.Prehashed(SHA1))
        return True
    except InvalidSignature:
        return False


# ---------------- DSA ----------------

def dsa_generate(bits: int = 1024):
    key = dsa.generate_private_key(key_size=bits)
    n = key.private_numbers()
    pn = n.public_numbers
    prm = pn.parameter_numbers
    pub = to_xml("DSAKeyValue", {"P": b64(prm.p), "Q": b64(prm.q), "G": b64(prm.g), "Y": b64(pn.y)})
    priv = to_xml("DSAKeyValue", {
        "P": b64(prm.p), "Q": b64(prm.q), "G": b64(prm.g), "Y": b64(pn.y), "X": b64(n.x)})
    return priv, pub


def _dsa_params(f):
    return dsa.DSAParameterNumbers(f["P"], f["Q"], f["G"])


def dsa_sign(private_xml: str, message: bytes) -> bytes:
    f = from_xml(private_xml)
    pub = dsa.DSAPublicNumbers(f["Y"], _dsa_params(f))
    key = dsa.DSAPrivateNumbers(f["X"], pub).private_key()
    der = key.sign(digest(message), utils.Prehashed(SHA1))
    r, s = utils.decode_dss_signature(der)
    size = (f["Q"].bit_length() + 7) // 8
    return r.to_bytes(size, "big") + s.to_bytes(size, "big")


def dsa_verify(public_xml: str, message: bytes, signature: bytes) -> bool:
    f = from_xml(public_xml)
    key = dsa.DSAPublicNumbers(f["Y"], _dsa_params(f)).public_key()
    size = (f["Q"].bit_length() + 7) // 8
    if len(signature) != 2 * size:
        return False
    r = int.from_bytes(signature[:size], "big")
    s = int.from_bytes(signature[size:], "big")
    try:
        key.verify(utils.encode_dss_signature(r, s), digest(message), utils.Prehashed(SHA1))
        return True
    except InvalidSignature:
        return False
