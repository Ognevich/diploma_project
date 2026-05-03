from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
import config

def generate_private_key():
    return ec.generate_private_key(ec.SECP256R1())


def save_private_key(private_key, filepath: str, password: bytes = None):
    """Save private key to file (optionally encrypted with password)"""
    if password:
        encryption = serialization.BestAvailableEncryption(password)
    else:
        encryption = serialization.NoEncryption()
    
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption
    )
    
    with open(filepath, 'wb') as f:
        f.write(pem)


def load_private_key(filepath: str, password: bytes = None):
    """Load private key from file"""
    with open(filepath, 'rb') as f:
        pem = f.read()
    
    return serialization.load_pem_private_key(pem, password=password)


def get_or_create_private_key(filepath: str, password: bytes = None):
    """Load existing private key or generate new one"""
    if os.path.exists(filepath):
        return load_private_key(filepath, password)
    else:
        key = generate_private_key()
        save_private_key(key, filepath, password)
        return key

def get_bytes(private_key):

    bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    return bytes


def load_public_key(public_bytes):
    return serialization.load_pem_public_key(public_bytes)

def derive_shared_key(private_key, public_key):
    shared_secret = private_key.exchange(ec.ECDH(), public_key)

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'chat-key'
    ).derive(shared_secret)

def encrypt(key: bytes, text: str):
    nonce = os.urandom(config.AES_BLOCK_SIZE)

    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, text.encode(), None)

    return nonce + ciphertext

def decrypt(key: bytes, encrypt_data: bytes):
    nonce = encrypt_data[:config.AES_BLOCK_SIZE]
    ciphertext = encrypt_data[config.AES_BLOCK_SIZE:]

    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)

    return plaintext.decode()

def rotate_key(old_key: bytes):
    digest = hashes.Hash(hashes.SHA256())
    digest.update(old_key)
    return digest.finalize()


def generate_safety_number(my_public_key_bytes: bytes, peer_public_key_bytes: bytes) -> str:
    """
    Generate a safety number from two public keys (like Signal).
    Returns a formatted string of 12 groups of 5 digits.
    """
    # Sort keys to ensure same result on both sides
    keys = sorted([my_public_key_bytes, peer_public_key_bytes])
    
    digest = hashes.Hash(hashes.SHA256())
    digest.update(keys[0])
    digest.update(keys[1])
    hash_bytes = digest.finalize()
    
    # Convert hash to numeric string
    number = int.from_bytes(hash_bytes, 'big')
    digits = str(number).zfill(60)[:60]
    
    # Format as 12 groups of 5 digits
    groups = [digits[i:i+5] for i in range(0, 60, 5)]
    return ' '.join(groups)


def get_key_fingerprint(public_key_bytes: bytes) -> str:
    """
    Get a short fingerprint of a public key for display.
    """
    digest = hashes.Hash(hashes.SHA256())
    digest.update(public_key_bytes)
    hash_bytes = digest.finalize()
    
    # Return first 8 bytes as hex
    return hash_bytes[:8].hex().upper()