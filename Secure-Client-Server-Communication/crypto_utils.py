import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7

# 1. RSA Public/Private Key Pair

def generate_rsa_keys():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    public_key = private_key.public_key()

    return private_key, public_key

# 2. RSA Encryption

def rsa_encrypt(public_key, message):
    return public_key.encrypt(
        message.encode("utf-8"),
        padding.PKCS1v15()
    )

# 3. RSA Decryption

def rsa_decrypt(private_key, encrypted_message):
    decrypted_message = private_key.decrypt(
        encrypted_message,
        padding.PKCS1v15()
    )

    return decrypted_message.decode("utf-8")

# 4. SHA-256 Hashing

def sha256_hash(message):
    digest = hashes.Hash(hashes.SHA256())
    digest.update(message.encode("utf-8"))

    return digest.finalize()

# 5. RSA Digital Signature

def rsa_sign(private_key, message):
    signature = private_key.sign(
        message.encode("utf-8"),
        padding.PKCS1v15(),
        hashes.SHA256()
    )

    return signature

# 6. RSA Signature Verification

def rsa_verify(public_key, message, signature):
    try:
        public_key.verify(
            signature,
            message.encode("utf-8"),
            padding.PKCS1v15(),
            hashes.SHA256()
        )

        return True

    except InvalidSignature:
        return False

# 7. Generate AES-256 Key

def generate_aes_key():
    return os.urandom(32)

# 8. AES Encryption

def aes_encrypt(key, message):
    # Generate a new random initialization vector
    iv = os.urandom(16)

    # Add padding so the message fits AES block sizes
    padder = PKCS7(algorithms.AES.block_size).padder()
    padded_message = (
        padder.update(message.encode("utf-8"))
        + padder.finalize()
    )

    # Encrypt using AES-CBC
    encryptor = Cipher(
        algorithms.AES(key),
        modes.CBC(iv)
    ).encryptor()

    ciphertext = (
        encryptor.update(padded_message)
        + encryptor.finalize()
    )

    # Include the IV with the ciphertext
    return iv + ciphertext

# 9. AES Decryption

def aes_decrypt(key, encrypted_message):
    # Extract the IV and ciphertext
    iv = encrypted_message[:16]
    ciphertext = encrypted_message[16:]

    decryptor = Cipher(
        algorithms.AES(key),
        modes.CBC(iv)
    ).decryptor()

    padded_message = (
        decryptor.update(ciphertext)
        + decryptor.finalize()
    )

    # Remove padding
    unpadder = PKCS7(algorithms.AES.block_size).unpadder()

    message = (
        unpadder.update(padded_message)
        + unpadder.finalize()
    )

    return message.decode("utf-8")

# 10. Test Cryptographic Functions

if __name__ == "__main__":

    # Generate RSA keys
    private_key, public_key = generate_rsa_keys()

    print("RSA key pair generated successfully!")

    message = "Hello! This is my CS460 security project."

    print("\nOriginal message:", message)

    # Test RSA encryption and decryption
    encrypted_message = rsa_encrypt(public_key, message)
    decrypted_message = rsa_decrypt(private_key, encrypted_message)

    if message == decrypted_message:
        print("\nRSA encryption and decryption test PASSED!")
    else:
        print("\nRSA encryption and decryption test FAILED!")

    # Test SHA-256
    print("\nTesting SHA-256 hashing...")

    message_hash = sha256_hash(message)
    print("SHA-256 hash:", message_hash.hex())
    print("SHA-256 hashing successful!")

    # Test digital signatures
    print("\nTesting RSA digital signatures...")

    signature = rsa_sign(private_key, message)

    if rsa_verify(public_key, message, signature):
        print("Digital signature verification PASSED!")
    else:
        print("Digital signature verification FAILED!")

    # Test tampered message
    modified_message = message + " Modified"

    if not rsa_verify(public_key, modified_message, signature):
        print("Tampered message detection PASSED!")
    else:
        print("Tampered message detection FAILED!")

    # Test AES encryption and decryption
    print("\nTesting AES encryption and decryption...")

    aes_key = generate_aes_key()

    aes_encrypted = aes_encrypt(aes_key, message)
    aes_decrypted = aes_decrypt(aes_key, aes_encrypted)

    if message == aes_decrypted:
        print("AES encryption and decryption test PASSED!")
    else:
        print("AES encryption and decryption test FAILED!")

    print("\nAll cryptographic tests completed!")
