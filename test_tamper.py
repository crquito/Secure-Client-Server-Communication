import base64

from crypto_utils import (
    generate_rsa_keys,
    generate_aes_key,
    aes_encrypt,
    aes_decrypt,
    rsa_sign,
    rsa_verify
)

def test_tamper_detection():

    # Generate RSA keys
    private_key, public_key = generate_rsa_keys()

    # Generate AES session key
    aes_key = generate_aes_key()

    # Original message
    message = "Hello! This is my CS460 security project."

    print("Original message:", message)

    # Create a digital signature
    signature = rsa_sign(private_key, message)

    # Encrypt the original message
    ciphertext = aes_encrypt(aes_key, message)

    # Create a normal secure packet
    packet = {
        "message_type": "DATA",
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "signature": base64.b64encode(signature).decode("utf-8")
    }

    print("\n[*] Original secure packet created")

    # Verify the original packet first
    original_ciphertext = base64.b64decode(
        packet["ciphertext"]
    )

    original_signature = base64.b64decode(
        packet["signature"]
    )

    decrypted_message = aes_decrypt(
        aes_key,
        original_ciphertext
    )

    if rsa_verify(public_key, decrypted_message, original_signature):
        print("[SERVER] Original message verification PASSED!")
    else:
        print("[SERVER] Original message verification FAILED!")
        return

    # Modify one byte of the signature
    print("\n[!] Corrupting 1 byte in the signature...")

    corrupted_signature = bytearray(
        base64.b64decode(packet["signature"])
    )

    corrupted_signature[0] ^= 1

    # Put the modified signature back into the packet
    packet["signature"] = base64.b64encode(
        bytes(corrupted_signature)
    ).decode("utf-8")

    # Receiver processes the modified packet
    received_ciphertext = base64.b64decode(
        packet["ciphertext"]
    )

    received_signature = base64.b64decode(
        packet["signature"]
    )

    # Decrypt the received message
    received_message = aes_decrypt(
        aes_key,
        received_ciphertext
    )

    print("\n[SERVER] Message decrypted.")

    # Verify the modified signature
    if rsa_verify(
        public_key,
        received_message,
        received_signature
    ):
        print("[SERVER] Signature verification PASSED.")
        print("[SERVER] Message accepted.")
    else:
        print("[SERVER ALERT] Security Verification Failed")
        print("[SERVER ACTION] Tampered packet rejected")

if __name__ == "__main__":
    test_tamper_detection()
