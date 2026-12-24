import socket
import json
import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding

from crypto_utils import (
    generate_rsa_keys,
    generate_aes_key,
    aes_encrypt,
    aes_decrypt,
    rsa_sign,
    rsa_verify
)

HOST = "127.0.0.1"
PORT = 5000

def send_packet(connection, data):
    packet = json.dumps(data) + "\n"
    connection.sendall(packet.encode("utf-8"))

def receive_packet(reader):
    line = reader.readline()

    if not line:
        raise ConnectionError("Server disconnected.")

    return json.loads(line)

def send_secure_message(connection, aes_key, private_key, message):
    ciphertext = aes_encrypt(aes_key, message)
    signature = rsa_sign(private_key, message)

    send_packet(connection, {
        "type": "secure_message",
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "signature": base64.b64encode(signature).decode("utf-8")
    })

def receive_secure_message(reader, aes_key, sender_public_key):
    packet = receive_packet(reader)

    if packet.get("type") != "secure_message":
        raise ValueError("Unexpected packet type.")

    ciphertext = base64.b64decode(packet["ciphertext"])
    signature = base64.b64decode(packet["signature"])

    # Decrypt the message
    message = aes_decrypt(aes_key, ciphertext)

    # Verify the sender's digital signature
    if not rsa_verify(sender_public_key, message, signature):
        raise ValueError("Signature verification failed!")

    return message

def start_client():

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:

        client.connect((HOST, PORT))

        print("Connected to server.")

        reader = client.makefile("r", encoding="utf-8")

        # Receive server public key
        server_data = receive_packet(reader)

        server_public_key = serialization.load_pem_public_key(
            server_data["key"].encode("utf-8")
        )

        print("Server public key received.")

        # Generate client RSA keys
        client_private_key, client_public_key = generate_rsa_keys()

        client_public_bytes = client_public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        # Send client public key
        send_packet(client, {
            "type": "client_public_key",
            "key": client_public_bytes.decode("utf-8")
        })

        print("Client public key sent.")

        # Generate AES session key
        aes_session_key = generate_aes_key()

        # Encrypt AES key with server public key
        encrypted_key = server_public_key.encrypt(
            aes_session_key,
            padding.PKCS1v15()
        )

        # Send encrypted AES key
        send_packet(client, {
            "type": "aes_session_key",
            "encrypted_key": base64.b64encode(
                encrypted_key
            ).decode("utf-8")
        })

        print("Encrypted AES session key sent.")
        print("Key exchange completed successfully!")
        print("\nSecure messaging is ready.")
        print("Type 'quit' to end the conversation.")

        # Secure messaging loop
        while True:

            message = input("\nEnter message for server: ")

            # Encrypt and sign client message
            send_secure_message(
                client,
                aes_session_key,
                client_private_key,
                message
            )

            if message.lower() == "quit":
                print("Conversation ended.")
                break

            print("Encrypted and signed message sent.")

            # Receive and verify server response
            response = receive_secure_message(
                reader,
                aes_session_key,
                server_public_key
            )

            print("Verified server response:", response)

            if response.lower() == "quit":
                print("Server ended the conversation.")
                break

if __name__ == "__main__":
    start_client()
