import socket
import json
import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding

from crypto_utils import (
    generate_rsa_keys,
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
        raise ConnectionError("Client disconnected.")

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

def start_server():

    # Generate server RSA keys
    server_private_key, server_public_key = generate_rsa_keys()

    public_key_bytes = server_public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    print("Server RSA keys generated.")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:

        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen(1)

        print(f"Server listening on {HOST}:{PORT}")

        connection, address = server.accept()

        with connection:

            print("Client connected:", address)

            reader = connection.makefile("r", encoding="utf-8")

            # Send server public key
            send_packet(connection, {
                "type": "server_public_key",
                "key": public_key_bytes.decode("utf-8")
            })

            print("Server public key sent.")

            # Receive client public key
            client_data = receive_packet(reader)

            client_public_key = serialization.load_pem_public_key(
                client_data["key"].encode("utf-8")
            )

            print("Client public key received.")

            # Receive encrypted AES session key
            key_data = receive_packet(reader)

            encrypted_key = base64.b64decode(
                key_data["encrypted_key"]
            )

            # Decrypt AES session key
            aes_session_key = server_private_key.decrypt(
                encrypted_key,
                padding.PKCS1v15()
            )

            print("AES session key received and decrypted.")
            print("Key exchange successful!")
            print("Secure messaging is ready.")

            # Secure messaging loop
            while True:

                # Receive and verify client message
                client_message = receive_secure_message(
                    reader,
                    aes_session_key,
                    client_public_key
                )

                print("\nVerified client message:", client_message)

                if client_message.lower() == "quit":
                    print("Client ended the conversation.")
                    break

                # Get server response
                response = input("Enter server response: ")

                # Encrypt and sign server response
                send_secure_message(
                    connection,
                    aes_session_key,
                    server_private_key,
                    response
                )

                print("Encrypted and signed response sent.")

                if response.lower() == "quit":
                    print("Server ended the conversation.")
                    break

if __name__ == "__main__":
    start_server()
