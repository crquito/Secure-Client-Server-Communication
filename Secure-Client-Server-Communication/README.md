# Secure Client-Server Communication

## Project Overview

This project implements a secure client-server communication system using Python and cryptographic techniques. It demonstrates how encryption, hashing, and digital signatures can help protect messages exchanged between a client and a server.

## Technologies Used

- Python
- RSA 2048-bit public-key cryptography
- AES symmetric encryption
- SHA-256 hashing
- Digital signatures
- Python Cryptography library

## Key Features

- **Secure Key Exchange:** Uses RSA public-key cryptography to establish a shared AES session key.
- **Message Encryption:** Uses AES encryption to protect messages exchanged between the client and server.
- **Data Integrity:** Uses SHA-256 hashing to help verify message integrity.
- **Digital Signatures:** Uses RSA digital signatures to verify message authenticity.
- **Tamper Detection:** Detects modified messages and invalid digital signatures.

## Project Structure

```text
Secure-Client-Server-Communication/
│
├── client.py
├── server.py
├── crypto_utils.py
├── test_tamper.py
├── README.md
├── .gitignore
│
└── screenshots/
    ├── Client_key_exchange .png
    ├── Cryptographic_tests_passing.png
    ├── Secure_message.png
    ├── Server_key_exchange .png
    └── Tamper_detection.png
```

## Testing

The project includes tests for:

- RSA key exchange
- SHA-256 hashing
- Digital signature verification
- Tampered message detection
- Tampered signature detection
- AES encryption

The tests completed successfully, including detection of modified messages and signatures.

## What I Learned

Through this project, I gained practical experience with public-key and symmetric-key cryptography, secure client-server communication, digital signatures, message integrity, and testing security mechanisms using Python.

## Author

Carlos Quito

Computer Science Graduate Student