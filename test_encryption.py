# tests for the encryption

import os
import random

import diffie_hellman
import modified_des


def test_standard_des():
    # known DES example, without our changes it must give this answer
    key = bytes.fromhex("133457799BBCDFF1")
    plaintext = bytes.fromhex("0123456789ABCDEF")
    expected = bytes.fromhex("85E813540F0AB405")

    ciphertext = modified_des.encrypt_block(plaintext, key, modified=False)
    assert ciphertext == expected, "standard DES gives a wrong result"
    assert modified_des.decrypt_block(ciphertext, key, modified=False) == plaintext
    print("[OK] Standard DES matches the official test vector:", ciphertext.hex().upper())


def test_modified_des_block():
    key = bytes.fromhex("133457799BBCDFF1")
    plaintext = bytes.fromhex("0123456789ABCDEF")

    standard = modified_des.encrypt_block(plaintext, key, modified=False)
    modified = modified_des.encrypt_block(plaintext, key, modified=True)
    assert standard != modified, "modified DES should give a different result"
    assert modified_des.decrypt_block(modified, key, modified=True) == plaintext
    print("[OK] Modified DES gives a different ciphertext:", modified.hex().upper())
    print("     and decrypts back to:", plaintext.hex().upper())


def test_modified_des_messages():
    # encrypt then decrypt many random messages of different lengths
    for _ in range(300):
        key = os.urandom(8)
        message = os.urandom(random.randint(0, 100))
        encrypted = modified_des.encrypt_message(message, key)
        assert modified_des.decrypt_message(encrypted, key) == message
    print("[OK] 300 random messages encrypted and decrypted correctly")


def test_same_message_different_output():
    key = os.urandom(8)
    first = modified_des.encrypt_message(b"hello", key)
    second = modified_des.encrypt_message(b"hello", key)
    assert first != second
    print("[OK] Same message encrypted twice gives different results (random IV)")


def test_wrong_key_fails():
    message = b"secret message for testing"
    encrypted = modified_des.encrypt_message(message, os.urandom(8))
    try:
        result = modified_des.decrypt_message(encrypted, os.urandom(8))
        assert result != message
    except ValueError:
        pass
    print("[OK] A wrong key cannot read the message")


def test_diffie_hellman():
    assert diffie_hellman.PRIME.bit_length() == 2048

    client_private = diffie_hellman.create_private_key()
    server_private = diffie_hellman.create_private_key()
    client_public = diffie_hellman.create_public_key(client_private)
    server_public = diffie_hellman.create_public_key(server_private)

    client_secret = diffie_hellman.calculate_shared_secret(server_public, client_private)
    server_secret = diffie_hellman.calculate_shared_secret(client_public, server_private)
    assert client_secret == server_secret

    client_key = diffie_hellman.derive_des_key(client_secret)
    server_key = diffie_hellman.derive_des_key(server_secret)
    assert client_key == server_key and len(client_key) == 8
    print("[OK] Diffie-Hellman: client and server got the same key:", client_key.hex().upper())


if __name__ == "__main__":
    test_standard_des()
    test_modified_des_block()
    test_modified_des_messages()
    test_same_message_different_output()
    test_wrong_key_fails()
    test_diffie_hellman()
    print("\nAll tests passed.")
