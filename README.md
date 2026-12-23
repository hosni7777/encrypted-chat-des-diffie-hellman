# Small cryptography project (modified DES + Diffie-Hellman)

This is a small encrypted chat app I built for a cryptography course. Several clients connect to one TCP server and talk to each other, either in a group chat or in private messages. Nothing goes over the network in plain text: every client agrees on a secret key with Diffie-Hellman, and every message is encrypted with a version of DES that I wrote by hand and changed a bit.

I didn't use any crypto library. DES (all the tables, the key schedule, the rounds, CBC mode and padding) and Diffie-Hellman are written from scratch in plain Python. The only things I import are hashlib (SHA-256, to turn the shared secret into a key) and secrets/os (for random numbers). The windows are made with tkinter.

## What it does

When a client connects to the server:

1. The client and the server do a Diffie-Hellman key exchange. Each side picks a random private number, sends g^private mod p, and both end up with the same shared secret without ever sending it. I used the 2048-bit prime from RFC 3526 (group 14) with g = 2.
2. I hash that secret with SHA-256 and keep the first 8 bytes as the DES key.
3. From that point everything (the login, the list of online users, the messages) is encrypted with the modified DES in CBC mode with a random IV, so the same message never gives the same ciphertext twice.

Group messages: the server decrypts the message with the sender's key, then encrypts it again with each receiver's key and forwards it. So the server can read group messages.

Private messages are end to end. The first time one user writes to another, the two clients do a new Diffie-Hellman exchange between themselves. The server only passes the public keys along, so it can't compute the key and can't read the message. Both windows then show a short security code made from the key. If the two users see the same code, nobody swapped the public keys in the middle.

```
Message type       Key used                      Can the server read it?
Group message      client <-> server key         yes
Private message    client <-> client key (E2E)   no
```

In the client there is a "Show encrypted data" checkbox that prints the actual ciphertext next to each message, which is nice for seeing what really goes over the wire.

## What I changed in DES

I kept the standard DES tables (IP, E, P, PC-1, PC-2 and the 8 S-boxes) and made three changes:

```
                   Standard DES                        Modified DES
Rounds             16                                  20
Key shifts         1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1     2,1,2,1,2,2,1,2,2,1,2,2,2,1,2,3,1,2,1,2
Round function     P(S(E(R) xor K))                    P(S(E(R) xor K)) xor C_i
```

The round constant is C_i = (i + 1) * 0x9E3779B9 mod 2^32, a different 32-bit value in each round.

Decryption still works because DES is a Feistel network: you run the same rounds with the subkeys and constants in reverse order and you get the plaintext back. If you set USE_MODIFIED_DES = False in modified_des.py you get normal DES again, and the tests check that version against the official DES test vector.

## Files

```
server.py            server window, one thread per client, forwards messages
client.py            client window: login, group chat, online users, private messages
modified_des.py      DES written by hand plus my three changes, CBC mode, PKCS#7 padding
diffie_hellman.py    Diffie-Hellman key exchange and key derivation
network_helper.py    sends and receives length-prefixed packets over TCP
theme.py             colors and widgets shared by both windows
test_encryption.py   tests for DES, modified DES and Diffie-Hellman
```

## How to run it

You only need Python 3.8 or newer, no extra packages.

1. Start the server with `python server.py` and click Start Server.
2. Start a client with `python client.py`, type a username and click Connect.
3. Open more clients the same way, each with a different username.
4. Pick Everyone to send to the group, or click a name to send a private message.

To run the tests:

```
python test_encryption.py
```

They check that standard DES matches the known test vector, that the modified version gives a different result and still decrypts, that 300 random messages go through encrypt and decrypt correctly, that the random IV works, that a wrong key can't read a message, and that both sides of Diffie-Hellman get the same key.

## Note

This is a school project to learn how these algorithms work inside. DES has a 56-bit key and is broken today, and my changes don't make it safe either, so please don't use this to protect anything real.
