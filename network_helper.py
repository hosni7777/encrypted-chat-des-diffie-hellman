# send and receive over TCP
# we put the length (4 bytes) before each message so we know where it ends

import json
import struct

import modified_des

MAXIMUM_PACKET_SIZE = 1_000_000     # 1 MB, protects against huge fake lengths


def send_packet(connection, data):
    length_header = struct.pack(">I", len(data))      # 4 bytes, big endian
    connection.sendall(length_header + data)


def receive_exactly(connection, size):
    data = b""
    while len(data) < size:
        part = connection.recv(size - len(data))
        if not part:
            raise ConnectionError("connection closed")
        data += part
    return data


def receive_packet(connection):
    length_header = receive_exactly(connection, 4)
    length = struct.unpack(">I", length_header)[0]
    if length > MAXIMUM_PACKET_SIZE:
        raise ConnectionError("packet too big")
    return receive_exactly(connection, length)


# plain (not encrypted) messages: only used for the key exchange

def send_plain(connection, message):
    send_packet(connection, json.dumps(message).encode("utf-8"))


def receive_plain(connection):
    return json.loads(receive_packet(connection).decode("utf-8"))


# encrypted messages: everything after the key exchange

def send_encrypted(connection, message, key):
    text = json.dumps(message).encode("utf-8")
    encrypted = modified_des.encrypt_message(text, key)
    send_packet(connection, encrypted)
    return encrypted                     # returned so the window can show it


def receive_encrypted(connection, key):
    encrypted = receive_packet(connection)
    text = modified_des.decrypt_message(encrypted, key)
    return json.loads(text.decode("utf-8")), encrypted
