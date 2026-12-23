# Modified DES
# our changes: 20 rounds instead of 16, different key shifts,
# and the round function result is XORed with a constant each round.
# decryption still works because it's a Feistel cipher (same rounds, keys reversed)
# bits are kept as strings like "0110" to make it easier to read

import os

USE_MODIFIED_DES = True     # set to False to get the original standard DES


# Standard DES tables

INITIAL_PERMUTATION = [
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
]

FINAL_PERMUTATION = [
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25,
]

# Expands the 32-bit right half to 48 bits
EXPANSION_TABLE = [
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
]

# Permutation applied after the S-boxes
PERMUTATION_TABLE = [
    16, 7, 20, 21, 29, 12, 28, 17,
    1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9,
    19, 13, 30, 6, 22, 11, 4, 25,
]

# Key schedule: 64-bit key -> 56 bits
PERMUTED_CHOICE_1 = [
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
]

# Key schedule: 56 bits -> 48-bit subkey
PERMUTED_CHOICE_2 = [
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
]

# The 8 substitution boxes. Each one has 4 rows and 16 columns.
SUBSTITUTION_BOXES = [
    [  # S-box 1
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    [  # S-box 2
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    [  # S-box 3
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    [  # S-box 4
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    [  # S-box 5
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    [  # S-box 6
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    [  # S-box 7
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    [  # S-box 8
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
]

# How many positions the key halves are shifted left in each round
STANDARD_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]   # 16 rounds


# Our modifications

# Modification 1 + 2: 20 rounds, with our own shift amounts
MODIFIED_SHIFTS = [2, 1, 2, 1, 2, 2, 1, 2, 2, 1, 2, 2, 2, 1, 2, 3, 1, 2, 1, 2]


# Modification 3: a 32 bit constant for each round = (round + 1) * 0x9E3779B9
def make_round_constants(number_of_rounds):
    constants = []
    for round_number in range(number_of_rounds):
        value = ((round_number + 1) * 0x9E3779B9) % (2 ** 32)
        constants.append(format(value, "032b"))
    return constants


# Helper functions for bits

def bytes_to_bits(data):
    return "".join(format(byte, "08b") for byte in data)


def bits_to_bytes(bits):
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def xor_bits(first, second):
    return "".join("0" if a == b else "1" for a, b in zip(first, second))


def permute(bits, table):
    # tables count positions from 1, Python counts from 0
    return "".join(bits[position - 1] for position in table)


# DES steps

def create_subkeys(key_bits, modified):
    shifts = MODIFIED_SHIFTS if modified else STANDARD_SHIFTS

    key_56_bits = permute(key_bits, PERMUTED_CHOICE_1)
    left = key_56_bits[:28]
    right = key_56_bits[28:]

    subkeys = []
    for shift in shifts:
        left = left[shift:] + left[:shift]        # circular left shift
        right = right[shift:] + right[:shift]
        subkeys.append(permute(left + right, PERMUTED_CHOICE_2))
    return subkeys


def round_function(right_half, subkey, round_constant):
    # 1) expand 32 -> 48 bits and mix with the subkey
    expanded = permute(right_half, EXPANSION_TABLE)
    mixed = xor_bits(expanded, subkey)

    # 2) S-boxes: 8 groups of 6 bits -> 8 groups of 4 bits
    substituted = ""
    for box_number in range(8):
        group = mixed[box_number * 6:(box_number + 1) * 6]
        row = int(group[0] + group[5], 2)     # first and last bit
        column = int(group[1:5], 2)           # middle 4 bits
        value = SUBSTITUTION_BOXES[box_number][row][column]
        substituted += format(value, "04b")

    # 3) permutation
    result = permute(substituted, PERMUTATION_TABLE)

    # 4) our modification: XOR with the round constant
    if round_constant is not None:
        result = xor_bits(result, round_constant)
    return result


def prepare_rounds(key, modified=USE_MODIFIED_DES):
    # returns the list of (subkey, constant) for every round
    subkeys = create_subkeys(bytes_to_bits(key), modified)
    if modified:
        constants = make_round_constants(len(subkeys))
    else:
        constants = [None] * len(subkeys)
    return list(zip(subkeys, constants))


def run_rounds(block_bits, rounds):
    bits = permute(block_bits, INITIAL_PERMUTATION)
    left = bits[:32]
    right = bits[32:]

    for subkey, constant in rounds:
        new_right = xor_bits(left, round_function(right, subkey, constant))
        left = right
        right = new_right

    # the last swap is undone, then the final permutation
    return permute(right + left, FINAL_PERMUTATION)


def encrypt_block(block, key, modified=USE_MODIFIED_DES):
    # encrypts exactly 8 bytes
    rounds = prepare_rounds(key, modified)
    return bits_to_bytes(run_rounds(bytes_to_bits(block), rounds))


def decrypt_block(block, key, modified=USE_MODIFIED_DES):
    # same rounds, but subkeys and constants in reverse order
    rounds = prepare_rounds(key, modified)
    rounds.reverse()
    return bits_to_bytes(run_rounds(bytes_to_bits(block), rounds))


# Encrypting whole messages: CBC mode + padding

def add_padding(data):
    # PKCS#7: add N bytes, each with the value N, to reach a multiple of 8
    padding_length = 8 - len(data) % 8
    return data + bytes([padding_length]) * padding_length


def remove_padding(data):
    padding_length = data[-1]
    if padding_length < 1 or padding_length > 8:
        raise ValueError("wrong padding (wrong key?)")
    if data[-padding_length:] != bytes([padding_length]) * padding_length:
        raise ValueError("wrong padding (wrong key?)")
    return data[:-padding_length]


def encrypt_message(data, key, modified=USE_MODIFIED_DES):
    rounds = prepare_rounds(key, modified)
    data = add_padding(data)

    initialization_vector = os.urandom(8)     # random, so same text -> different output
    previous_block = bytes_to_bits(initialization_vector)
    result = initialization_vector

    for i in range(0, len(data), 8):
        block = bytes_to_bits(data[i:i + 8])
        block = xor_bits(block, previous_block)          # CBC chaining
        encrypted_block = run_rounds(block, rounds)
        result += bits_to_bytes(encrypted_block)
        previous_block = encrypted_block

    return result


def decrypt_message(data, key, modified=USE_MODIFIED_DES):
    if len(data) < 16 or len(data) % 8 != 0:
        raise ValueError("encrypted data has a wrong length")

    rounds = prepare_rounds(key, modified)
    rounds.reverse()

    previous_block = bytes_to_bits(data[:8])     # the initialization vector
    result = b""

    for i in range(8, len(data), 8):
        block = bytes_to_bits(data[i:i + 8])
        decrypted_block = xor_bits(run_rounds(block, rounds), previous_block)
        result += bits_to_bytes(decrypted_block)
        previous_block = block

    return remove_padding(result)
