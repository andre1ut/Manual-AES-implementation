import os
from pwn import xor

sbox = [
    ["63", "7c", "77", "7b", "f2", "6b", "6f", "c5", "30", "01", "67", "2b", "fe", "d7", "ab", "76"],
    ["ca", "82", "c9", "7d", "fa", "59", "47", "f0", "ad", "d4", "a2", "af", "9c", "a4", "72", "c0"],
    ["b7", "fd", "93", "26", "36", "3f", "f7", "cc", "34", "a5", "e5", "f1", "71", "d8", "31", "15"],
    ["04", "c7", "23", "c3", "18", "96", "05", "9a", "07", "12", "80", "e2", "eb", "27", "b2", "75"],
    ["09", "83", "2c", "1a", "1b", "6e", "5a", "a0", "52", "3b", "d6", "b3", "29", "e3", "2f", "84"],
    ["53", "d1", "00", "ed", "20", "fc", "b1", "5b", "6a", "cb", "be", "39", "4a", "4c", "58", "cf"],
    ["d0", "ef", "aa", "fb", "43", "4d", "33", "85", "45", "f9", "02", "7f", "50", "3c", "9f", "a8"],
    ["51", "a3", "40", "8f", "92", "9d", "38", "f5", "bc", "b6", "da", "21", "10", "ff", "f3", "d2"],
    ["cd", "0c", "13", "ec", "5f", "97", "44", "17", "c4", "a7", "7e", "3d", "64", "5d", "19", "73"],
    ["60", "81", "4f", "dc", "22", "2a", "90", "88", "46", "ee", "b8", "14", "de", "5e", "0b", "db"],
    ["e0", "32", "3a", "0a", "49", "06", "24", "5c", "c2", "d3", "ac", "62", "91", "95", "e4", "79"],
    ["e7", "c8", "37", "6d", "8d", "d5", "4e", "a9", "6c", "56", "f4", "ea", "65", "7a", "ae", "08"],
    ["ba", "78", "25", "2e", "1c", "a6", "b4", "c6", "e8", "dd", "74", "1f", "4b", "bd", "8b", "8a"],
    ["70", "3e", "b5", "66", "48", "03", "f6", "0e", "61", "35", "57", "b9", "86", "c1", "1d", "9e"],
    ["e1", "f8", "98", "11", "69", "d9", "8e", "94", "9b", "1e", "87", "e9", "ce", "55", "28", "df"],
    ["8c", "a1", "89", "0d", "bf", "e6", "42", "68", "41", "99", "2d", "0f", "b0", "54", "bb", "16"]
]

round_constants = [
    [0x01, 0x00, 0x00, 0x00],
    [0x02, 0x00, 0x00, 0x00],
    [0x04, 0x00, 0x00, 0x00],
    [0x08, 0x00, 0x00, 0x00],
    [0x10, 0x00, 0x00, 0x00],
    [0x20, 0x00, 0x00, 0x00],
    [0x40, 0x00, 0x00, 0x00],
    [0x80, 0x00, 0x00, 0x00],
    [0x1b, 0x00, 0x00, 0x00],
    [0x36, 0x00, 0x00, 0x00],
    [0x6c, 0x00, 0x00, 0x00],
    [0xd8, 0x00, 0x00, 0x00],
    [0xab, 0x00, 0x00, 0x00],
    [0x4d, 0x00, 0x00, 0x00]
]

def xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1) & 0xFF

def mix_single_column(col):
    t = col[0] ^ col[1] ^ col[2] ^ col[3]
    u = col[0]
    col[0] ^= t ^ xtime(col[0] ^ col[1])
    col[1] ^= t ^ xtime(col[1] ^ col[2])
    col[2] ^= t ^ xtime(col[2] ^ col[3])
    col[3] ^= t ^ xtime(col[3] ^ u)
    return col

def mix_columns(state):
    columns = [list(col) for col in zip(*state)]
    mixed = [mix_single_column(col) for col in columns]
    return [list(row) for row in zip(*mixed)]

def sbox_search(byte):
    row,column = byte[:1], byte[1:]
    return sbox[int(row,16)][int(column,16)]

def generate_round_keys(key,length):
    if length == 16:
        round_keys = [key.hex()]
        w0 = key[:4].hex()
        w1 = key[4:8].hex()
        w2 = key[8:12].hex()
        w3 = key[12:].hex()
        words = [w0,w1,w2,w3]
        for j in range(10):
            for x in range(4):
                round_constant = round_constants[j]
                if (len(words)) % 4 == 0:
                    word = words[len(words)-1]
                    word_1 = words[len(words)-4]
                    _ = word[2:] + word[:2]
                    word = _
                    _ = ''
                    word_arr = []
                    for i in range(0,len(word),2):
                        byte = word[i:i+2]
                        byte = sbox_search(byte)
                        _ += byte
                        word_arr.append(byte)
                    word = _
                    for i in range(4):
                        word_arr[i] = xor(round_constant[i],int(word_arr[i],16)).hex()
                    word_arr_1 = []
                    for i in range(0,len(word_1),2):
                        word_arr_1.append(word_1[i:i+2])
                    for i in range(4):
                        word_arr[i] = xor(int(word_arr[i],16),int(word_arr_1[i],16)).hex()
                    word = ''
                    for elm in word_arr:
                        word += elm
                    words.append(word)
                else: 
                    word = words[len(words)-1]
                    word_1 = words[len(words)-4]
                    word_arr, word_arr_1 = [], []
                    for i in range(0,len(word),2):
                        word_arr.append(word[i:i+2])
                        word_arr_1.append(word_1[i:i+2])
                    for i in range(4):
                        word_arr[i] = xor(int(word_arr[i],16),int(word_arr_1[i],16)).hex()
                    word = ''
                    for elm in word_arr:
                        word += elm
                    words.append(word)
            round_key = words[len(words)-4] + words[len(words)-3] + words[len(words)-2] + words[len(words)-1]
            # print(f'round_key {j+1}:',round_key)
            round_keys.append(round_key)
        return round_keys
    elif length == 24:
        lilu = 1
        round_keys = []
        w0 = key[:4].hex()
        w1 = key[4:8].hex()
        w2 = key[8:12].hex()
        w3 = key[12:16].hex()
        w4 = key[16:20].hex()
        w5 = key[20:].hex()
        words = [w0,w1,w2,w3,w4,w5]
        round_keys.append(w0+w1+w2+w3)
        cnt = 2
        index = 0
        for j in range(46):
            round_constant = round_constants[index]
            if (len(words)) % 6 == 0:
                word = words[len(words)-1]
                word_1 = words[len(words)-6]
                _ = word[2:] + word[:2]
                word = _
                _ = ''
                word_arr = []
                for i in range(0,len(word),2):
                    byte = word[i:i+2]
                    byte = sbox_search(byte)
                    _ += byte
                    word_arr.append(byte)
                word = _
                for i in range(4):
                    word_arr[i] = xor(round_constant[i],int(word_arr[i],16)).hex()
                word_arr_1 = []
                for i in range(0,len(word_1),2):
                    word_arr_1.append(word_1[i:i+2])
                for i in range(4):
                    word_arr[i] = xor(int(word_arr[i],16),int(word_arr_1[i],16)).hex()
                word = ''
                for elm in word_arr:
                    word += elm
                words.append(word)
                cnt += 1
                index += 1
            else: 
                word = words[len(words)-1]
                word_1 = words[len(words)-6]
                word_arr, word_arr_1 = [], []
                for i in range(0,len(word),2):
                    word_arr.append(word[i:i+2])
                    word_arr_1.append(word_1[i:i+2])
                for i in range(4):
                    word_arr[i] = xor(int(word_arr[i],16),int(word_arr_1[i],16)).hex()
                word = ''
                for elm in word_arr:
                    word += elm
                words.append(word)
                cnt += 1
            if cnt % 4 == 0:
                round_key = words[len(words)-4] + words[len(words)-3] + words[len(words)-2] + words[len(words)-1]
                # print(f'round_key {lilu}:',round_key)
                lilu += 1
                round_keys.append(round_key)
                cnt = 0
        return round_keys
    elif length == 32:
        round_keys = []
        w0 = key[:4].hex()
        w1 = key[4:8].hex()
        w2 = key[8:12].hex()
        w3 = key[12:16].hex()
        w4 = key[16:20].hex()
        w5 = key[20:24].hex()
        w6 = key[24:28].hex()
        w7 = key[28:32].hex()
        words = [w0, w1, w2, w3, w4, w5, w6, w7]
        round_keys.append(w0 + w1 + w2 + w3)
        round_keys.append(w4 + w5 + w6 + w7)
        # print('round_key 1:', round_keys[len(round_keys)-1])
        index = 0
        cnt = 0
        lilu = 2
        for j in range(52):
            if len(words) % 8 == 0:
                round_constant = round_constants[index]
                word = words[len(words)-1]
                word_1 = words[len(words)-8]
                _ = word[2:] + word[:2]
                word = _
                _ = ''
                word_arr = []
                for i in range(0, len(word), 2):
                    byte = word[i:i+2]
                    byte = sbox_search(byte)
                    _ += byte
                    word_arr.append(byte)
                word = _
                word = _
                for i in range(4):
                    word_arr[i] = xor(round_constant[i],int(word_arr[i],16)).hex()
                word_arr_1 = []
                for i in range(0,len(word_1),2):
                    word_arr_1.append(word_1[i:i+2])
                for i in range(4):
                    word_arr[i] = xor(int(word_arr[i],16),int(word_arr_1[i],16)).hex()
                word = ''
                for elm in word_arr:
                    word += elm
                words.append(word)
                cnt += 1
                index += 1
            elif len(words) % 8 == 4:
                word = words[len(words)-1]
                word_1 = words[len(words)-8]
                word_arr = []
                for i in range(0, len(word), 2):
                    byte = word[i:i+2]
                    byte = sbox_search(byte)
                    word_arr.append(byte)
                word_arr_1 = []
                for i in range(0, len(word_1), 2):
                    word_arr_1.append(word_1[i:i+2])
                for i in range(4):
                    word_arr[i] = xor(int(word_arr[i],16),int(word_arr_1[i],16)).hex()
                word = ''
                for elm in word_arr:
                    word += elm
                words.append(word)
                cnt += 1
            else:
                word = words[len(words)-1]
                word_1 = words[len(words)-8]
                word_arr, word_arr_1 = [], []
                for i in range(0, len(word), 2):
                    word_arr.append(word[i:i+2])
                    word_arr_1.append(word_1[i:i+2])
                for i in range(4):
                    word_arr[i] = xor(int(word_arr[i],16),int(word_arr_1[i],16)).hex()
                word = ''
                for elm in word_arr:
                    word += elm
                words.append(word)
                cnt += 1
            if cnt % 4 == 0:
                round_key = words[len(words)-4] + words[len(words)-3] + words[len(words)-2] + words[len(words)-1]
                # print(f'round_key {lilu}:', round_key)
                lilu += 1
                round_keys.append(round_key)
                cnt = 0
        return round_keys


def initial_round(message,round_key):
    round_key_arr = []
    for i in range(0,len(round_key),2):
        round_key_arr.append(round_key[i:i+2])
    round_key = [
        [round_key_arr[0],round_key_arr[4],round_key_arr[8],round_key_arr[12]],
        [round_key_arr[1],round_key_arr[5],round_key_arr[9],round_key_arr[13]],
        [round_key_arr[2],round_key_arr[6],round_key_arr[10],round_key_arr[14]],
        [round_key_arr[3],round_key_arr[7],round_key_arr[11],round_key_arr[15]]
    ]
    state = [
        [message[0],message[4],message[8],message[12]],
        [message[1],message[5],message[9],message[13]],
        [message[2],message[6],message[10],message[14]],
        [message[3],message[7],message[11],message[15]]
    ]
    for i in range(len(state)):
        for j in range(len(state)):
            state[j][i] = int(xor(state[j][i], int(round_key[j][i],16)).hex(),16)
    return state

def main_rounds(state, round_keys):
    for _ in range(len(round_keys) - 2):
        round_key = round_keys[_ + 1]
        round_key_arr = []
        for i in range(0,len(round_key),2):
            round_key_arr.append(round_key[i:i+2])
        round_key = [
            [round_key_arr[0],round_key_arr[4],round_key_arr[8],round_key_arr[12]],
            [round_key_arr[1],round_key_arr[5],round_key_arr[9],round_key_arr[13]],
            [round_key_arr[2],round_key_arr[6],round_key_arr[10],round_key_arr[14]],
            [round_key_arr[3],round_key_arr[7],round_key_arr[11],round_key_arr[15]]
        ]
        for i in range(len(state)):
            for j in range(len(state)):
                byte = str(hex(state[i][j]))
                if len(byte) == 3:
                    byte = '0' + byte[2:]
                else:
                    byte = byte[2:]
                state[i][j] = int(sbox_search(byte),16)
        saved = state[1][0]
        state[1][0],state[1][1],state[1][2] = state[1][1],state[1][2],state[1][3]
        state[1][3] = saved
        saved,saved_1 = state[2][0],state[2][1]
        state[2][0],state[2][1] = state[2][2],state[2][3]
        state[2][2],state[2][3] = saved,saved_1
        saved = state[3][3]
        state[3][1],state[3][2],state[3][3] = state[3][0],state[3][1],state[3][2]
        state[3][0] = saved
        state = mix_columns(state)
        for i in range(len(state)):
            for j in range(len(state)):
                state[j][i] = int(xor(state[j][i], int(round_key[j][i],16)).hex(),16)

    return state
        
def final_round(round_key, state):
    round_key_arr = []
    for i in range(0,len(round_key),2):
        round_key_arr.append(round_key[i:i+2])
    round_key = [
        [round_key_arr[0],round_key_arr[4],round_key_arr[8],round_key_arr[12]],
        [round_key_arr[1],round_key_arr[5],round_key_arr[9],round_key_arr[13]],
        [round_key_arr[2],round_key_arr[6],round_key_arr[10],round_key_arr[14]],
        [round_key_arr[3],round_key_arr[7],round_key_arr[11],round_key_arr[15]]
    ]
    for i in range(len(state)):
        for j in range(len(state)):
            byte = str(hex(state[i][j]))
            if len(byte) == 3:
                byte = '0' + byte[2:]
            else:
                byte = byte[2:]
            state[i][j] = int(sbox_search(byte),16)
    saved = state[1][0]
    state[1][0],state[1][1],state[1][2] = state[1][1],state[1][2],state[1][3]
    state[1][3] = saved
    saved,saved_1 = state[2][0],state[2][1]
    state[2][0],state[2][1] = state[2][2],state[2][3]
    state[2][2],state[2][3] = saved,saved_1
    saved = state[3][3]
    state[3][1],state[3][2],state[3][3] = state[3][0],state[3][1],state[3][2]
    state[3][0] = saved

    for i in range(len(state)):
            for j in range(len(state)):
                state[j][i] = int(xor(state[j][i], int(round_key[j][i],16)).hex(),16)
    return state

def AES_Encrypt(message, key):
    round_keys = generate_round_keys(key,len(key))
    state = initial_round(message,round_keys[0])
    state = main_rounds(state,round_keys)
    ciphertext = final_round(round_keys[len(round_keys)-1],state)
    ct = b''
    for i in range(len(ciphertext)):
        for j in range(len(ciphertext)):
            byte = str(hex(ciphertext[j][i]))
            if len(byte) == 3:
                byte = '0' + byte[2:]
            else:
                byte = byte[2:]
            ct += bytes.fromhex(byte)
    return ct

message = b'My name is Danny'
key = os.urandom(16)
ct = AES_Encrypt(message,key)
print('message =', message)
print('expected_ct =',ct)
print('key =',key)