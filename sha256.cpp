#include <iostream>
#include <vector>
#include <string>
#include <iomanip>
#include <cstdint>
#include <cstring>
#include <sstream>
#include <fstream>
#include <chrono>

// ============================================================================
// AES-128 Implementation (FIPS 197)
// ============================================================================

class AES128 {
public:
    AES128() {}

    void setKey(const uint8_t* key) {
        keyExpansion(key);
    }

    void setKey(const std::vector<uint8_t>& key) {
        setKey(key.data());
    }

    void encryptBlock(uint8_t* block) const {
        addRoundKey(block, 0);

        for (int round = 1; round < 10; ++round) {
            subBytes(block);
            shiftRows(block);
            mixColumns(block);
            addRoundKey(block, round);
        }

        subBytes(block);
        shiftRows(block);
        addRoundKey(block, 10);
    }

    void decryptBlock(uint8_t* block) const {
        addRoundKey(block, 10);

        for (int round = 9; round > 0; --round) {
            invShiftRows(block);
            invSubBytes(block);
            addRoundKey(block, round);
            invMixColumns(block);
        }

        invShiftRows(block);
        invSubBytes(block);
        addRoundKey(block, 0);
    }

private:
    uint8_t roundKeys[176]; // 11 round keys * 16 bytes each

    static const uint8_t SBOX[256];
    static const uint8_t INV_SBOX[256];
    static const uint8_t RCON[11];

    void keyExpansion(const uint8_t* key) {
        // First 16 bytes are the original key
        for (int i = 0; i < 16; ++i) {
            roundKeys[i] = key[i];
        }

        // Generate remaining round keys
        uint8_t temp[4];
        for (int i = 4; i < 44; ++i) {
            for (int j = 0; j < 4; ++j) {
                temp[j] = roundKeys[(i - 1) * 4 + j];
            }

            if (i % 4 == 0) {
                // RotWord
                uint8_t t = temp[0];
                temp[0] = temp[1];
                temp[1] = temp[2];
                temp[2] = temp[3];
                temp[3] = t;

                // SubWord
                for (int j = 0; j < 4; ++j) {
                    temp[j] = SBOX[temp[j]];
                }

                // XOR with Rcon
                temp[0] ^= RCON[i / 4];
            }

            for (int j = 0; j < 4; ++j) {
                roundKeys[i * 4 + j] = roundKeys[(i - 4) * 4 + j] ^ temp[j];
            }
        }
    }

    void addRoundKey(uint8_t* block, int round) const {
        const uint8_t* rk = roundKeys + round * 16;
        for (int i = 0; i < 16; ++i) {
            block[i] ^= rk[i];
        }
    }

    void subBytes(uint8_t* block) const {
        for (int i = 0; i < 16; ++i) {
            block[i] = SBOX[block[i]];
        }
    }

    void invSubBytes(uint8_t* block) const {
        for (int i = 0; i < 16; ++i) {
            block[i] = INV_SBOX[block[i]];
        }
    }

    void shiftRows(uint8_t* block) const {
        // State is stored column-major: [0,4,8,12] is row 0, [1,5,9,13] is row 1, etc.
        // Row 0: no shift
        // Row 1: shift left by 1
        uint8_t temp = block[1];
        block[1] = block[5];
        block[5] = block[9];
        block[9] = block[13];
        block[13] = temp;

        // Row 2: shift left by 2
        temp = block[2];
        block[2] = block[10];
        block[10] = temp;
        temp = block[6];
        block[6] = block[14];
        block[14] = temp;

        // Row 3: shift left by 3 (or right by 1)
        temp = block[15];
        block[15] = block[11];
        block[11] = block[7];
        block[7] = block[3];
        block[3] = temp;
    }

    void invShiftRows(uint8_t* block) const {
        // Row 1: shift right by 1
        uint8_t temp = block[13];
        block[13] = block[9];
        block[9] = block[5];
        block[5] = block[1];
        block[1] = temp;

        // Row 2: shift right by 2
        temp = block[2];
        block[2] = block[10];
        block[10] = temp;
        temp = block[6];
        block[6] = block[14];
        block[14] = temp;

        // Row 3: shift right by 3 (or left by 1)
        temp = block[3];
        block[3] = block[7];
        block[7] = block[11];
        block[11] = block[15];
        block[15] = temp;
    }

    static uint8_t gmul(uint8_t a, uint8_t b) {
        uint8_t result = 0;
        uint8_t hi_bit;
        for (int i = 0; i < 8; ++i) {
            if (b & 1) {
                result ^= a;
            }
            hi_bit = a & 0x80;
            a <<= 1;
            if (hi_bit) {
                a ^= 0x1b; // x^8 + x^4 + x^3 + x + 1
            }
            b >>= 1;
        }
        return result;
    }

    void mixColumns(uint8_t* block) const {
        for (int c = 0; c < 4; ++c) {
            int i = c * 4;
            uint8_t a0 = block[i], a1 = block[i + 1], a2 = block[i + 2], a3 = block[i + 3];
            block[i]     = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3;
            block[i + 1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3;
            block[i + 2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3);
            block[i + 3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2);
        }
    }

    void invMixColumns(uint8_t* block) const {
        for (int c = 0; c < 4; ++c) {
            int i = c * 4;
            uint8_t a0 = block[i], a1 = block[i + 1], a2 = block[i + 2], a3 = block[i + 3];
            block[i]     = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
            block[i + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
            block[i + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
            block[i + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
        }
    }
};

// ============================================================================
// AES-128 CBC Mode with PKCS7 Padding
// ============================================================================

class AES128_CBC {
public:
    AES128_CBC(const uint8_t* key, const uint8_t* iv) : aes() {
        aes.setKey(key);
        std::memcpy(this->iv, iv, 16);
    }

    AES128_CBC(const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv) : aes() {
        aes.setKey(key.data());
        std::memcpy(this->iv, iv.data(), 16);
    }

    std::vector<uint8_t> encrypt(const uint8_t* data, size_t len) {
        // PKCS7 padding: always add at least 1 byte, up to 16 bytes
        // Using bitwise AND: if len % 16 == 0, we need 16 bytes of padding
        uint8_t pad_len = static_cast<uint8_t>(16 - (len & 15));
        size_t total_len = len + pad_len;
        
        // Build result using vector::insert to avoid memcpy warnings
        std::vector<uint8_t> result;
        result.reserve(total_len);
        result.insert(result.end(), data, data + len);
        result.insert(result.end(), pad_len, pad_len);

        // CBC encryption
        uint8_t block[16];
        uint8_t prev[16];
        std::memcpy(prev, iv, 16);

        for (size_t offset = 0; offset < total_len; offset += 16) {
            // XOR with previous ciphertext (or IV for first block)
            for (int i = 0; i < 16; ++i) {
                block[i] = result[offset + i] ^ prev[i];
            }
            aes.encryptBlock(block);
            std::memcpy(result.data() + offset, block, 16);
            std::memcpy(prev, block, 16);
        }

        return result;
    }

    std::vector<uint8_t> encrypt(const std::vector<uint8_t>& data) {
        return encrypt(data.data(), data.size());
    }

    std::vector<uint8_t> decrypt(const uint8_t* data, size_t len) {
        if (len == 0 || len % 16 != 0) {
            return {}; // Invalid ciphertext length
        }

        std::vector<uint8_t> result(len);

        // CBC decryption
        uint8_t block[16];
        uint8_t prev[16];
        std::memcpy(prev, iv, 16);

        for (size_t offset = 0; offset < len; offset += 16) {
            std::memcpy(block, data + offset, 16);
            aes.decryptBlock(block);

            // XOR with previous ciphertext (or IV for first block)
            for (int i = 0; i < 16; ++i) {
                result[offset + i] = block[i] ^ prev[i];
            }
            std::memcpy(prev, data + offset, 16);
        }

        // Remove PKCS7 padding
        if (!result.empty()) {
            uint8_t pad_len = result.back();
            if (pad_len > 0 && pad_len <= 16) {
                // Verify padding
                bool valid_pad = true;
                for (size_t i = len - pad_len; i < len; ++i) {
                    if (result[i] != pad_len) {
                        valid_pad = false;
                        break;
                    }
                }
                if (valid_pad) {
                    result.resize(len - pad_len);
                }
            }
        }

        return result;
    }

    std::vector<uint8_t> decrypt(const std::vector<uint8_t>& data) {
        return decrypt(data.data(), data.size());
    }

private:
    AES128 aes;
    uint8_t iv[16];
};

const uint8_t AES128::SBOX[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

const uint8_t AES128::INV_SBOX[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
};

const uint8_t AES128::RCON[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

// ============================================================================
// SHA-256 Implementation (FIPS 180-4)
// ============================================================================

class SHA256 {
public:
    SHA256() {
        reset();
    }

    void update(const uint8_t* data, size_t length) {
        uint32_t i = 0;
        while (i < length) {
            buffer[buffer_len++] = data[i++];
            if (buffer_len == 64) {
                process_block(buffer);
                bit_count += 512;
                buffer_len = 0;
            }
        }
    }

    void update(const std::string& data) {
        update(reinterpret_cast<const uint8_t*>(data.c_str()), data.length());
    }

    void update(const std::vector<uint8_t>& data) {
        update(data.data(), data.size());
    }

    std::string finalize() {
        uint64_t total_bits = bit_count + (buffer_len * 8);
        
        // Padding: 0x80
        buffer[buffer_len++] = 0x80;
        
        if (buffer_len > 56) {
            while (buffer_len < 64) buffer[buffer_len++] = 0x00;
            process_block(buffer);
            buffer_len = 0;
        }
        
        while (buffer_len < 56) buffer[buffer_len++] = 0x00;
        
        // Append bit count (64-bit big-endian)
        for (int i = 0; i < 8; ++i) {
            buffer[56 + i] = (total_bits >> (56 - i * 8)) & 0xFF;
        }
        
        process_block(buffer);
        
        std::stringstream ss;
        for (int i = 0; i < 8; ++i) {
            ss << std::hex << std::setw(8) << std::setfill('0') << state[i];
        }
        
        reset();
        return ss.str();
    }

private:
    uint32_t state[8];
    uint8_t buffer[64];
    uint32_t buffer_len;
    uint64_t bit_count;

    static const uint32_t K[64];

    void reset() {
        state[0] = 0x6a09e667;
        state[1] = 0xbb67ae85;
        state[2] = 0x3c6ef372;
        state[3] = 0xa54ff53a;
        state[4] = 0x510e527f;
        state[5] = 0x9b05688c;
        state[6] = 0x1f83d9ab;
        state[7] = 0x5be0cd19;
        buffer_len = 0;
        bit_count = 0;
        std::memset(buffer, 0, 64);
    }

    static uint32_t rotr(uint32_t x, uint32_t n) {
        return (x >> n) | (x << (32 - n));
    }

    void process_block(const uint8_t* block) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
                   (static_cast<uint32_t>(block[i * 4 + 3]));
        }

        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = h + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }
};

const uint32_t SHA256::K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

// ============================================================================
// HMAC-SHA256 Implementation (RFC 2104)
// ============================================================================

class HMAC_SHA256 {
public:
    HMAC_SHA256(const uint8_t* key, size_t key_len) {
        // Prepare key: if longer than block size, hash it
        uint8_t k[64];
        std::memset(k, 0, 64);
        
        if (key_len > 64) {
            SHA256 sha;
            sha.update(key, key_len);
            std::string hash = sha.finalize();
            hexToBytes(hash, k, 32);
        } else {
            std::memcpy(k, key, key_len);
        }
        
        // Create ipad and opad
        for (int i = 0; i < 64; ++i) {
            ipad[i] = k[i] ^ 0x36;
            opad[i] = k[i] ^ 0x5c;
        }
    }

    HMAC_SHA256(const std::string& key) 
        : HMAC_SHA256(reinterpret_cast<const uint8_t*>(key.c_str()), key.length()) {}

    std::string compute(const uint8_t* data, size_t len) {
        // H(K XOR opad, H(K XOR ipad, text))
        SHA256 inner;
        inner.update(ipad, 64);
        inner.update(data, len);
        std::string inner_hash = inner.finalize();
        
        uint8_t inner_bytes[32];
        hexToBytes(inner_hash, inner_bytes, 32);
        
        SHA256 outer;
        outer.update(opad, 64);
        outer.update(inner_bytes, 32);
        return outer.finalize();
    }

    std::string compute(const std::string& data) {
        return compute(reinterpret_cast<const uint8_t*>(data.c_str()), data.length());
    }

    std::string compute(const std::vector<uint8_t>& data) {
        return compute(data.data(), data.size());
    }

    bool verify(const uint8_t* data, size_t len, const std::string& expected_mac) {
        std::string computed = compute(data, len);
        return constantTimeCompare(computed, expected_mac);
    }

    bool verify(const std::vector<uint8_t>& data, const std::string& expected_mac) {
        return verify(data.data(), data.size(), expected_mac);
    }

    bool verify(const std::string& data, const std::string& expected_mac) {
        return verify(reinterpret_cast<const uint8_t*>(data.c_str()), data.length(), expected_mac);
    }

private:
    uint8_t ipad[64];  // inner padding
    uint8_t opad[64];  // outer padding

    static uint8_t hexNibble(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return 0;
    }

    static void hexToBytes(const std::string& hex, uint8_t* bytes, size_t len) {
        for (size_t i = 0; i < len; ++i) {
            bytes[i] = (hexNibble(hex[i * 2]) << 4) | hexNibble(hex[i * 2 + 1]);
        }
    }

    static bool constantTimeCompare(const std::string& a, const std::string& b) {
        if (a.length() != b.length()) return false;
        uint8_t result = 0;
        for (size_t i = 0; i < a.length(); ++i) {
            result |= static_cast<uint8_t>(a[i]) ^ static_cast<uint8_t>(b[i]);
        }
        return result == 0;
    }
};

// ============================================================================
// Encrypt-then-MAC: AES-CBC + HMAC-SHA256
// ============================================================================

struct EncryptedData {
    std::vector<uint8_t> ciphertext;
    std::string mac;  // HMAC of ciphertext
    
    std::string serialize() const {
        // Format: [4 bytes ciphertext length][ciphertext][32 bytes MAC hex]
        std::string result;
        uint32_t len = static_cast<uint32_t>(ciphertext.size());
        result.push_back(static_cast<char>((len >> 24) & 0xFF));
        result.push_back(static_cast<char>((len >> 16) & 0xFF));
        result.push_back(static_cast<char>((len >> 8) & 0xFF));
        result.push_back(static_cast<char>(len & 0xFF));
        result.append(reinterpret_cast<const char*>(ciphertext.data()), ciphertext.size());
        result.append(mac);
        return result;
    }
    
    static EncryptedData deserialize(const std::string& data) {
        EncryptedData result;
        if (data.size() < 68) return result;  // 4 bytes len + 64 bytes MAC hex
        
        uint32_t len = 
            (static_cast<uint8_t>(data[0]) << 24) |
            (static_cast<uint8_t>(data[1]) << 16) |
            (static_cast<uint8_t>(data[2]) << 8) |
            static_cast<uint8_t>(data[3]);
        
        if (data.size() < 4 + len + 64) return result;
        
        result.ciphertext.resize(len);
        std::memcpy(result.ciphertext.data(), data.data() + 4, len);
        result.mac = data.substr(4 + len, 64);
        return result;
    }
};

class AuthenticatedEncryption {
public:
    // Use separate keys for encryption and MAC (derived from master key)
    AuthenticatedEncryption(const uint8_t* master_key, size_t key_len) {
        deriveKeys(master_key, key_len);
    }

    AuthenticatedEncryption(const std::string& master_key)
        : AuthenticatedEncryption(reinterpret_cast<const uint8_t*>(master_key.c_str()), 
                                   master_key.length()) {}

    // Encrypt and sign
    EncryptedData encryptAndSign(const uint8_t* data, size_t len, const uint8_t* iv = nullptr) {
        EncryptedData result;
        
        // Generate or use provided IV
        uint8_t use_iv[16];
        if (iv) {
            std::memcpy(use_iv, iv, 16);
        } else {
            // Simple IV generation (for demo - use proper RNG in production)
            for (int i = 0; i < 16; ++i) {
                use_iv[i] = static_cast<uint8_t>(i);
            }
        }
        
        // Encrypt with AES-CBC
        AES128_CBC cbc(enc_key, use_iv);
        result.ciphertext = cbc.encrypt(data, len);
        
        // Prepend IV to ciphertext for storage
        std::vector<uint8_t> iv_and_ct;
        iv_and_ct.insert(iv_and_ct.end(), use_iv, use_iv + 16);
        iv_and_ct.insert(iv_and_ct.end(), result.ciphertext.begin(), result.ciphertext.end());
        result.ciphertext = iv_and_ct;
        
        // Sign ciphertext with HMAC
        HMAC_SHA256 hmac(mac_key, 32);
        result.mac = hmac.compute(result.ciphertext);
        
        return result;
    }

    EncryptedData encryptAndSign(const std::string& data, const uint8_t* iv = nullptr) {
        return encryptAndSign(reinterpret_cast<const uint8_t*>(data.c_str()), data.length(), iv);
    }

    // Verify and decrypt
    std::vector<uint8_t> verifyAndDecrypt(const EncryptedData& encrypted) {
        // Verify HMAC first
        HMAC_SHA256 hmac(mac_key, 32);
        if (!hmac.verify(encrypted.ciphertext, encrypted.mac)) {
            return {};  // Authentication failed
        }
        
        // Extract IV
        if (encrypted.ciphertext.size() < 16) return {};
        uint8_t iv[16];
        std::memcpy(iv, encrypted.ciphertext.data(), 16);
        
        // Extract actual ciphertext
        std::vector<uint8_t> ct(encrypted.ciphertext.begin() + 16, encrypted.ciphertext.end());
        
        // Decrypt
        AES128_CBC cbc(enc_key, iv);
        return cbc.decrypt(ct);
    }

private:
    uint8_t enc_key[16];  // AES-128 key
    uint8_t mac_key[32];  // HMAC key
    
    void deriveKeys(const uint8_t* master_key, size_t key_len) {
        // Simple key derivation using SHA-256
        // In production, use proper KDF like HKDF
        SHA256 sha;
        
        // Derive encryption key: SHA256(master_key || "enc")
        sha.update(master_key, key_len);
        sha.update(reinterpret_cast<const uint8_t*>("enc"), 3);
        std::string enc_derived = sha.finalize();
        hexStringToBytes(enc_derived.substr(0, 32), enc_key, 16);
        
        // Derive MAC key: SHA256(master_key || "mac")
        sha.update(master_key, key_len);
        sha.update(reinterpret_cast<const uint8_t*>("mac"), 3);
        std::string mac_derived = sha.finalize();
        hexStringToBytes(mac_derived.substr(0, 64), mac_key, 32);
    }
    
    static void hexStringToBytes(const std::string& hex, uint8_t* bytes, size_t len) {
        for (size_t i = 0; i < len; ++i) {
            bytes[i] = (hexNibble(hex[i * 2]) << 4) | hexNibble(hex[i * 2 + 1]);
        }
    }

    static uint8_t hexNibble(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return 0;
    }
};

int main(int argc, char* argv[]) {
    // Helper to print hex
    auto printHex = [](const char* label, const uint8_t* data, size_t len) {
        std::cout << label << ": ";
        for (size_t i = 0; i < len; ++i) {
            std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)data[i];
        }
        std::cout << std::dec << std::endl;
    };

    // Parse command line arguments
    std::string mode;
    std::string filepath;
    std::string key = "default_secret_key_12345";
    
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--hash" && i + 1 < argc) {
            mode = "hash";
            filepath = argv[++i];
        } else if (arg == "--encrypt" && i + 1 < argc) {
            mode = "encrypt";
            filepath = argv[++i];
        } else if (arg == "--decrypt" && i + 1 < argc) {
            mode = "decrypt";
            filepath = argv[++i];
        } else if (arg == "--key" && i + 1 < argc) {
            key = argv[++i];
        } else if (arg == "--benchmark") {
            mode = "benchmark";
        } else if (arg == "--help") {
            std::cout << "Usage: " << argv[0] << " [options]\n"
                      << "Options:\n"
                      << "  --hash <file>      Hash a file with SHA-256\n"
                      << "  --encrypt <file>   Encrypt a file with AES-CBC + HMAC\n"
                      << "  --decrypt <file>   Decrypt a file (verifies HMAC first)\n"
                      << "  --key <key>        Secret key for encryption/decryption\n"
                      << "  --benchmark        Run performance benchmarks\n"
                      << "  --help             Show this help\n"
                      << "\nWithout arguments, runs built-in tests.\n";
            return 0;
        } else if (filepath.empty() && mode.empty()) {
            // Legacy: treat as file to hash
            filepath = arg;
            mode = "hash";
        }
    }

    // File hashing mode (streaming)
    if (mode == "hash") {
        std::ifstream file(filepath, std::ios::binary);
        if (!file) {
            std::cerr << "Error: Cannot open file '" << filepath << "'" << std::endl;
            return 1;
        }
        SHA256 sha;
        char buffer[4096];
        while (file.read(buffer, sizeof(buffer))) {
            sha.update(reinterpret_cast<uint8_t*>(buffer), file.gcount());
        }
        if (file.gcount() > 0) {
            sha.update(reinterpret_cast<uint8_t*>(buffer), file.gcount());
        }
        std::cout << sha.finalize() << "  " << filepath << std::endl;
        return 0;
    }

    // File encryption mode
    if (mode == "encrypt") {
        std::ifstream file(filepath, std::ios::binary);
        if (!file) {
            std::cerr << "Error: Cannot open file '" << filepath << "'" << std::endl;
            return 1;
        }
        
        // Read entire file
        std::vector<uint8_t> data((std::istreambuf_iterator<char>(file)), 
                                   std::istreambuf_iterator<char>());
        
        // Encrypt and sign
        AuthenticatedEncryption ae(key);
        EncryptedData encrypted = ae.encryptAndSign(data.data(), data.size());
        
        // Write encrypted file
        std::string outpath = filepath + ".enc";
        std::ofstream outfile(outpath, std::ios::binary);
        std::string serialized = encrypted.serialize();
        outfile.write(serialized.data(), serialized.size());
        
        std::cout << "Encrypted " << data.size() << " bytes -> " << outpath << std::endl;
        std::cout << "MAC: " << encrypted.mac << std::endl;
        return 0;
    }

    // File decryption mode
    if (mode == "decrypt") {
        std::ifstream file(filepath, std::ios::binary);
        if (!file) {
            std::cerr << "Error: Cannot open file '" << filepath << "'" << std::endl;
            return 1;
        }
        
        // Read entire file
        std::string data((std::istreambuf_iterator<char>(file)), 
                         std::istreambuf_iterator<char>());
        
        // Deserialize and decrypt
        EncryptedData encrypted = EncryptedData::deserialize(data);
        if (encrypted.ciphertext.empty()) {
            std::cerr << "Error: Invalid encrypted file format" << std::endl;
            return 1;
        }
        
        AuthenticatedEncryption ae(key);
        std::vector<uint8_t> decrypted = ae.verifyAndDecrypt(encrypted);
        
        if (decrypted.empty()) {
            std::cerr << "Error: HMAC verification failed or decryption error" << std::endl;
            return 1;
        }
        
        // Write decrypted file
        std::string outpath = filepath;
        if (outpath.size() > 4 && outpath.substr(outpath.size() - 4) == ".enc") {
            outpath = outpath.substr(0, outpath.size() - 4);
        } else {
            outpath += ".dec";
        }
        
        std::ofstream outfile(outpath, std::ios::binary);
        outfile.write(reinterpret_cast<const char*>(decrypted.data()), decrypted.size());
        
        std::cout << "Decrypted " << decrypted.size() << " bytes -> " << outpath << std::endl;
        std::cout << "HMAC verification: PASS" << std::endl;
        return 0;
    }

    // Benchmark mode
    if (mode == "benchmark") {
        std::cout << "=== Performance Benchmarks ===" << std::endl << std::endl;
        
        const size_t TEST_SIZE = 100 * 1024 * 1024;  // 100 MB
        const int NUM_ITERATIONS = 3;
        
        // Generate test data
        std::cout << "Generating " << TEST_SIZE / (1024 * 1024) << " MB test data..." << std::endl;
        std::vector<uint8_t> test_data(TEST_SIZE);
        for (size_t i = 0; i < TEST_SIZE; ++i) {
            test_data[i] = static_cast<uint8_t>(i & 0xFF);
        }
        
        // SHA-256 benchmark
        std::cout << std::endl << "--- SHA-256 Benchmark ---" << std::endl;
        double total_sha_time = 0;
        for (int i = 0; i < NUM_ITERATIONS; ++i) {
            auto start = std::chrono::high_resolution_clock::now();
            SHA256 sha;
            sha.update(test_data);
            sha.finalize();
            auto end = std::chrono::high_resolution_clock::now();
            double seconds = std::chrono::duration<double>(end - start).count();
            total_sha_time += seconds;
            double mbps = (TEST_SIZE / (1024.0 * 1024.0)) / seconds;
            std::cout << "  Run " << (i + 1) << ": " << std::fixed << std::setprecision(2) 
                      << mbps << " MB/s" << std::endl;
        }
        double avg_sha_mbps = (TEST_SIZE / (1024.0 * 1024.0)) / (total_sha_time / NUM_ITERATIONS);
        std::cout << "  Average: " << std::fixed << std::setprecision(2) << avg_sha_mbps << " MB/s" << std::endl;
        
        // AES-CBC encryption benchmark
        std::cout << std::endl << "--- AES-CBC Encryption Benchmark ---" << std::endl;
        uint8_t bench_key[16] = {0};
        uint8_t bench_iv[16] = {0};
        AES128_CBC bench_cbc(bench_key, bench_iv);
        
        double total_enc_time = 0;
        for (int i = 0; i < NUM_ITERATIONS; ++i) {
            auto start = std::chrono::high_resolution_clock::now();
            std::vector<uint8_t> encrypted = bench_cbc.encrypt(test_data);
            auto end = std::chrono::high_resolution_clock::now();
            double seconds = std::chrono::duration<double>(end - start).count();
            total_enc_time += seconds;
            double mbps = (TEST_SIZE / (1024.0 * 1024.0)) / seconds;
            std::cout << "  Run " << (i + 1) << ": " << std::fixed << std::setprecision(2) 
                      << mbps << " MB/s" << std::endl;
        }
        double avg_enc_mbps = (TEST_SIZE / (1024.0 * 1024.0)) / (total_enc_time / NUM_ITERATIONS);
        std::cout << "  Average: " << std::fixed << std::setprecision(2) << avg_enc_mbps << " MB/s" << std::endl;
        
        // AES-CBC decryption benchmark
        std::cout << std::endl << "--- AES-CBC Decryption Benchmark ---" << std::endl;
        std::vector<uint8_t> encrypted_data = bench_cbc.encrypt(test_data);
        
        double total_dec_time = 0;
        for (int i = 0; i < NUM_ITERATIONS; ++i) {
            auto start = std::chrono::high_resolution_clock::now();
            std::vector<uint8_t> decrypted = bench_cbc.decrypt(encrypted_data);
            auto end = std::chrono::high_resolution_clock::now();
            double seconds = std::chrono::duration<double>(end - start).count();
            total_dec_time += seconds;
            double mbps = (TEST_SIZE / (1024.0 * 1024.0)) / seconds;
            std::cout << "  Run " << (i + 1) << ": " << std::fixed << std::setprecision(2) 
                      << mbps << " MB/s" << std::endl;
        }
        double avg_dec_mbps = (TEST_SIZE / (1024.0 * 1024.0)) / (total_dec_time / NUM_ITERATIONS);
        std::cout << "  Average: " << std::fixed << std::setprecision(2) << avg_dec_mbps << " MB/s" << std::endl;
        
        // HMAC-SHA256 benchmark
        std::cout << std::endl << "--- HMAC-SHA256 Benchmark ---" << std::endl;
        HMAC_SHA256 bench_hmac(reinterpret_cast<const uint8_t*>("benchmark_key"), 13);
        
        double total_hmac_time = 0;
        for (int i = 0; i < NUM_ITERATIONS; ++i) {
            auto start = std::chrono::high_resolution_clock::now();
            bench_hmac.compute(test_data);
            auto end = std::chrono::high_resolution_clock::now();
            double seconds = std::chrono::duration<double>(end - start).count();
            total_hmac_time += seconds;
            double mbps = (TEST_SIZE / (1024.0 * 1024.0)) / seconds;
            std::cout << "  Run " << (i + 1) << ": " << std::fixed << std::setprecision(2) 
                      << mbps << " MB/s" << std::endl;
        }
        double avg_hmac_mbps = (TEST_SIZE / (1024.0 * 1024.0)) / (total_hmac_time / NUM_ITERATIONS);
        std::cout << "  Average: " << std::fixed << std::setprecision(2) << avg_hmac_mbps << " MB/s" << std::endl;
        
        // Summary
        std::cout << std::endl << "=== Summary ===" << std::endl;
        std::cout << "SHA-256:          " << std::fixed << std::setprecision(2) << avg_sha_mbps << " MB/s" << std::endl;
        std::cout << "AES-CBC Encrypt:  " << avg_enc_mbps << " MB/s" << std::endl;
        std::cout << "AES-CBC Decrypt:  " << avg_dec_mbps << " MB/s" << std::endl;
        std::cout << "HMAC-SHA256:      " << avg_hmac_mbps << " MB/s" << std::endl;
        std::cout << std::endl << "Compare with: openssl speed sha256 aes-128-cbc hmac" << std::endl;
        return 0;
    }

    // ========================================================================
    // SHA-256 Tests (FIPS 180-4 NIST vectors)
    // ========================================================================
    std::cout << "=== SHA-256 Tests ===" << std::endl;
    SHA256 sha;
    struct SHATestCase {
        std::string input;
        std::string label;
    };
    std::vector<SHATestCase> shaTests = {
        {"", "Empty string"},
        {"abc", "\"abc\""},
        {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "Long string"}
    };

    for (const auto& test : shaTests) {
        sha.update(test.input);
        std::cout << "SHA256(" << test.label << ") = " << sha.finalize() << std::endl;
    }

    std::cout << std::endl;

    // ========================================================================
    // AES-128 Tests (FIPS 197 Appendix B test vector)
    // ========================================================================
    std::cout << "=== AES-128 Tests (FIPS 197) ===" << std::endl;

    // FIPS 197 Appendix B test vector
    // Key:    2b7e151628aed2a6abf7158809cf4f3c
    // Plain:  3243f6a8885a308d313198a2e0370734
    // Cipher: 3925841d02dc09fbdc118597196a0b32
    uint8_t aes_key[16] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    };
    uint8_t plaintext[16] = {
        0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d,
        0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34
    };
    uint8_t expected_ciphertext[16] = {
        0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb,
        0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a, 0x0b, 0x32
    };

    AES128 aes;
    aes.setKey(aes_key);

    printHex("Key      ", aes_key, 16);
    printHex("Plaintext", plaintext, 16);

    // Encrypt
    uint8_t block[16];
    std::memcpy(block, plaintext, 16);
    aes.encryptBlock(block);
    printHex("Ciphertext", block, 16);
    printHex("Expected  ", expected_ciphertext, 16);

    bool encrypt_ok = (std::memcmp(block, expected_ciphertext, 16) == 0);
    std::cout << "Encryption: " << (encrypt_ok ? "PASS" : "FAIL") << std::endl;

    // Decrypt
    aes.decryptBlock(block);
    printHex("Decrypted", block, 16);
    printHex("Original ", plaintext, 16);

    bool decrypt_ok = (std::memcmp(block, plaintext, 16) == 0);
    std::cout << "Decryption: " << (decrypt_ok ? "PASS" : "FAIL") << std::endl;

    std::cout << std::endl;

    // ========================================================================
    // AES-128 CBC Mode Tests
    // ========================================================================
    std::cout << "=== AES-128 CBC Mode Tests ===" << std::endl;

    // Test CBC encryption/decryption with known test vector
    // Using NIST SP 800-38A test vector for AES-128-CBC
    // Key:       2b7e151628aed2a6abf7158809cf4f3c
    // IV:        000102030405060708090a0b0c0d0e0f
    // Plaintext:  6bc1bee22e409f96e93d7e117393172a (16 bytes - one block)
    // Ciphertext: 7649abac8119b246cee98e9b12e9197d
    
    uint8_t cbc_key[16] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    };
    uint8_t cbc_iv[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    uint8_t cbc_plaintext[16] = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a
    };
    uint8_t cbc_expected_ct[32] = {
        // First block ciphertext + padding block (PKCS7 with 16 bytes of 0x10)
        0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46,
        0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19, 0x7d,
        // Second block is encryption of the padding block
        // After XOR with first ciphertext, then encrypt
    };

    AES128_CBC cbc(cbc_key, cbc_iv);
    
    printHex("CBC Key      ", cbc_key, 16);
    printHex("CBC IV       ", cbc_iv, 16);
    printHex("CBC Plaintext", cbc_plaintext, 16);

    // Encrypt (will add PKCS7 padding)
    std::vector<uint8_t> cbc_ct = cbc.encrypt(cbc_plaintext, 16);
    printHex("CBC Ciphertext", cbc_ct.data(), cbc_ct.size());

    // Decrypt
    std::vector<uint8_t> cbc_pt = cbc.decrypt(cbc_ct);
    printHex("CBC Decrypted", cbc_pt.data(), cbc_pt.size());

    bool cbc_ok = (cbc_pt.size() == 16) && 
                  (std::memcmp(cbc_pt.data(), cbc_plaintext, 16) == 0);
    std::cout << "CBC Roundtrip: " << (cbc_ok ? "PASS" : "FAIL") << std::endl;

    // Verify first block matches NIST test vector
    bool cbc_encrypt_ok = (std::memcmp(cbc_ct.data(), cbc_expected_ct, 16) == 0);
    std::cout << "CBC Encryption (first block): " << (cbc_encrypt_ok ? "PASS" : "FAIL") << std::endl;

    std::cout << std::endl;

    // ========================================================================
    // Multi-block CBC test
    // ========================================================================
    std::cout << "=== Multi-block CBC Test ===" << std::endl;
    
    const char* test_msg = "This is a test message for AES-CBC encryption with multiple blocks!";
    size_t msg_len = std::strlen(test_msg);
    
    std::vector<uint8_t> msg_data(test_msg, test_msg + msg_len);
    printHex("Original message", msg_data.data(), msg_len);
    std::cout << "Original: " << test_msg << std::endl;
    
    std::vector<uint8_t> encrypted = cbc.encrypt(msg_data);
    printHex("Encrypted", encrypted.data(), encrypted.size());
    
    std::vector<uint8_t> decrypted = cbc.decrypt(encrypted);
    printHex("Decrypted", decrypted.data(), decrypted.size());
    
    bool multi_ok = (decrypted.size() == msg_len) && 
                    (std::memcmp(decrypted.data(), test_msg, msg_len) == 0);
    std::cout << "Multi-block CBC: " << (multi_ok ? "PASS" : "FAIL") << std::endl;
    std::cout << "Decrypted text: " << std::string(decrypted.begin(), decrypted.end()) << std::endl;

    std::cout << std::endl;

    // ========================================================================
    // HMAC-SHA256 Tests
    // ========================================================================
    std::cout << "=== HMAC-SHA256 Tests ===" << std::endl;

    // RFC 4231 test vector
    // Key:       0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b (20 bytes)
    // Data:      "Hi There"
    // Expected:  b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7
    uint8_t hmac_key[20] = {0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                            0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                            0x0b, 0x0b, 0x0b, 0x0b};
    std::string hmac_data = "Hi There";
    std::string expected_hmac = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";

    HMAC_SHA256 hmac(hmac_key, 20);
    std::string computed_hmac = hmac.compute(hmac_data);
    
    std::cout << "HMAC Key: ";
    printHex("", hmac_key, 20);
    std::cout << "HMAC Data: \"" << hmac_data << "\"" << std::endl;
    std::cout << "Computed:  " << computed_hmac << std::endl;
    std::cout << "Expected:  " << expected_hmac << std::endl;

    bool hmac_ok = (computed_hmac == expected_hmac);
    std::cout << "HMAC-SHA256: " << (hmac_ok ? "PASS" : "FAIL") << std::endl;

    // Verify function test
    bool verify_ok = hmac.verify(hmac_data, expected_hmac);
    std::cout << "HMAC Verify: " << (verify_ok ? "PASS" : "FAIL") << std::endl;

    // Wrong MAC should fail
    bool wrong_mac_fail = !hmac.verify(hmac_data, "0000000000000000000000000000000000000000000000000000000000000000");
    std::cout << "HMAC Wrong MAC reject: " << (wrong_mac_fail ? "PASS" : "FAIL") << std::endl;

    std::cout << std::endl;

    // ========================================================================
    // Authenticated Encryption (Encrypt-then-MAC) Tests
    // ========================================================================
    std::cout << "=== Authenticated Encryption Tests ===" << std::endl;

    std::string master_key = "my_secret_master_key_123!";
    std::string secret_message = "This is a secret message that needs confidentiality and integrity!";
    
    std::cout << "Master Key: \"" << master_key << "\"" << std::endl;
    std::cout << "Original: \"" << secret_message << "\"" << std::endl;

    // Encrypt and sign
    AuthenticatedEncryption ae(master_key);
    EncryptedData enc_data = ae.encryptAndSign(secret_message);
    
    std::cout << "Encrypted " << secret_message.length() << " bytes" << std::endl;
    std::cout << "Ciphertext size: " << enc_data.ciphertext.size() << " bytes" << std::endl;
    std::cout << "MAC: " << enc_data.mac << std::endl;

    // Verify and decrypt
    std::vector<uint8_t> decrypted_msg = ae.verifyAndDecrypt(enc_data);
    
    bool ae_decrypt_ok = (decrypted_msg.size() == secret_message.length()) &&
                         (std::memcmp(decrypted_msg.data(), secret_message.c_str(), secret_message.length()) == 0);
    std::cout << "Decrypt: " << (ae_decrypt_ok ? "PASS" : "FAIL") << std::endl;
    std::cout << "Decrypted: \"" << std::string(decrypted_msg.begin(), decrypted_msg.end()) << "\"" << std::endl;

    // Tamper with ciphertext - should fail verification
    EncryptedData tampered = enc_data;
    if (!tampered.ciphertext.empty()) {
        tampered.ciphertext[0] ^= 0x01;  // Flip a bit
    }
    std::vector<uint8_t> tampered_decrypt = ae.verifyAndDecrypt(tampered);
    bool tamper_detected = tampered_decrypt.empty();
    std::cout << "Tamper detection: " << (tamper_detected ? "PASS" : "FAIL") << std::endl;

    // Tamper with MAC - should fail verification
    EncryptedData wrong_mac_data = enc_data;
    wrong_mac_data.mac[0] = (wrong_mac_data.mac[0] == 'a') ? 'b' : 'a';
    std::vector<uint8_t> wrong_mac_decrypt = ae.verifyAndDecrypt(wrong_mac_data);
    bool wrong_mac_detected = wrong_mac_decrypt.empty();
    std::cout << "Wrong MAC detection: " << (wrong_mac_detected ? "PASS" : "FAIL") << std::endl;

    // Test serialization/deserialization
    std::string serialized = enc_data.serialize();
    EncryptedData deserialized = EncryptedData::deserialize(serialized);
    bool serialize_ok = (deserialized.ciphertext == enc_data.ciphertext) &&
                        (deserialized.mac == enc_data.mac);
    std::cout << "Serialize/Deserialize: " << (serialize_ok ? "PASS" : "FAIL") << std::endl;

    std::cout << std::endl;

    // ========================================================================
    // File Encrypt/Decrypt Round-trip Test
    // ========================================================================
    std::cout << "=== File Encrypt/Decrypt Round-trip Test ===" << std::endl;
    {
        std::string test_file = "temp_test_file.txt";
        std::string enc_file = test_file + ".enc";
        std::string dec_file = "temp_test_file_dec.txt";
        std::string test_content = "This is a test content for file round-trip encryption and decryption verification.";
        std::string test_key = "round-trip-test-key-123";

        // Create temp file
        {
            std::ofstream ofs(test_file, std::ios::binary);
            ofs << test_content;
        }

        // Encrypt
        {
            std::ifstream ifs(test_file, std::ios::binary);
            std::vector<uint8_t> data((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            AuthenticatedEncryption ae(test_key);
            EncryptedData encrypted = ae.encryptAndSign(data.data(), data.size());
            std::ofstream ofs(enc_file, std::ios::binary);
            std::string serialized = encrypted.serialize();
            ofs.write(serialized.data(), serialized.size());
        }

        // Decrypt
        {
            std::ifstream ifs(enc_file, std::ios::binary);
            std::string data((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            EncryptedData encrypted = EncryptedData::deserialize(data);
            AuthenticatedEncryption ae(test_key);
            std::vector<uint8_t> decrypted = ae.verifyAndDecrypt(encrypted);
            std::ofstream ofs(dec_file, std::ios::binary);
            ofs.write(reinterpret_cast<const char*>(decrypted.data()), decrypted.size());
        }

        // Verify
        std::string dec_content;
        {
            std::ifstream ifs(dec_file, std::ios::binary);
            dec_content.assign((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        }

        bool roundtrip_ok = (test_content == dec_content);
        std::cout << "File Round-trip: " << (roundtrip_ok ? "PASS" : "FAIL") << std::endl;

        // Cleanup
        std::remove(test_file.c_str());
        std::remove(enc_file.c_str());
        std::remove(dec_file.c_str());
    }

    std::cout << std::endl;
    std::cout << "=== All Tests Complete ===" << std::endl;

    return 0;
}
