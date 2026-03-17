CXX = g++
CXXFLAGS = -Wall -Wextra -O3 -std=c++11

all: crypto

crypto: sha256.cpp
	$(CXX) $(CXXFLAGS) -o crypto sha256.cpp

clean:
	rm -f crypto *.enc *.dec

test: crypto
	./crypto
	@echo ""
	@echo "Verifying SHA-256 with sha256sum:"
	@echo -n "" | sha256sum
	@echo -n "abc" | sha256sum
	@echo -n "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" | sha256sum

# Test file hashing: hash this source file and compare with sha256sum
test-file: crypto
	./crypto --hash sha256.cpp
	sha256sum sha256.cpp

# Test encrypt/decrypt workflow
test-encrypt: crypto
	@echo "Testing encrypt/decrypt workflow..."
	@echo "Hello, this is a secret message!" > test_plaintext.txt
	cp test_plaintext.txt test_plaintext.txt.orig
	./crypto --encrypt test_plaintext.txt --key mypassword123
	./crypto --decrypt test_plaintext.txt.enc --key mypassword123
	@echo "Original vs Decrypted:"
	@diff test_plaintext.txt.orig test_plaintext.txt && echo "SUCCESS: Files match!"
	@rm -f test_plaintext.txt test_plaintext.txt.orig test_plaintext.txt.enc

# Run benchmarks and compare with OpenSSL
benchmark: crypto
	@echo "Running our implementation benchmarks..."
	./crypto --benchmark
	@echo ""
	@echo "============================================"
	@echo "OpenSSL benchmarks for comparison:"
	@echo "============================================"
	@openssl speed sha256 aes-128-cbc hmac 2>/dev/null || echo "OpenSSL not available for comparison"

.PHONY: all clean test test-file test-encrypt benchmark
