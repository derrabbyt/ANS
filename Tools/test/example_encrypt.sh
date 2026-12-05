#!/bin/sh

echo "Plaintext message:"
echo -n "    "
echo "This is a test message."
echo "Encrypted message:"
echo -n "    "
echo "This is a test message." | openssl enc -e -rc4 -md md5 -nosalt -k asdfasdf | python2 -c 'import sys; print("".join([bin(ord(x))[2:].zfill(8) for x in sys.stdin.readline().rstrip()]))'
