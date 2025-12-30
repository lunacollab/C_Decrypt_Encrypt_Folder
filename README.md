# C_RSA_EAS

Hybrid RSA+AES folder encryption for Windows, producing a single `.rse` container and restoring the original folder structure on decryption. Unicode (Vietnamese) paths are supported.

## Features
- Encrypt a folder into one `.rse` container
- Restore the exact folder structure on decrypt
- RSA-2048 for wrapping AES session key (OAEP)
- AES-256-CBC for file data
- Unicode path support (Windows wide-char I/O)
- No junk temp files left behind
- GUI decrypt supports selecting `.rse` + `private.key`

## Requirements
- Windows 10/11
- CMake + a C compiler (MSVC/Clang)
- OpenSSL via vcpkg

## Quick Start
1. Install dependencies with vcpkg and configure build:
   ```bash
   make
   ```
2. Run Encryptor:
   ```bash
   make run-encryptor
   ```
   - Select the folder to encrypt
   - Uses RSA public key at `src/key/public.pem`
   - Produces `<folder>.rse`
3. Run Decryptor:
   ```bash
   make run-decryptor
   ```
   - Select `.rse` container
   - Select RSA private key at `src/key/private.key`
   - Restores the original folder structure

## How It Works
- A random AES-256 key and IV are generated per encryption session
- The AES key is wrapped with RSA-2048 using OAEP padding
- Files are streamed into the `.rse` container; decryption reconstructs paths
- Wide-character APIs ensure Unicode path compatibility on Windows

## Key Files
- Public key: `src/key/public.pem`
- Private key: `src/key/private.key`
Use a valid RSA-2048 keypair. Keys are not bundled; you control them.

## Code References
- Core archive logic: [archive.c](file:///d:/C_RSA_EAS/src/common/archive.c)
- Crypto helpers: [crypto.c](file:///d:/C_RSA_EAS/src/common/crypto.c)
- File utilities: [file_utils.c](file:///d:/C_RSA_EAS/src/common/file_utils.c)
- Build helpers: [Makefile](file:///d:/C_RSA_EAS/Makefile)

## License
MIT License. See [LICENSE](file:///d:/C_RSA_EAS/LICENSE).

## Disclaimer
This project is provided strictly for educational and research purposes.
- Do not use it for illegal, harmful, or unethical activities.
- You are solely responsible for complying with all applicable laws and policies.
- The authors and contributors provide the software “AS IS” without warranties and accept no liability for misuse or damages.

