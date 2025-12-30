#ifndef ARCHIVE_H
#define ARCHIVE_H

#include <openssl/evp.h>
#include <stdint.h>

// Create a single encrypted container (.rse) from a folder
// Returns 1 on success, 0 on failure
int archive_encrypt_folder(const char* root_folder_utf8, const char* out_file_utf8, EVP_PKEY* pub_key);

// Decrypt a container (.rse) and restore folder tree
// Returns 1 on success, 0 on failure
int archive_decrypt_to_folder(const char* container_file_utf8, const char* restore_root_utf8, EVP_PKEY* priv_key);

#endif

