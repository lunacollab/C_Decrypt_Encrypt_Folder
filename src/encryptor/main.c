#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <direct.h> // for _mkdir
#include <windows.h>
#include "../common/crypto.h"
#include "../common/file_utils.h"

// Fix OPENSSL_Uplink error on Windows
#ifdef _WIN32
#include <openssl/applink.c>
#endif

EVP_PKEY* g_pub_key = NULL;
char g_root_path[MAX_PATH];
char g_out_path[MAX_PATH];
int g_success_count = 0;
int g_fail_count = 0;

static int dir_exists(const char* path) {
    DWORD attrs = GetFileAttributesA(path);
    return (attrs != INVALID_FILE_ATTRIBUTES) && (attrs & FILE_ATTRIBUTE_DIRECTORY);
}

static void normalize_path(char* path) {
    size_t len = strlen(path);
    while (len > 0 && (path[len - 1] == ' ' || path[len - 1] == '\r' || path[len - 1] == '\n' || path[len - 1] == '\t')) {
        path[--len] = 0;
    }
    size_t start = 0;
    while (path[start] == ' ' || path[start] == '\t') start++;
    if (start > 0) {
        memmove(path, path + start, len - start + 1);
    }
    len = strlen(path);
    if (len >= 2 && path[0] == '\"' && path[len - 1] == '\"') {
        memmove(path, path + 1, len - 2);
        path[len - 2] = 0;
    }
}

void create_directory_recursive(const char* path) {
    wchar_t wtmp[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, path, -1, wtmp, MAX_PATH);
    size_t len = wcslen(wtmp);
    if (len > 0 && wtmp[len - 1] == L'\\') wtmp[len - 1] = 0;
    for (wchar_t* p = wtmp + 1; *p; p++) {
        if (*p == L'\\') {
            *p = 0;
            CreateDirectoryW(wtmp, NULL);
            *p = L'\\';
        }
    }
    CreateDirectoryW(wtmp, NULL);
}

void encrypt_callback(const char* file_path, void* user_data) {
    // Skip files already encrypted
    size_t srclen = strlen(file_path);
    if (srclen > 4 && strcmp(file_path + srclen - 4, ".enc") == 0) {
        return;
    }
    char dest_path[MAX_PATH];
    get_relative_output_path(file_path, g_root_path, g_out_path, dest_path, MAX_PATH);

    // Create directory if not exists
    char dir_path[MAX_PATH];
    strcpy(dir_path, dest_path);
    char* last_slash = strrchr(dir_path, '\\');
    if (last_slash) {
        *last_slash = '\0';
        create_directory_recursive(dir_path);
    }

    // Append .enc extension
    strcat(dest_path, ".enc");

    printf("Encrypting: %s -> %s\n", file_path, dest_path);
    
    if (encrypt_file(file_path, dest_path, g_pub_key)) {
        printf(" [OK]\n");
        g_success_count++;
    } else {
        printf(" [FAILED]\n");
        g_fail_count++;
    }
}

int main(int argc, char** argv) {
    init_openssl();

    printf("=== RSA-AES Folder Encryptor ===\n");
    
    // Load Public Key
    printf("Loading public.pem...\n");
    g_pub_key = load_public_key("public.pem");
    if (!g_pub_key) {
        printf("Error: Could not load public.pem. Make sure it is in the current directory.\n");
        return 1;
    }

    if (argc >= 2 && argv[1] && strlen(argv[1]) > 0) {
        snprintf(g_root_path, MAX_PATH, "%s", argv[1]);
        normalize_path(g_root_path);
        if (!dir_exists(g_root_path)) {
            printf("Provided path is invalid or not a directory.\n");
            printf("Enter folder path to encrypt: ");
            if (fgets(g_root_path, MAX_PATH, stdin)) {
                g_root_path[strcspn(g_root_path, "\n")] = 0;
                normalize_path(g_root_path);
            }
        } else {
            printf("Folder: %s\n", g_root_path);
        }
    } else {
        printf("Enter folder path to encrypt: ");
        if (fgets(g_root_path, MAX_PATH, stdin)) {
            g_root_path[strcspn(g_root_path, "\n")] = 0;
            normalize_path(g_root_path);
        }
        if (!dir_exists(g_root_path)) {
            printf("Invalid directory. Exiting.\n");
            EVP_PKEY_free(g_pub_key);
            cleanup_openssl();
            return 1;
        }
    }

    // New mode: archive entire folder into single container
    char out_container[MAX_PATH];
    snprintf(out_container, MAX_PATH, "%s.rse", g_root_path);
    printf("Output container: %s\n", out_container);
    printf("Starting folder encryption (container)...\n");
    int ok = archive_encrypt_folder(g_root_path, out_container, g_pub_key);
    if (!ok) {
        printf("Folder encryption FAILED\n");
        EVP_PKEY_free(g_pub_key);
        cleanup_openssl();
        system("pause");
        return 1;
    }
    printf("Folder encrypted to container: %s\n", out_container);
    // Optionally hide/lock original folder by renaming it
    char backup_name[MAX_PATH];
    snprintf(backup_name, MAX_PATH, "%s.locked", g_root_path);
    MoveFileExA(g_root_path, backup_name, MOVEFILE_REPLACE_EXISTING);
    SetFileAttributesA(backup_name, FILE_ATTRIBUTE_HIDDEN);
    printf("Original folder moved to: %s (hidden)\n", backup_name);
    printf("\nDone!\n");

    EVP_PKEY_free(g_pub_key);
    cleanup_openssl();
    
    system("pause");
    return 0;
}
