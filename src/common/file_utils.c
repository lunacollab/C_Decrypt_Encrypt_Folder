#include "file_utils.h"
#include <stdio.h>
#include <string.h>

static int utf8_to_wide(const char* src, wchar_t* dst, size_t dst_len) {
    int n = MultiByteToWideChar(CP_UTF8, 0, src, -1, dst, (int)dst_len);
    return n > 0;
}

static int wide_to_utf8(const wchar_t* src, char* dst, size_t dst_len) {
    int n = WideCharToMultiByte(CP_UTF8, 0, src, -1, dst, (int)dst_len, NULL, NULL);
    return n > 0;
}

void traverse_directory(const char* path, FileCallback callback, void* user_data) {
    wchar_t wpath[MAX_PATH];
    wchar_t wsearch[MAX_PATH];
    if (!utf8_to_wide(path, wpath, MAX_PATH)) return;
    _snwprintf(wsearch, MAX_PATH, L"%s\\*", wpath);

    WIN32_FIND_DATAW find_data;
    HANDLE hFind = FindFirstFileW(wsearch, &find_data);

    if (hFind == INVALID_HANDLE_VALUE) return;

    do {
        if (wcscmp(find_data.cFileName, L".") == 0 || wcscmp(find_data.cFileName, L"..") == 0)
            continue;

        wchar_t wfull[MAX_PATH];
        _snwprintf(wfull, MAX_PATH, L"%s\\%s", wpath, find_data.cFileName);

        if (find_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            char utf8_sub[MAX_PATH];
            wide_to_utf8(wfull, utf8_sub, MAX_PATH);
            traverse_directory(utf8_sub, callback, user_data);
        } else {
            char utf8_path[MAX_PATH];
            wide_to_utf8(wfull, utf8_path, MAX_PATH);
            callback(utf8_path, user_data);
        }
    } while (FindNextFileW(hFind, &find_data) != 0);

    FindClose(hFind);
}

int count_files_recursively(const char* path) {
    int count = 0;
    wchar_t wpath[MAX_PATH];
    wchar_t wsearch[MAX_PATH];
    if (!utf8_to_wide(path, wpath, MAX_PATH)) return 0;
    _snwprintf(wsearch, MAX_PATH, L"%s\\*", wpath);

    WIN32_FIND_DATAW find_data;
    HANDLE hFind = FindFirstFileW(wsearch, &find_data);

    if (hFind == INVALID_HANDLE_VALUE) return 0;

    do {
        if (wcscmp(find_data.cFileName, L".") == 0 || wcscmp(find_data.cFileName, L"..") == 0)
            continue;

        if (find_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            wchar_t wsub[MAX_PATH];
            _snwprintf(wsub, MAX_PATH, L"%s\\%s", wpath, find_data.cFileName);
            char utf8_sub[MAX_PATH];
            wide_to_utf8(wsub, utf8_sub, MAX_PATH);
            count += count_files_recursively(utf8_sub);
        } else {
            count++;
        }
    } while (FindNextFileW(hFind, &find_data) != 0);

    FindClose(hFind);
    return count;
}

void get_relative_output_path(const char* full_path, const char* root_path, const char* out_dir, char* dest_path, size_t dest_size) {
    // Determine relative path
    // full_path: C:\A\B\file.txt
    // root_path: C:\A
    // relative:  \B\file.txt
    
    size_t root_len = strlen(root_path);
    const char* relative = full_path + root_len;
    
    snprintf(dest_path, dest_size, "%s%s", out_dir, relative);
}

int create_directory_recursive_dec(const char* path) {
    wchar_t wpath[MAX_PATH];
    if (!utf8_to_wide(path, wpath, MAX_PATH)) return 0;
    DWORD attr = GetFileAttributesW(wpath);
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) return 1;

    wchar_t partial[MAX_PATH];
    wcsncpy(partial, wpath, MAX_PATH);
    size_t len = wcslen(partial);
    for (size_t i = 0; i < len; ++i) {
        if (partial[i] == L'/' ) partial[i] = L'\\';
    }

    // Create progressively
    for (wchar_t* p = partial; *p; ++p) {
        if (*p == L'\\') {
            wchar_t ch = *p;
            *p = L'\0';
            if (wcslen(partial) > 0) {
                CreateDirectoryW(partial, NULL);
            }
            *p = ch;
        }
    }
    CreateDirectoryW(partial, NULL);
    attr = GetFileAttributesW(wpath);
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY);
}
