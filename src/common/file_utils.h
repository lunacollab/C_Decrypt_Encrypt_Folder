#ifndef FILE_UTILS_H
#define FILE_UTILS_H

#include <windows.h>

typedef void (*FileCallback)(const char* file_path, void* user_data);

void traverse_directory(const char* path, FileCallback callback, void* user_data);

int count_files_recursively(const char* path);

void get_relative_output_path(const char* full_path, const char* root_path, const char* out_dir, char* dest_path, size_t dest_size);

int create_directory_recursive_dec(const char* path);

#endif
