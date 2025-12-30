#ifndef UNICODE
#define UNICODE
#endif 

#include <windows.h>
#include <commctrl.h>
#include <shlobj.h>
#include <stdio.h>
#include "../common/crypto.h"
#include "../common/file_utils.h"

// Fix OPENSSL_Uplink error on Windows
#ifdef _WIN32
#include <openssl/applink.c>
#endif

// ID Constants
#define ID_BTN_SELECT 1
#define ID_BTN_DECRYPT 2
#define ID_EDIT_PATH 3
#define ID_PROGRESS 4
#define ID_STATUS 5
#define ID_BTN_KEY 6
#define ID_EDIT_KEY 7

// Custom Messages
#define WM_UPDATE_PROGRESS (WM_USER + 1)
#define WM_DECRYPTION_DONE (WM_USER + 2)

// Global Variables
HWND hEditPath, hBtnSelect, hBtnDecrypt, hProgress, hStatus, hBtnKey, hEditKey;
char g_selected_path[MAX_PATH] = {0};
EVP_PKEY* g_priv_key = NULL;
char g_key_path[MAX_PATH] = {0};

// Worker Thread Data
typedef struct {
    char root_path[MAX_PATH];
    HWND hwnd;
} ThreadData;

// File Selection Dialog (Modified to accept .rse)
void SelectInputFile(HWND hwnd) {
    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"Encrypted Container (*.rse)\0*.rse\0All Files (*.*)\0*.*\0";
    wchar_t wpath[MAX_PATH] = {0};
    ofn.lpstrFile = wpath;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    ofn.lpstrTitle = L"Select Encrypted File (.rse)";

    if (GetOpenFileNameW(&ofn)) {
        WideCharToMultiByte(CP_UTF8, 0, wpath, -1, g_selected_path, MAX_PATH, NULL, NULL);
        SetWindowTextA(hEditPath, g_selected_path);
        
        // Update status based on key selection
        if (strlen(g_key_path) == 0) {
            SetWindowTextA(hStatus, "Select a private key file to proceed.");
        }
    }
}

// Private Key File Selection
void SelectKey(HWND hwnd) {
    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"Key Files (*.pem;*.key)\0*.pem;*.key\0All Files (*.*)\0*.*\0";
    wchar_t wpath[MAX_PATH] = {0};
    ofn.lpstrFile = wpath;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    ofn.lpstrTitle = L"Select Private Key File";
    if (GetOpenFileNameW(&ofn)) {
        WideCharToMultiByte(CP_UTF8, 0, wpath, -1, g_key_path, MAX_PATH, NULL, NULL);
        SetWindowTextA(hEditKey, g_key_path);
        SetWindowTextA(hStatus, "Ready. Private key selected.");
        if (strlen(g_selected_path) > 0) {
            EnableWindow(hBtnDecrypt, TRUE);
        }
    }
}


// Context for decryption callback
typedef struct {
    HWND hwnd;
    int current;
    int total;
    char root_in[MAX_PATH];
    char root_out[MAX_PATH];
} DecryptContext;

void decrypt_cb(const char* path, void* udata) {
    DecryptContext* c = (DecryptContext*)udata;
    
    // Update UI
    c->current++;
    PostMessage(c->hwnd, WM_UPDATE_PROGRESS, c->current, c->total);

    // Process
    // Check extension
    size_t len = strlen(path);
    if (len > 4 && strcmp(path + len - 4, ".enc") == 0) {
        char dest_path[MAX_PATH];
        get_relative_output_path(path, c->root_in, c->root_out, dest_path, MAX_PATH);
        
        // Remove .enc
        dest_path[strlen(dest_path) - 4] = '\0';

        // Create dir
        char dir_path[MAX_PATH];
        strcpy(dir_path, dest_path);
        char* last_slash = strrchr(dir_path, '\\');
        if (last_slash) {
            *last_slash = '\0';
            create_directory_recursive_dec(dir_path);
        }

        int ok = decrypt_file(path, dest_path, g_priv_key);
        if (!ok) {
            // Remove any partially written file
            DeleteFileA(dest_path);
        }
    }
}

// Decryption Worker
DWORD WINAPI DecryptThread(LPVOID lpParam) {
    ThreadData* data = (ThreadData*)lpParam;
    // Detect container file .rse inside selected path or treat selected as container
    // If a folder was locked by encryptor, original was moved to *.locked and a container *.rse was created next to it.
    // Allow selecting either the container file directly or the parent folder containing it.
    char container[MAX_PATH];
    // default: if path ends with .rse, use it; else append .rse to path
    size_t l = strlen(data->root_path);
    if (l > 4 && strcmp(data->root_path + l - 4, ".rse") == 0) {
        snprintf(container, MAX_PATH, "%s", data->root_path);
    } else {
        snprintf(container, MAX_PATH, "%s.rse", data->root_path);
    }

    // Restore root path (remove .rse if exists)
    char out_root[MAX_PATH];
    if (l > 4 && strcmp(data->root_path + l - 4, ".rse") == 0) {
        strncpy(out_root, data->root_path, l - 4);
        out_root[l - 4] = 0;
    } else {
        snprintf(out_root, MAX_PATH, "%s", data->root_path);
    }
    create_directory_recursive_dec(out_root);

    // Count files
    PostMessage(data->hwnd, WM_UPDATE_PROGRESS, 0, 0); // Reset
    
    // Check if root_path is .rse file
    size_t root_len = strlen(data->root_path);
    int is_rse = (root_len > 4 && strcmp(data->root_path + root_len - 4, ".rse") == 0);

    if (is_rse) {
         // Single container mode
         PostMessage(data->hwnd, WM_UPDATE_PROGRESS, 0, (LPARAM)100);
         int ok = archive_decrypt_to_folder(container, out_root, g_priv_key);
         if (!ok) {
             PostMessage(data->hwnd, WM_DECRYPTION_DONE, 0, 0);
             free(data);
             return 0;
         }
         PostMessage(data->hwnd, WM_UPDATE_PROGRESS, 100, (LPARAM)100);
         PostMessage(data->hwnd, WM_DECRYPTION_DONE, 0, 0);
         free(data);
         return 0;
    }

    int total_files = count_files_recursively(data->root_path);
    if (total_files == 0) {
        PostMessage(data->hwnd, WM_DECRYPTION_DONE, 0, 0);
        free(data);
        return 0;
    }

    // Folder-level container decrypt
    // If we are here, it means we selected a folder. 
    // We can try to find .rse inside it OR decrypt .enc files recursively (legacy)
    // For now, let's assume if it's a folder, we check for .rse inside
    
    // If container exists, use it
    if (GetFileAttributesA(container) != INVALID_FILE_ATTRIBUTES) {
         PostMessage(data->hwnd, WM_UPDATE_PROGRESS, 0, (LPARAM)100);
         int ok = archive_decrypt_to_folder(container, out_root, g_priv_key);
         if (!ok) {
             PostMessage(data->hwnd, WM_DECRYPTION_DONE, 0, 0);
             free(data);
             return 0;
         }
         PostMessage(data->hwnd, WM_UPDATE_PROGRESS, 100, (LPARAM)100);
         PostMessage(data->hwnd, WM_DECRYPTION_DONE, 0, 0);
         free(data);
         return 0;
    }

    // Otherwise fallback to recursive .enc decryption
    traverse_directory(data->root_path, decrypt_cb, data);

    PostMessage(data->hwnd, WM_DECRYPTION_DONE, 0, 0);
    free(data);
    return 0;
}

LRESULT CALLBACK WindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {
    switch (uMsg) {
    case WM_CREATE:
        hEditPath = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "No file selected",
            WS_CHILD | WS_VISIBLE | ES_READONLY | ES_AUTOHSCROLL,
            20, 20, 300, 25, hwnd, (HMENU)ID_EDIT_PATH, GetModuleHandle(NULL), NULL);

        hBtnSelect = CreateWindowA("BUTTON", "Select Input",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            330, 20, 120, 25, hwnd, (HMENU)ID_BTN_SELECT, GetModuleHandle(NULL), NULL);

        // Key selection controls
        hEditKey = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "No key selected",
            WS_CHILD | WS_VISIBLE | ES_READONLY | ES_AUTOHSCROLL,
            20, 60, 300, 25, hwnd, (HMENU)ID_EDIT_KEY, GetModuleHandle(NULL), NULL);

        hBtnKey = CreateWindowA("BUTTON", "Select Private Key",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            330, 60, 150, 25, hwnd, (HMENU)ID_BTN_KEY, GetModuleHandle(NULL), NULL);

        hBtnDecrypt = CreateWindowA("BUTTON", "Start Decryption",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON | WS_DISABLED,
            20, 95, 150, 30, hwnd, (HMENU)ID_BTN_DECRYPT, GetModuleHandle(NULL), NULL);

        hProgress = CreateWindowExA(0, "msctls_progress32", NULL,
            WS_CHILD | WS_VISIBLE | PBS_SMOOTH,
            20, 140, 430, 20, hwnd, (HMENU)ID_PROGRESS, GetModuleHandle(NULL), NULL);

        hStatus = CreateWindowA("STATIC", "Select an encrypted folder and a private key file.",
            WS_CHILD | WS_VISIBLE | SS_LEFT,
            20, 170, 430, 20, hwnd, (HMENU)ID_STATUS, GetModuleHandle(NULL), NULL);
        break;

    case WM_COMMAND:
        if (LOWORD(wParam) == ID_BTN_SELECT) {
            SelectInputFile(hwnd);
            if (strlen(g_selected_path) > 0 && strlen(g_key_path) > 0) {
                EnableWindow(hBtnDecrypt, TRUE);
            }
        }
        else if (LOWORD(wParam) == ID_BTN_KEY) {
            SelectKey(hwnd);
            if (strlen(g_selected_path) > 0 && strlen(g_key_path) > 0) {
                EnableWindow(hBtnDecrypt, TRUE);
            }
        }
        else if (LOWORD(wParam) == ID_BTN_DECRYPT) {
            if (strlen(g_selected_path) == 0) return 0;
            
            g_priv_key = load_private_key(g_key_path);
            if (!g_priv_key) {
                MessageBoxA(hwnd, "Could not load selected private key!", "Error", MB_OK | MB_ICONERROR);
                return 0;
            }

            EnableWindow(hBtnSelect, FALSE);
            EnableWindow(hBtnKey, FALSE);
            EnableWindow(hBtnDecrypt, FALSE);
            SetWindowTextA(hStatus, "Decrypting...");

            ThreadData* data = (ThreadData*)malloc(sizeof(ThreadData));
            strcpy(data->root_path, g_selected_path);
            data->hwnd = hwnd;
            CreateThread(NULL, 0, DecryptThread, data, 0, NULL);
        }
        break;

    case WM_UPDATE_PROGRESS:
        // wParam: current, lParam: total
        // If total is passed, set range
        if (lParam > 0) {
            SendMessage(hProgress, PBM_SETRANGE, 0, MAKELPARAM(0, lParam));
        }
        SendMessage(hProgress, PBM_SETPOS, wParam, 0);
        break;

    case WM_DECRYPTION_DONE:
        SetWindowTextA(hStatus, "Decryption Complete!");
        MessageBoxA(hwnd, "Decryption Finished!", "Info", MB_OK);
        EnableWindow(hBtnSelect, TRUE);
        EnableWindow(hBtnDecrypt, TRUE);
        EnableWindow(hBtnKey, TRUE);
        SendMessage(hProgress, PBM_SETPOS, 0, 0);
        if (g_priv_key) EVP_PKEY_free(g_priv_key);
        g_priv_key = NULL;
        break;

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProc(hwnd, uMsg, wParam, lParam);
}

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow) {
    init_openssl();
    INITCOMMONCONTROLSEX icex;
    icex.dwSize = sizeof(INITCOMMONCONTROLSEX);
    icex.dwICC = ICC_PROGRESS_CLASS;
    InitCommonControlsEx(&icex);

    const char CLASS_NAME[] = "RsaEasDecryptor";

    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = WindowProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = CLASS_NAME;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);

    RegisterClassA(&wc);

    HWND hwnd = CreateWindowExA(
        0, CLASS_NAME, "RSA-AES Folder Decryptor",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 500, 220,
        NULL, NULL, hInstance, NULL
    );

    if (hwnd == NULL) return 0;

    ShowWindow(hwnd, nCmdShow);

    MSG msg = { 0 };
    while (GetMessage(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    cleanup_openssl();
    return 0;
}
