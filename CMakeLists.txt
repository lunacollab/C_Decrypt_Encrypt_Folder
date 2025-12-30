cmake_minimum_required(VERSION 3.21)

project(CRsaEas C)

# Set C standard
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Configure vcpkg toolchain if not already set by command line
# (User usually passes -DCMAKE_TOOLCHAIN_FILE=... but we assume standard vcpkg usage)

find_package(OpenSSL REQUIRED)

# Common Crypto Library
add_library(common_crypto STATIC 
    src/common/crypto.c 
    src/common/crypto.h
    src/common/file_utils.c
    src/common/file_utils.h
    src/common/archive.c
    src/common/archive.h
)
target_link_libraries(common_crypto PRIVATE OpenSSL::SSL OpenSSL::Crypto)
target_include_directories(common_crypto PUBLIC src/common)

# --- Console Encryptor ---
add_executable(encryptor src/encryptor/main.c)
target_link_libraries(encryptor PRIVATE common_crypto OpenSSL::SSL OpenSSL::Crypto)

# --- GUI Decryptor (Win32) ---
add_executable(decryptor WIN32 src/decryptor/main.c)
target_link_libraries(decryptor PRIVATE common_crypto OpenSSL::SSL OpenSSL::Crypto comctl32)

# --- DLL Copying Logic ---
# vcpkg automatically handles DLL copying on Windows (VCPKG_APPLOCAL_DEPS)
if(WIN32)
    # Copy Keys
    add_custom_command(TARGET encryptor POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/src/key/public.pem"
        $<TARGET_FILE_DIR:encryptor>
    )

    add_custom_command(TARGET decryptor POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/src/key/private.key"
        $<TARGET_FILE_DIR:decryptor>
    )
endif()
