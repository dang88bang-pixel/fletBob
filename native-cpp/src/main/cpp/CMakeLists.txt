cmake_minimum_required(VERSION 3.22.1)
project(vaultlens_native LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# libarchive 3.8.11 wird von scripts/fetch_native_deps.sh bereitgestellt.
set(LIBARCHIVE_SRC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../../third_party/libarchive")
if(NOT EXISTS "${LIBARCHIVE_SRC_DIR}/CMakeLists.txt")
    message(FATAL_ERROR
        "libarchive-Quellcode fehlt unter ${LIBARCHIVE_SRC_DIR}. "
        "Bitte zuerst 'bash scripts/fetch_native_deps.sh' ausführen.")
endif()

# Schlanke, statische libarchive-Konfiguration für Android.
set(ENABLE_TEST OFF CACHE BOOL "" FORCE)
set(ENABLE_TAR OFF CACHE BOOL "" FORCE)
set(ENABLE_CPIO OFF CACHE BOOL "" FORCE)
set(ENABLE_CAT OFF CACHE BOOL "" FORCE)
set(ENABLE_UNZIP OFF CACHE BOOL "" FORCE)
set(ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
set(ENABLE_ACL OFF CACHE BOOL "" FORCE)
set(ENABLE_XATTR OFF CACHE BOOL "" FORCE)
set(ENABLE_ICONV OFF CACHE BOOL "" FORCE)
set(ENABLE_LIBXML2 OFF CACHE BOOL "" FORCE)
set(ENABLE_EXPAT OFF CACHE BOOL "" FORCE)
set(ENABLE_OPENSSL OFF CACHE BOOL "" FORCE)
set(ENABLE_MBEDTLS OFF CACHE BOOL "" FORCE)
set(ENABLE_NETTLE OFF CACHE BOOL "" FORCE)
set(ENABLE_CNG OFF CACHE BOOL "" FORCE)
set(ENABLE_LZMA OFF CACHE BOOL "" FORCE)
set(ENABLE_BZip2 OFF CACHE BOOL "" FORCE)
set(ENABLE_LZ4 OFF CACHE BOOL "" FORCE)
set(ENABLE_ZSTD OFF CACHE BOOL "" FORCE)
set(ENABLE_LZO OFF CACHE BOOL "" FORCE)
set(ENABLE_ZLIB ON CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(BUILD_TESTING OFF CACHE BOOL "" FORCE)

add_subdirectory("${LIBARCHIVE_SRC_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/libarchive_build" EXCLUDE_FROM_ALL)

if(TARGET archive_static)
    set(VAULTLENS_ARCHIVE_TARGET archive_static)
else()
    set(VAULTLENS_ARCHIVE_TARGET archive)
endif()

find_library(LOG_LIB log)
find_library(Z_LIB z)

add_library(vaultlens_native SHARED vaultlens_jni.cpp)

target_include_directories(vaultlens_native PRIVATE "${LIBARCHIVE_SRC_DIR}/libarchive")

target_link_libraries(vaultlens_native PRIVATE
    ${VAULTLENS_ARCHIVE_TARGET}
    ${Z_LIB}
    ${LOG_LIB}
)

# 16-KB-ELF-Alignment für Android 12+ (arm64-v8a) und flexible Seitengrößen.
target_link_options(vaultlens_native PRIVATE
    "-Wl,-z,max-page-size=16384"
    "-Wl,-z,common-page-size=16384"
)
