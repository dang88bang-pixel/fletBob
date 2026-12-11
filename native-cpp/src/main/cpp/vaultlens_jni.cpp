#include <jni.h>
#include <android/log.h>
#include <archive.h>
#include <archive_entry.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

#define LOG_TAG "VaultLensNative"
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

namespace {

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4 / RFC 6234), eigenständig, ohne externe Krypto-Library.
// ---------------------------------------------------------------------------
class Sha256 {
public:
    Sha256() { reset(); }

    void reset() {
        state_ = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                  0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
        bitlen_ = 0;
        buf_len_ = 0;
    }

    void update(const uint8_t* data, size_t len) {
        for (size_t i = 0; i < len; ++i) {
            buf_[buf_len_++] = data[i];
            if (buf_len_ == 64) {
                transform(buf_.data());
                bitlen_ += 512;
                buf_len_ = 0;
            }
        }
    }

    std::string finalHex() {
        const uint64_t total_bits = bitlen_ + static_cast<uint64_t>(buf_len_) * 8;
        buf_[buf_len_++] = 0x80;
        if (buf_len_ > 56) {
            while (buf_len_ < 64) buf_[buf_len_++] = 0;
            transform(buf_.data());
            buf_len_ = 0;
        }
        while (buf_len_ < 56) buf_[buf_len_++] = 0;
        for (int i = 7; i >= 0; --i) {
            buf_[buf_len_++] = static_cast<uint8_t>((total_bits >> (i * 8)) & 0xFF);
        }
        transform(buf_.data());

        char hex[65];
        for (size_t i = 0; i < 8; ++i) {
            std::snprintf(hex + i * 8, 9, "%08x", state_[i]);
        }
        hex[64] = '\0';
        return std::string(hex, 64);
    }

private:
    static inline uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

    void transform(const uint8_t block[64]) {
        static constexpr uint32_t K[64] = {
            0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
            0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
            0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
            0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
            0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
            0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
            0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
            0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
        };
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
                   (static_cast<uint32_t>(block[i * 4 + 3]));
        }
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
        uint32_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = h + s1 + ch + K[i] + w[i];
            const uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = s0 + maj;
            h = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
        state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
    }

    std::array<uint32_t, 8> state_{};
    std::array<uint8_t, 64> buf_{};
    uint64_t bitlen_ = 0;
    size_t buf_len_ = 0;
};

std::string jsonEscape(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (unsigned char c : input) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

bool hasPathTraversal(const std::string& path) {
    if (path.empty()) return false;
    if (path[0] == '/' || path[0] == '\\') return true;
    size_t pos = 0;
    while (pos < path.size()) {
        const size_t next = path.find_first_of("/\\", pos);
        const std::string seg =
            (next == std::string::npos) ? path.substr(pos) : path.substr(pos, next - pos);
        if (seg == "..") return true;
        if (next == std::string::npos) break;
        pos = next + 1;
    }
    return false;
}

archive* openReadArchiveFromFd(int origFd, int& dupFdOut) {
    dupFdOut = dup(origFd);
    if (dupFdOut < 0) {
        LOGE("dup() fehlgeschlagen für fd %d", origFd);
        return nullptr;
    }
    if (lseek(dupFdOut, 0, SEEK_SET) < 0) {
        close(dupFdOut);
        dupFdOut = -1;
        return nullptr;
    }
    archive* a = archive_read_new();
    if (a == nullptr) {
        close(dupFdOut);
        dupFdOut = -1;
        return nullptr;
    }
    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);
    if (archive_read_open_fd(a, dupFdOut, 16384) != ARCHIVE_OK) {
        LOGE("archive_read_open_fd fehlgeschlagen: %s", archive_error_string(a));
        archive_read_free(a);
        close(dupFdOut);
        dupFdOut = -1;
        return nullptr;
    }
    return a;
}

jstring errorJson(JNIEnv* env, const std::string& message) {
    const std::string resp = "{\"ok\":false,\"error\":\"" + jsonEscape(message) + "\"}";
    return env->NewStringUTF(resp.c_str());
}

}  // namespace

extern "C" {

JNIEXPORT jstring JNICALL
Java_dev_vaultlens_nativebridge_NativeArchiveBridge_nativeVersion(JNIEnv* env, jobject) {
    const char* version = archive_version_string();
    return env->NewStringUTF(version != nullptr ? version : "libarchive-unbekannt");
}

JNIEXPORT jstring JNICALL
Java_dev_vaultlens_nativebridge_NativeArchiveBridge_nativeListArchive(
    JNIEnv* env, jobject, jint archiveFd, jint maxEntries) {

    int dupFd = -1;
    archive* a = openReadArchiveFromFd(archiveFd, dupFd);
    if (a == nullptr) {
        return errorJson(env, "Archiv konnte nicht geöffnet werden");
    }

    std::ostringstream ss;
    ss << "{\"ok\":true,\"entries\":[";

    archive_entry* entry = nullptr;
    int count = 0;
    bool truncated = false;
    int64_t totalUncompressed = 0;

    while (true) {
        const int r = archive_read_next_header(a, &entry);
        if (r == ARCHIVE_EOF) break;
        if (r < ARCHIVE_WARN) {
            const char* err = archive_error_string(a);
            archive_read_free(a);
            close(dupFd);
            return errorJson(env, err != nullptr ? err : "Lesefehler im Archiv");
        }
        if (maxEntries > 0 && count >= maxEntries) {
            truncated = true;
            break;
        }

        const char* rawPath = archive_entry_pathname(entry);
        const std::string path = rawPath != nullptr ? rawPath : "";
        const int64_t size = archive_entry_size(entry);
        if (size > 0) totalUncompressed += size;
        const mode_t ftype = archive_entry_filetype(entry);
        const bool isDir = (ftype == AE_IFDIR);
        const bool isSymlink = (ftype == AE_IFLNK);
        const bool isEncrypted = archive_entry_is_encrypted(entry) != 0;
        const bool traversal = hasPathTraversal(path);

        if (count > 0) ss << ",";
        ss << "{"
           << "\"path\":\"" << jsonEscape(path) << "\","
           << "\"size\":" << size << ","
           << "\"isDir\":" << (isDir ? "true" : "false") << ","
           << "\"isSymlink\":" << (isSymlink ? "true" : "false") << ","
           << "\"isEncrypted\":" << (isEncrypted ? "true" : "false") << ","
           << "\"pathTraversalWarning\":" << (traversal ? "true" : "false")
           << "}";

        archive_read_data_skip(a);
        ++count;
    }

    const char* fmt = archive_format_name(a);
    const char* flt = archive_filter_name(a, 0);

    ss << "],"
       << "\"format\":\"" << jsonEscape(fmt != nullptr ? fmt : "unbekannt") << "\","
       << "\"filter\":\"" << jsonEscape(flt != nullptr ? flt : "none") << "\","
       << "\"totalUncompressedBytes\":" << totalUncompressed << ","
       << "\"truncated\":" << (truncated ? "true" : "false")
       << "}";

    archive_read_free(a);
    close(dupFd);
    return env->NewStringUTF(ss.str().c_str());
}

JNIEXPORT jint JNICALL
Java_dev_vaultlens_nativebridge_NativeArchiveBridge_nativeExtractEntryToFd(
    JNIEnv* env, jobject, jint archiveFd, jstring targetPathJava, jint outFd, jlong maxBytes) {

    if (targetPathJava == nullptr) return -1;
    const char* chars = env->GetStringUTFChars(targetPathJava, nullptr);
    if (chars == nullptr) return -1;
    const std::string targetPath(chars);
    env->ReleaseStringUTFChars(targetPathJava, chars);

    if (hasPathTraversal(targetPath)) {
        LOGE("Path-Traversal blockiert: %s", targetPath.c_str());
        return -2;
    }

    int dupFd = -1;
    archive* a = openReadArchiveFromFd(archiveFd, dupFd);
    if (a == nullptr) return -3;

    archive_entry* entry = nullptr;
    int result = -4;

    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        const char* rawPath = archive_entry_pathname(entry);
        const std::string currentPath = rawPath != nullptr ? rawPath : "";
        if (currentPath != targetPath) {
            archive_read_data_skip(a);
            continue;
        }

        if (archive_entry_filetype(entry) == AE_IFLNK) {
            result = -5;
            break;
        }

        std::vector<uint8_t> buffer(32768);
        int64_t writtenTotal = 0;
        result = 0;

        while (true) {
            const la_ssize_t n = archive_read_data(a, buffer.data(), buffer.size());
            if (n == 0) break;
            if (n < 0) {
                result = -6;
                break;
            }
            if (maxBytes > 0 && (writtenTotal + n) > maxBytes) {
                LOGE("Extraktionslimit überschritten (%lld > %lld)",
                     static_cast<long long>(writtenTotal + n), static_cast<long long>(maxBytes));
                result = -7;
                break;
            }
            la_ssize_t offset = 0;
            while (offset < n) {
                const ssize_t w = write(outFd, buffer.data() + offset,
                                        static_cast<size_t>(n - offset));
                if (w <= 0) {
                    result = -8;
                    break;
                }
                offset += w;
            }
            if (result != 0) break;
            writtenTotal += n;
        }
        break;
    }

    archive_read_free(a);
    close(dupFd);
    return result;
}

JNIEXPORT jstring JNICALL
Java_dev_vaultlens_nativebridge_NativeArchiveBridge_nativeHashFdSha256(
    JNIEnv* env, jobject, jint fd) {

    const int dupFd = dup(fd);
    if (dupFd < 0) return env->NewStringUTF("");
    if (lseek(dupFd, 0, SEEK_SET) < 0) {
        close(dupFd);
        return env->NewStringUTF("");
    }

    Sha256 sha;
    std::vector<uint8_t> buffer(65536);
    while (true) {
        const ssize_t n = read(dupFd, buffer.data(), buffer.size());
        if (n < 0) {
            close(dupFd);
            return env->NewStringUTF("");
        }
        if (n == 0) break;
        sha.update(buffer.data(), static_cast<size_t>(n));
    }
    close(dupFd);
    return env->NewStringUTF(sha.finalHex().c_str());
}

}  // extern "C"
