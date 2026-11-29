/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "eglblobcache_fuzzer.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>
#include <fuzzer/FuzzedDataProvider.h>

#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <sys/stat.h>
#include <unistd.h>

#include "egl_blob_cache.h"

namespace OHOS {
namespace {
constexpr uint8_t TARGET_SIZE = 10;
constexpr size_t MAX_BUFFER_SIZE = 256;
constexpr int MAX_SHADER_LIMIT = 64;
constexpr size_t INVALID_PATH_SUFFIX_LENGTH = 16;
constexpr uint8_t PATH_SELECTOR_MAX = 2;
constexpr uint8_t TEMP_DIR_SELECTOR = 1;
constexpr uint8_t INVALID_PATH_SELECTOR = 2;
constexpr uint8_t DO_GET_BLOB = 1;
constexpr uint8_t DO_SET_BLOB_LOCK = 2;
constexpr uint8_t DO_GET_BLOB_LOCK = 3;
constexpr uint8_t DO_SET_CACHE_DIR = 4;
constexpr uint8_t DO_SET_CACHE_SHADER_SIZE = 5;
constexpr uint8_t DO_READ_FROM_DISK = 6;
constexpr uint8_t DO_VALID_FILE = 7;
constexpr uint8_t DO_CRC_GEN = 8;
constexpr char VALID_BASE_DIR[] = "/data/local/tmp";
constexpr char BLOB_FILE_NAME[] = "blobShader";

BlobCache& GetSharedCache()
{
    static BlobCache cache;
    return cache;
}

std::string CreateTempDir()
{
    char dirTemplate[] = "/data/local/tmp/eglblobcacheXXXXXX";
    char* dir = mkdtemp(dirTemplate);
    if (dir == nullptr) {
        return VALID_BASE_DIR;
    }
    return dir;
}

void CleanupTempDir(const std::string& dir)
{
    (void)unlink((dir + "/" + std::string(BLOB_FILE_NAME)).c_str());
    (void)rmdir((dir + "/blobShader").c_str());
    (void)rmdir((dir + "/ddkShader").c_str());
    if (dir != VALID_BASE_DIR) {
        (void)rmdir(dir.c_str());
    }
}

std::string WriteBytesToFile(const std::string& dir, const std::vector<uint8_t>& bytes)
{
    std::string filePath = dir + "/" + std::string(BLOB_FILE_NAME);
    int fd = open(filePath.c_str(), O_CREAT | O_TRUNC | O_RDWR, S_IRUSR | S_IWUSR);
    if (fd == -1) {
        return std::string();
    }
    if (!bytes.empty()) {
        (void)write(fd, bytes.data(), bytes.size());
    }
    (void)close(fd);
    return filePath;
}

std::string CreateInvalidPath(FuzzedDataProvider& fdp)
{
    std::string suffix = fdp.ConsumeRandomLengthString(INVALID_PATH_SUFFIX_LENGTH);
    if (suffix.empty()) {
        suffix = "invalid";
    }
    return std::string(VALID_BASE_DIR) + "/eglblobcache_invalid_" + suffix;
}

void DoSetBlob(FuzzedDataProvider& fdp)
{
    BlobCache& cache = GetSharedCache();
    size_t keySize = fdp.ConsumeIntegralInRange<size_t>(1, MAX_BUFFER_SIZE);
    size_t valueSize = fdp.ConsumeIntegralInRange<size_t>(1, MAX_BUFFER_SIZE);
    std::vector<uint8_t> key = fdp.ConsumeBytes<uint8_t>(keySize);
    std::vector<uint8_t> value = fdp.ConsumeBytes<uint8_t>(valueSize);
    cache.SetBlobLock(key.data(), static_cast<EGLsizeiANDROID>(key.size()), value.data(),
        static_cast<EGLsizeiANDROID>(value.size()));
}

void DoGetBlob(FuzzedDataProvider& fdp)
{
    BlobCache& cache = GetSharedCache();
    size_t keySize = fdp.ConsumeIntegralInRange<size_t>(1, MAX_BUFFER_SIZE);
    size_t valueSize = fdp.ConsumeIntegralInRange<size_t>(1, MAX_BUFFER_SIZE);
    size_t outputSize = fdp.ConsumeIntegralInRange<size_t>(1, MAX_BUFFER_SIZE);
    std::vector<uint8_t> key = fdp.ConsumeBytes<uint8_t>(keySize);
    std::vector<uint8_t> value = fdp.ConsumeBytes<uint8_t>(valueSize);
    std::vector<uint8_t> output(outputSize);
    cache.SetBlobLock(key.data(), static_cast<EGLsizeiANDROID>(key.size()), value.data(),
        static_cast<EGLsizeiANDROID>(value.size()));
    (void)cache.GetBlobLock(key.data(), static_cast<EGLsizeiANDROID>(key.size()), output.data(),
        static_cast<EGLsizeiANDROID>(output.size()));
}

void DoSetBlobLock(FuzzedDataProvider& fdp)
{
    BlobCache& cache = GetSharedCache();
    uint8_t lockSelector = fdp.ConsumeIntegral<uint8_t>();
    size_t keySize = fdp.ConsumeIntegralInRange<size_t>(1, MAX_BUFFER_SIZE);
    size_t valueSize = fdp.ConsumeIntegralInRange<size_t>(1, MAX_BUFFER_SIZE);
    std::vector<uint8_t> key = fdp.ConsumeBytes<uint8_t>(keySize);
    std::vector<uint8_t> value = fdp.ConsumeBytes<uint8_t>(valueSize);
    if ((lockSelector & 1U) != 0U) {
        std::reverse(value.begin(), value.end());
    }
    cache.SetBlobLock(key.data(), static_cast<EGLsizeiANDROID>(key.size()), value.data(),
        static_cast<EGLsizeiANDROID>(value.size()));
}

void DoGetBlobLock(FuzzedDataProvider& fdp)
{
    BlobCache& cache = GetSharedCache();
    uint8_t lockSelector = fdp.ConsumeIntegral<uint8_t>();
    size_t keySize = fdp.ConsumeIntegralInRange<size_t>(1, MAX_BUFFER_SIZE);
    size_t valueSize = fdp.ConsumeIntegralInRange<size_t>(1, MAX_BUFFER_SIZE);
    size_t outputSize = fdp.ConsumeIntegralInRange<size_t>(1, MAX_BUFFER_SIZE);
    std::vector<uint8_t> key = fdp.ConsumeBytes<uint8_t>(keySize);
    std::vector<uint8_t> value = fdp.ConsumeBytes<uint8_t>(valueSize);
    std::vector<uint8_t> output(outputSize);
    if ((lockSelector & 1U) != 0U) {
        std::reverse(value.begin(), value.end());
    }
    cache.SetBlobLock(key.data(), static_cast<EGLsizeiANDROID>(key.size()), value.data(),
        static_cast<EGLsizeiANDROID>(value.size()));
    (void)cache.GetBlobLock(key.data(), static_cast<EGLsizeiANDROID>(key.size()), output.data(),
        static_cast<EGLsizeiANDROID>(output.size()));
}

void DoSetCacheDir(FuzzedDataProvider& fdp)
{
    BlobCache cache;
    uint8_t pathSelector = fdp.ConsumeIntegralInRange<uint8_t>(0, PATH_SELECTOR_MAX);
    std::string dir = VALID_BASE_DIR;
    if (pathSelector == TEMP_DIR_SELECTOR) {
        dir = CreateTempDir();
    } else if (pathSelector == INVALID_PATH_SELECTOR) {
        dir = CreateInvalidPath(fdp);
    }
    cache.SetCacheDir(dir);
    if (dir != VALID_BASE_DIR) {
        CleanupTempDir(dir);
    }
}

void DoSetCacheShaderSize(FuzzedDataProvider& fdp)
{
    BlobCache cache;
    cache.SetCacheShaderSize(fdp.ConsumeIntegralInRange<int>(1, MAX_SHADER_LIMIT));
}

void DoBlobCacheReadFromDisk(FuzzedDataProvider& fdp)
{
    BlobCache& cache = GetSharedCache();
    std::string dir = CreateTempDir();
    size_t fileSize = fdp.ConsumeIntegralInRange<size_t>(1, MAX_BUFFER_SIZE);
    std::vector<uint8_t> bytes = fdp.ConsumeBytes<uint8_t>(fileSize);
    std::string filePath = WriteBytesToFile(dir, bytes);
    if (fdp.ConsumeBool() && !filePath.empty()) {
        cache.BlobCacheReadFromDisk(filePath);
    } else {
        cache.BlobCacheReadFromDisk(dir + "/missing_" + std::string(BLOB_FILE_NAME));
    }
    CleanupTempDir(dir);
}

void DoValidFile(FuzzedDataProvider& fdp)
{
    BlobCache cache;
    uint8_t magicSelector = fdp.ConsumeIntegral<uint8_t>();
    size_t fileSize = fdp.ConsumeIntegralInRange<size_t>(CACHE_HEAD, MAX_BUFFER_SIZE);
    std::vector<uint8_t> bytes = fdp.ConsumeBytes<uint8_t>(fileSize);
    if (((magicSelector & 1U) != 0U) && fdp.ConsumeBool()) {
        bytes[0] = 'O';
        bytes[1] = 'S';
        bytes[2] = 'O';
        bytes[3] = 'H';
        uint32_t crc = cache.CrcGen(bytes.data() + CACHE_HEAD, bytes.size() - CACHE_HEAD);
        std::copy(reinterpret_cast<uint8_t*>(&crc), reinterpret_cast<uint8_t*>(&crc) + sizeof(crc),
            bytes.begin() + CACHE_MAGIC_HEAD);
    }
    (void)cache.ValidFile(bytes.data(), bytes.size());
}

void DoCrcGen(FuzzedDataProvider& fdp)
{
    BlobCache cache;
    uint16_t crcSelector = fdp.ConsumeIntegral<uint16_t>();
    size_t bufferSize = fdp.ConsumeIntegralInRange<size_t>(1, MAX_BUFFER_SIZE);
    std::vector<uint8_t> bytes = fdp.ConsumeBytes<uint8_t>(bufferSize);
    if ((crcSelector & 1U) != 0U && !bytes.empty()) {
        bytes.front() ^= 1U;
    }
    (void)cache.CrcGen(bytes.data(), bytes.size());
}

void DoMoveToFront(FuzzedDataProvider& fdp)
{
    BlobCache cache;
    uint32_t moveSelector = fdp.ConsumeIntegral<uint32_t>();
    size_t bufferSize = fdp.ConsumeIntegralInRange<size_t>(1, MAX_BUFFER_SIZE);
    std::vector<uint8_t> bytes = fdp.ConsumeBytes<uint8_t>(bufferSize);
    if ((moveSelector & 1U) != 0U && !bytes.empty()) {
        bytes.back() ^= 1U;
    }
    auto blob = std::make_shared<BlobCache::Blob>(bytes.data(), bytes.size());
    cache.MoveToFront(blob);
}
} // namespace
} // namespace OHOS

using namespace OHOS;
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }

    FuzzedDataProvider fdp(data, size);
    switch (fdp.ConsumeIntegralInRange<uint8_t>(0, OHOS::TARGET_SIZE - 1)) {
        case 0:
            OHOS::DoSetBlob(fdp);
            break;
        case DO_GET_BLOB:
            OHOS::DoGetBlob(fdp);
            break;
        case DO_SET_BLOB_LOCK:
            OHOS::DoSetBlobLock(fdp);
            break;
        case DO_GET_BLOB_LOCK:
            OHOS::DoGetBlobLock(fdp);
            break;
        case DO_SET_CACHE_DIR:
            OHOS::DoSetCacheDir(fdp);
            break;
        case DO_SET_CACHE_SHADER_SIZE:
            OHOS::DoSetCacheShaderSize(fdp);
            break;
        case DO_READ_FROM_DISK:
            OHOS::DoBlobCacheReadFromDisk(fdp);
            break;
        case DO_VALID_FILE:
            OHOS::DoValidFile(fdp);
            break;
        case DO_CRC_GEN:
            OHOS::DoCrcGen(fdp);
            break;
        default:
            OHOS::DoMoveToFront(fdp);
            break;
    }
    return 0;
}
