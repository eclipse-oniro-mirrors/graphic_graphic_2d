/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "utils/sealed_memfd.h"

#ifdef ENABLE_OHOS_ENHANCE

#include <cerrno>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "securec.h"
#include "utils/log.h"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002U
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_GET_SEALS
#define F_GET_SEALS 1034
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001
#endif
#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK 0x0002
#endif
#ifndef F_SEAL_GROW
#define F_SEAL_GROW 0x0004
#endif
#ifndef F_SEAL_WRITE
#define F_SEAL_WRITE 0x0008
#endif

namespace OHOS {
namespace Rosen {
namespace Drawing {
namespace {
constexpr int REQUIRED_MEMFD_SEALS = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;
}

void ReleaseSealedMemfdMapping(const void* /*ptr*/, void* context)
{
    auto* pm = static_cast<SealedMemfdMapping*>(context);
    if (pm == nullptr) {
        return;
    }
    if (pm->addr != nullptr && pm->addr != MAP_FAILED) {
        munmap(pm->addr, pm->len);
    }
    if (pm->fd >= 0) {
        close(pm->fd);
    }
    if (pm->srcFd >= 0) {
        close(pm->srcFd);
    }
    delete pm;
}

SealedMemfdMapping* MakeSealedMemfdFromData(const uint8_t* data, uint32_t size)
{
    if (data == nullptr || size == 0) {
        return nullptr;
    }

    int32_t memFd = memfd_create("typeface_sealed", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (memFd < 0) {
        LOGE("MakeSealedMemfdFromData: memfd_create failed, errno=%{public}d", errno);
        return nullptr;
    }

    if (ftruncate(memFd, static_cast<off_t>(size)) < 0) {
        LOGE("MakeSealedMemfdFromData: ftruncate failed, size=%{public}u, errno=%{public}d", size, errno);
        close(memFd);
        return nullptr;
    }

    void* dstAddr = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, memFd, 0);
    if (dstAddr == MAP_FAILED) {
        LOGE("MakeSealedMemfdFromData: mmap rw failed, size=%{public}u, errno=%{public}d", size, errno);
        close(memFd);
        return nullptr;
    }

    errno_t err = memcpy_s(dstAddr, size, data, size);
    // F_SEAL_WRITE requires no writable mapping exists, otherwise kernel returns EBUSY.
    munmap(dstAddr, size);
    if (err != EOK) {
        LOGE("MakeSealedMemfdFromData: memcpy_s failed, ret=%{public}d, size=%{public}u", err, size);
        close(memFd);
        return nullptr;
    }

    if (fcntl(memFd, F_ADD_SEALS, REQUIRED_MEMFD_SEALS) < 0) {
        LOGE("MakeSealedMemfdFromData: F_ADD_SEALS failed, seals=%{public}d, errno=%{public}d",
            REQUIRED_MEMFD_SEALS, errno);
        close(memFd);
        return nullptr;
    }

    // F_SEAL_WRITE makes the kernel reject MAP_SHARED mappings created from a writable
    // (O_RDWR) memfd fd with EPERM, because such mappings still carry VM_MAYWRITE.
    // A read-only private mapping resolves to the same sealed page-cache pages (zero copy).
    void* roAddr = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, memFd, 0);
    if (roAddr == MAP_FAILED) {
        LOGE("MakeSealedMemfdFromData: mmap ro failed, size=%{public}u, errno=%{public}d", size, errno);
        close(memFd);
        return nullptr;
    }

    return new SealedMemfdMapping{roAddr, size, memFd, -1};
}

SealedMemfdMapping* MakeSealedMemfdMapping(int32_t fd, uint32_t size)
{
    if (fd < 0 || size == 0) {
        return nullptr;
    }

    // Require the full seal set before the size check: F_SEAL_SHRINK | F_SEAL_GROW freeze the
    // memfd size for every holder, so the size check below cannot be raced once the seals are
    // verified. Checking only F_SEAL_WRITE would let a malicious caller send a memfd sealed
    // with F_SEAL_WRITE alone and shrink it via ftruncate after we mmap, causing SIGBUS.
    int seals = fcntl(fd, F_GET_SEALS);
    if (seals < 0 || (seals & REQUIRED_MEMFD_SEALS) != REQUIRED_MEMFD_SEALS) {
        LOGE("MakeSealedMemfdMapping: fd not fully sealed, fd=%{public}d, seals=%{public}d", fd, seals);
        return nullptr;
    }

    // lseek(SEEK_END) is used instead of fstat to query the size: fstat requires getattr
    // permission on the fd, which SELinux denies for memfd files (EACCES) in app and
    // render_service domains. lseek is not mediated by SELinux and works for memfd.
    off_t fileSize = lseek(fd, 0, SEEK_END);
    if (fileSize < 0 || static_cast<uint64_t>(fileSize) < size) {
        LOGE("MakeSealedMemfdMapping: size mismatch, fd=%{public}d, fileSize=%{public}lld, expected=%{public}u, "
            "errno=%{public}d", fd, static_cast<long long>(fileSize), size, errno);
        return nullptr;
    }

    // Same as MakeSealedMemfdFromData: a sealed memfd is normally O_RDWR, so a
    // MAP_SHARED read-only mapping would be rejected with EPERM. MAP_PRIVATE keeps
    // the mapping backed by the sealed page-cache pages without any copy.
    void* roAddr = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (roAddr == MAP_FAILED) {
        LOGE("MakeSealedMemfdMapping: mmap failed, fd=%{public}d, size=%{public}u, errno=%{public}d",
            fd, size, errno);
        return nullptr;
    }

    return new SealedMemfdMapping{roAddr, size, -1, -1};
}
} // namespace Drawing
} // namespace Rosen
} // namespace OHOS

#endif // ENABLE_OHOS_ENHANCE
