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

#ifndef SEALED_MEMFD_H
#define SEALED_MEMFD_H

#include <cstdint>
#include <cstddef>

namespace OHOS {
namespace Rosen {
namespace Drawing {

// RAII context for a sealed memfd mapping.  When the MemoryStream that owns
// it is destroyed, ReleaseSealedMemfdMapping munmaps the region, closes the
// sealed memfd (if owned), and closes the source fd (if owned).
struct SealedMemfdMapping {
    void* addr = nullptr;
    size_t len = 0;
    int32_t fd = -1;      // sealed memfd (-1 if not owned)
    int32_t srcFd = -1;   // source fd (-1 if not owned)
};

// Callback for MemoryStream release proc.  Munmaps the region, closes the
// sealed memfd and the source fd if owned, then deletes the context.
void ReleaseSealedMemfdMapping(const void* /*ptr*/, void* context);

// Create a sealed memfd from a raw data buffer.  The returned mapping owns
// the sealed memfd (fd field); srcFd is -1 (no external fd to close).
// Used by App-side data-based overloads to replace AshmemCreate.
SealedMemfdMapping* MakeSealedMemfdFromData(const uint8_t* data, uint32_t size);

// Verify that fd is a sealed memfd and map it read-only directly (zero copy).
// The returned mapping does NOT own the fd (fd = -1); the caller manages the
// source fd lifetime via srcFd.
// Used by RS-side fd-based overloads to replace MakePrivateMemfdCopy.
SealedMemfdMapping* MakeSealedMemfdMapping(int32_t fd, uint32_t size);

} // namespace Drawing
} // namespace Rosen
} // namespace OHOS

#endif // SEALED_MEMFD_H
