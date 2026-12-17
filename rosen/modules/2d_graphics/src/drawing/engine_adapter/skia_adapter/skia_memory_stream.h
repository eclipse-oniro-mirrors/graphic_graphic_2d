/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#ifndef SKIA_MEMORY_STREAM_H
#define SKIA_MEMORY_STREAM_H

#include <memory>

#include "include/core/SkStream.h"

#include "impl_interface/memory_stream_impl.h"
#include "utils/log.h"
#include "utils/memory_stream.h"
#include "utils/sealed_memfd.h"

namespace OHOS {
namespace Rosen {
namespace Drawing {
class SkiaMemoryStream : public MemoryStreamImpl {
public:
    static inline constexpr AdapterType TYPE = AdapterType::SKIA_ADAPTER;

    SkiaMemoryStream();
    SkiaMemoryStream(const void* data, size_t length, bool copyData);
    SkiaMemoryStream(const void* data, size_t length, void (*proc)(const void*, void*), void* context);
    ~SkiaMemoryStream() override = default;

    AdapterType GetType() const override
    {
        return AdapterType::SKIA_ADAPTER;
    }

    std::unique_ptr<SkMemoryStream> GetSkMemoryStream();

    static std::unique_ptr<MemoryStream> GenerateAshMemoryStream(
        std::unique_ptr<MemoryStream> memoryStream, const void*& dataPtr, size_t& size, int32_t& fd)
    {
#ifdef ENABLE_OHOS_ENHANCE
        if (!memoryStream || !memoryStream->GetImpl<SkiaMemoryStream>()) {
            LOGE("memoryStream nullptr, %{public}s, %{public}d", __FUNCTION__, __LINE__);
            return nullptr;
        }
        auto skMemoryStream = memoryStream->GetImpl<SkiaMemoryStream>()->GetSkMemoryStream();
        if (!skMemoryStream) {
            LOGE("skMemoryStream nullptr, %{public}s, %{public}d", __FUNCTION__, __LINE__);
            return nullptr;
        }
        size = skMemoryStream->getLength();
        const void* data = skMemoryStream->getMemoryBase();

        SealedMemfdMapping* pm =
            MakeSealedMemfdFromData(static_cast<const uint8_t*>(data), static_cast<uint32_t>(size));
        if (pm == nullptr) {
            return nullptr;
        }
        fd = pm->fd;
        dataPtr = pm->addr;

        auto stream = std::make_unique<MemoryStream>(pm->addr, size, ReleaseSealedMemfdMapping, pm);
        return stream;
#else
        return nullptr;
#endif
    }

private:
    std::unique_ptr<SkMemoryStream> skMemoryStream_;
};
} // namespace Drawing
} // namespace Rosen
} // namespace OHOS
#endif
