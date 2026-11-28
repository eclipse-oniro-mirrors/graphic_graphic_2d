/*
 * Copyright (c) 2024 HUA[REPLACED] Device Co., Ltd.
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

#include "rstextureexport_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <securec.h>

#include "ui/rs_root_node.h"
#include "ui/rs_texture_export.h"

namespace OHOS {
namespace Rosen {
namespace {
const uint8_t DO_RS_TEXTURE_EXPORT = 0;
const uint8_t DO_UPDATE_BUFFER_INFO = 1;
const uint8_t DO_STOP_TEXTURE_EXPORT = 2;
const uint8_t TARGET_SIZE = 3;

const uint8_t* g_data = nullptr;
size_t g_size = 0;
size_t g_pos;

/*
 * describe: get data from outside untrusted data(g_data) which size is according to sizeof(T)
 * tips: only support basic type
 */
template<class T>
T GetData()
{
    T object {};
    size_t objectSize = sizeof(object);
    if (g_data == nullptr || objectSize > g_size - g_pos) {
        return object;
    }
    errno_t ret = memcpy_s(&object, objectSize, g_data + g_pos, objectSize);
    if (ret != EOK) {
        return {};
    }
    g_pos += objectSize;
    return object;
}

bool Init(const uint8_t* data, size_t size)
{
    if (data == nullptr) {
        return false;
    }

    g_data = data;
    g_size = size;
    g_pos = 0;
    return true;
}
} // namespace

bool DoRSTextureExport()
{
    // test
    SurfaceId surfaceId = GetData<SurfaceId>();
    bool isRenderServiceNode = GetData<bool>();
    std::shared_ptr<RSNode> node = RSRootNode::Create(isRenderServiceNode);
    RSTextureExport text(node, surfaceId);
    return true;
}

bool DoUpdateBufferInfo()
{
    // test
    SurfaceId surfaceId = GetData<SurfaceId>();
    bool isRenderServiceNode = GetData<bool>();
    float x = GetData<float>();
    float y = GetData<float>();
    float width = GetData<float>();
    float height = GetData<float>();
    std::shared_ptr<RSNode> node = RSRootNode::Create(isRenderServiceNode);
    RSTextureExport text(node, surfaceId);
    text.virtualRootNode_ = RSRootNode::Create(false, true);
    text.UpdateBufferInfo(x, y, width, height);
    return true;
}

bool DoStopTextureExport()
{
    // test
    SurfaceId surfaceId = GetData<SurfaceId>();
    bool isRenderServiceNode = GetData<bool>();
    std::shared_ptr<RSNode> node = RSRootNode::Create(isRenderServiceNode);
    RSTextureExport text(node, surfaceId);
    text.StopTextureExport();
    return true;
}
} // namespace Rosen
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (!OHOS::Rosen::Init(data, size)) {
        return 0;
    }
    uint8_t tarpos = OHOS::Rosen::GetData<uint8_t>() % OHOS::Rosen::TARGET_SIZE;
    switch (tarpos) {
        case OHOS::Rosen::DO_RS_TEXTURE_EXPORT:
            OHOS::Rosen::DoRSTextureExport();
            break;
        case OHOS::Rosen::DO_UPDATE_BUFFER_INFO:
            OHOS::Rosen::DoUpdateBufferInfo();
            break;
        case OHOS::Rosen::DO_STOP_TEXTURE_EXPORT:
            OHOS::Rosen::DoStopTextureExport();
            break;
        default:
            return -1;
    }
    return 0;
}
