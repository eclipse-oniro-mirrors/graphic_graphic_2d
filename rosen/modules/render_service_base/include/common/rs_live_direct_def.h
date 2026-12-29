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

#ifndef RS_LIVE_DIRECT_DEF_H
#define RS_LIVE_DIRECT_DEF_H

#include <cstdint>

namespace OHOS {
namespace Rosen {

// Live direct error codes. Shared across client/base/service layers.
constexpr int32_t LIVE_DIRECT_ERR_OK = 0;
constexpr int32_t LIVE_DIRECT_ERR_INVALID_ARG = -1;
constexpr int32_t LIVE_DIRECT_ERR_ALREADY_ACTIVE = -2;
constexpr int32_t LIVE_DIRECT_ERR_NOT_ACTIVE = -3;
constexpr int32_t LIVE_DIRECT_ERR_CONSUMER_CREATE_FAILED = -4;
constexpr int32_t LIVE_DIRECT_ERR_LISTENER_REGISTER_FAILED = -5;
constexpr int32_t LIVE_DIRECT_ERR_PRODUCER_CREATE_FAILED = -6;
constexpr int32_t LIVE_DIRECT_ERR_SERVICE_UNAVAILABLE = -7;

// Default buffer queue size for live direct channel.
constexpr uint32_t LIVE_DIRECT_DEFAULT_QUEUE_SIZE = 4;

// Default pixel format for live direct buffer — RGBA_8888 (GRAPHIC_PIXEL_FMT_RGBA_8888 = 12).
// Producers that need a different format (e.g. NV12 for video decoders) can override this
// via RSLiveDirectConfig.pixelFormat.
constexpr int32_t LIVE_DIRECT_DEFAULT_PIXEL_FORMAT = 12; // GRAPHIC_PIXEL_FMT_RGBA_8888

// Live direct channel configuration. Shared across client/base/service layers.
// Client fills business fields (width/height/pixelFormat/colorSpace/rotation);
// queueSize/usage default to sane values but can be overridden by client.
// rotation: ScreenRotation enum value (0=ROTATION_0, 1=ROTATION_90, 2=ROTATION_180, 3=ROTATION_270),
// maps directly to GraphicTransformType.
struct RSLiveDirectConfig {
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t queueSize = LIVE_DIRECT_DEFAULT_QUEUE_SIZE;
    uint64_t usage = 0;
    int32_t pixelFormat = LIVE_DIRECT_DEFAULT_PIXEL_FORMAT;
    int32_t colorSpace = 0;
    int32_t rotation = 0;
    uint32_t refreshRate = 0;
};

} // namespace Rosen
} // namespace OHOS

#endif // RS_LIVE_DIRECT_DEF_H
