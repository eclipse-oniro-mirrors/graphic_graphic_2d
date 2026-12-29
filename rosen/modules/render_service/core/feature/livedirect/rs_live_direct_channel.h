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

#ifndef RS_LIVE_DIRECT_CHANNEL_H
#define RS_LIVE_DIRECT_CHANNEL_H

#include <atomic>
#include <memory>
#include <mutex>

#include <iconsumer_surface.h>

#include "common/rs_common_def.h"
#include "feature/livedirect/rs_live_direct_types.h"
#include "feature/livedirect/rs_live_direct_listener.h"

namespace OHOS {
namespace Rosen {

class RSLiveDirectChannel : public std::enable_shared_from_this<RSLiveDirectChannel> {
public:
    RSLiveDirectChannel(ScreenId screenId, const RSLiveDirectConfig& config);
    ~RSLiveDirectChannel();

    // Disable copy
    RSLiveDirectChannel(const RSLiveDirectChannel&) = delete;
    RSLiveDirectChannel& operator=(const RSLiveDirectChannel&) = delete;

    int32_t Init();
    void Destroy();

    sptr<Surface> GetProducerSurface() const;
    sptr<IConsumerSurface> GetConsumerSurface() const;
    RSLiveDirectState GetState() const;
    RSLiveDirectConfig GetConfig() const;
    ScreenId GetScreenId() const;
    void SetRotation(int32_t rotation);

private:
    ScreenId screenId_;
    RSLiveDirectConfig config_;
    mutable std::mutex configMutex_;
    std::atomic<RSLiveDirectState> state_{RSLiveDirectState::STATE_IDLE};

    sptr<IConsumerSurface> consumer_ = nullptr;
    sptr<Surface> producerSurface_ = nullptr;
    sptr<RSLiveDirectListener> listener_ = nullptr;
};

} // namespace Rosen
} // namespace OHOS

#endif // RS_LIVE_DIRECT_CHANNEL_H
