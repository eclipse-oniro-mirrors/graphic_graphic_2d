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

#ifndef RS_LIVE_DIRECT_LISTENER_H
#define RS_LIVE_DIRECT_LISTENER_H

#include <memory>

#include <ibuffer_consumer_listener.h>

#include "common/rs_common_def.h"

namespace OHOS {
namespace Rosen {

class RSLiveDirectChannel;

class RSLiveDirectListener : public IBufferConsumerListener {
public:
    explicit RSLiveDirectListener(std::weak_ptr<RSLiveDirectChannel> channel);
    ~RSLiveDirectListener() override = default;

    void OnBufferAvailable() override;

private:
    std::weak_ptr<RSLiveDirectChannel> channel_;
};

} // namespace Rosen
} // namespace OHOS

#endif // RS_LIVE_DIRECT_LISTENER_H
