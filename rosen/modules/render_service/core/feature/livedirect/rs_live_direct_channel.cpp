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

#include "feature/livedirect/rs_live_direct_channel.h"

#include "platform/common/rs_log.h"
#include "screen_manager/rs_screen_manager.h"
#include "rs_trace.h"

namespace OHOS {
namespace Rosen {

RSLiveDirectChannel::RSLiveDirectChannel(ScreenId screenId, const RSLiveDirectConfig& config)
    : screenId_(screenId), config_(config)
{}

RSLiveDirectChannel::~RSLiveDirectChannel()
{
    Destroy();
}

int32_t RSLiveDirectChannel::Init()
{
    if (state_.load() != RSLiveDirectState::STATE_IDLE) {
        RS_LOGE("RSLiveDirectChannel::Init failed, state is not IDLE, screenId:%{public}" PRIu64, screenId_);
        return LIVE_DIRECT_ERR_ALREADY_ACTIVE;
    }

    consumer_ = IConsumerSurface::Create("LiveDirectConsumer");
    if (consumer_ == nullptr) {
        RS_LOGE("RSLiveDirectChannel::Init create consumer surface failed, screenId:%{public}" PRIu64, screenId_);
        return LIVE_DIRECT_ERR_CONSUMER_CREATE_FAILED;
    }

    listener_ = new RSLiveDirectListener(shared_from_this());
    sptr<IBufferConsumerListener> baseListener = listener_;
    SurfaceError ret = consumer_->RegisterConsumerListener(baseListener);
    if (ret != SURFACE_ERROR_OK) {
        RS_LOGE("RSLiveDirectChannel::Init RegisterConsumerListener failed, screenId:%{public}" PRIu64, screenId_);
        consumer_ = nullptr;
        listener_ = nullptr;
        return LIVE_DIRECT_ERR_LISTENER_REGISTER_FAILED;
    }

    auto producer = consumer_->GetProducer();
    producerSurface_ = Surface::CreateSurfaceAsProducer(producer);
    if (producerSurface_ == nullptr) {
        RS_LOGE("RSLiveDirectChannel::Init CreateSurfaceAsProducer failed, screenId:%{public}" PRIu64, screenId_);
        consumer_->UnregisterConsumerListener();
        consumer_ = nullptr;
        listener_ = nullptr;
        return LIVE_DIRECT_ERR_PRODUCER_CREATE_FAILED;
    }

    // config_ is only mutated by SetRotation, which runs after Init() has published the channel,
    // so reading it here needs no lock.
    const RSLiveDirectConfig& cfg = config_;
    producerSurface_->SetQueueSize(cfg.queueSize);
    // Use SetWindowConfig* so producers using NativeWindowRequestBuffer pick up these defaults.
    // rotation is applied at layer composition time in CreateLiveDirectLayer, not here.
    producerSurface_->SetWindowConfigWidthAndHeight(
        static_cast<int32_t>(cfg.width), static_cast<int32_t>(cfg.height));
    producerSurface_->SetWindowConfigFormat(cfg.pixelFormat);
    if (cfg.colorSpace != 0) {
        auto gamut = static_cast<GraphicColorGamut>(cfg.colorSpace);
        RS_TRACE_NAME_FMT("LiveDirect::Init colorSpace screenId=%" PRIu64
            " gamut=%d", screenId_, cfg.colorSpace);
        producerSurface_->SetWindowConfigColorGamut(gamut);
    }
    if (cfg.usage != 0) {
        producerSurface_->SetDefaultUsage(cfg.usage);
    }

    state_.store(RSLiveDirectState::STATE_ACTIVE);
    RS_LOGI("RSLiveDirectChannel::Init success, screenId:%{public}" PRIu64, screenId_);
    return LIVE_DIRECT_ERR_OK;
}

void RSLiveDirectChannel::Destroy()
{
    RSLiveDirectState expected = RSLiveDirectState::STATE_ACTIVE;
    if (!state_.compare_exchange_strong(expected, RSLiveDirectState::STATE_EXITING)) {
        // Already IDLE or EXITING, nothing to do
        return;
    }

    if (consumer_ != nullptr) {
        consumer_->UnregisterConsumerListener();
    }

    producerSurface_ = nullptr;
    listener_ = nullptr;
    consumer_ = nullptr;

    state_.store(RSLiveDirectState::STATE_IDLE);
    RS_LOGI("RSLiveDirectChannel::Destroy success, screenId:%{public}" PRIu64, screenId_);
}

sptr<Surface> RSLiveDirectChannel::GetProducerSurface() const
{
    return producerSurface_;
}

sptr<IConsumerSurface> RSLiveDirectChannel::GetConsumerSurface() const
{
    return consumer_;
}

RSLiveDirectState RSLiveDirectChannel::GetState() const
{
    return state_.load();
}

RSLiveDirectConfig RSLiveDirectChannel::GetConfig() const
{
    std::lock_guard<std::mutex> lock(configMutex_);
    return config_;
}

ScreenId RSLiveDirectChannel::GetScreenId() const
{
    return screenId_;
}

void RSLiveDirectChannel::SetRotation(int32_t rotation)
{
    std::lock_guard<std::mutex> lock(configMutex_);
    config_.rotation = rotation;
    RS_LOGI("RSLiveDirectChannel::SetRotation success, screenId:%{public}" PRIu64 " rotation:%{public}d",
        screenId_, rotation);
}

} // namespace Rosen
} // namespace OHOS
