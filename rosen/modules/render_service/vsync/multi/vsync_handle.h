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

#ifndef RS_VSYNC_CHAIN_H
#define RS_VSYNC_CHAIN_H

#include <atomic>
#include <memory>
#include <refbase.h>
#include "ivsync_manager_agent.h"
#include "vsync_generator.h"
#include "vsync_distributor.h"
#include "vsync_sampler.h"
#include "vsync_controller.h"
#include "screen_manager/screen_types.h"

namespace OHOS {
namespace Rosen {

// RSVsyncHandle: per-screen VSync handle.
// Aggregates generator, sampler, controllers and distributors.
// Also implements IVSyncHandle so it can be returned directly as a per-screen business handle.
class RSVsyncHandle : public IVSyncHandle {
public:
    explicit RSVsyncHandle(ScreenId screenId = INVALID_SCREEN_ID);
    ~RSVsyncHandle() override;

    RSVsyncHandle(const RSVsyncHandle&) = delete;
    RSVsyncHandle& operator=(const RSVsyncHandle&) = delete;

    bool Init(DVSyncFeatureParam param);
    // Unregisters callbacks that may outlive this handle (e.g. sampler lambdas posting
    // raw-this tasks to the RS main thread handler). Call before releasing the handle.
    void Destroy();
    ScreenId GetScreenId() const;

    // IVSyncHandle overrides
    // Controller
    VsyncError SetPhaseOffset(int64_t appPhaseOffset, int64_t phaseOffset) override;

    // Generator
    void PrintGeneratorStatus() override;
    int64_t GetVSyncPulse() override;
    VsyncError ChangeGeneratorRefreshRateModel(
        const std::vector<ListenerData>& listenerData,
        uint32_t generatorRefreshRate,
        int64_t& rsVsyncCount,
        int64_t expectNextVsyncTime) override;
    bool IsNeedAdaptiveAfterUpdateMode() override;
    VsyncError SetVSyncMode(VSyncMode vsyncMode) override;
    VsyncError SetVSyncMaxRefreshRate(uint32_t refreshRate) override;
    VsyncError SetVSyncMaxTE(uint32_t maxTE) override;
    VsyncError SetVSyncMaxTE144(uint32_t maxTE144) override;
    VsyncError SetVSyncPhaseByPulseNum(int32_t phaseByPulseNum) override;
    uint32_t GetVSyncMaxRefreshRate() override;
    int64_t SetCurrentRefreshRate(uint32_t currRefreshRate, uint32_t lastRefreshRate) override;
    bool DVSyncRateChanged(uint32_t currRefreshRate, bool& frameRateChanged,
        bool needChangeDssRefreshRate) override;
    int64_t GetVSyncOffset() override;

    // Distributor — RS Distributor — Non-DVSync
    void PrintConnectionsStatus() override;
    bool IsVsyncRSDistributorExist() override;
    uint64_t CheckVsyncReceivedAndGetRelTs(uint64_t timestamp) override;
    void VsyncRSDistributorHandleTouchEvent(int32_t touchStatus, int32_t touchCnt) override;
    void SetThermalFrameRateLimit(uint32_t frameRate) override;
    uint32_t GetRefreshRate() override;

    // Distributor — RS Distributor — DVSync-related
    void ForceRsDVsync(const std::string& sceneId) override;
    void DVSyncUpdate(uint64_t dvsyncTime, uint64_t vsyncTime) override;
    void SetTaskEndWithTime(uint64_t time) override;
    void NotifyPackageEvent(const std::vector<std::string>& packageList) override;
    void SetHardwareTaskNum(uint32_t num) override;
    uint64_t GetRealTimeOffsetOfDvsync(int64_t time, int64_t& preTime) override;
    void SetFrameIsRender(bool isRender) override;
    int64_t GetUiCommandDelayTime() override;
    void SetVSyncTimeUpdated() override;
    bool NeedUpdateVSyncTime(int32_t& pid) override;
    int64_t GetLastUpdateTime() override;
    bool IsUiDvsyncOn() override;
    bool GetWaitForDvsyncFrame() override;
    void SetWaitForDvsyncFrame(bool wait) override;
    bool DvsyncNeedSkipRsCommitDelay() const override;

    // Distributor — App Distributor — Non-DVSync
    void SetBufferInfo(const BufferInfo& bufferInfo) override;
    VsyncError SetQosVSyncAppRateByPidPublic(
        uint32_t pid, uint32_t rate, bool isSystemAnimateScene) override;
    bool IsVsyncAppDistributorExist() override;
    VsyncError SetQosVSyncRateByConnId(uint64_t connId, int32_t rate) override;
    std::vector<uint64_t> GetVsyncNameLinkerIds(uint32_t pid, const std::string& name) override;
    VsyncError SetVsyncRateDiscountLTPS(uint32_t pid, const std::string& name,
        uint32_t rateDiscount) override;

    sptr<VSyncGenerator> GetVsyncGenerator() const;
    sptr<VSyncSampler> GetVsyncSampler() const;

    // Sampler
    void SetAdaptive(bool isAdaptive) override;

    sptr<VSyncController> GetVsyncRSController() const;
    sptr<VSyncController> GetVsyncAppController() const;
    sptr<VSyncDistributor> GetVsyncRSDistributor() const;
    sptr<VSyncDistributor> GetVsyncAppDistributor() const;

private:
    void InitVsyncGeneratorFromHgm();

    ScreenId screenId_ = INVALID_SCREEN_ID;
    sptr<VSyncSampler> vsyncSampler_;
    sptr<VSyncGenerator> vsyncGenerator_;
    sptr<VSyncController> rsVSyncController_;
    sptr<VSyncController> appVSyncController_;
    sptr<VSyncDistributor> rsVSyncDistributor_;
    sptr<VSyncDistributor> appVSyncDistributor_;
    std::atomic<bool> waitForDVSyncFrame_ = false;
};

} // namespace Rosen
} // namespace OHOS

#endif // RS_VSYNC_CHAIN_H
