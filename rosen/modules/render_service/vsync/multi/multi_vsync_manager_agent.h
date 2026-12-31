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

#ifndef RS_MULTI_VSYNC_MANAGER_AGENT_H
#define RS_MULTI_VSYNC_MANAGER_AGENT_H

#include <map>
#include <memory>
#include "ivsync_manager.h"
#include "ivsync_manager_agent.h"

namespace OHOS {
namespace Rosen {

class RSMultiVsyncManager;

class RSMultiVsyncManagerAgent : public IVSyncManagerAgent {
public:
    RSMultiVsyncManagerAgent() = default;
    ~RSMultiVsyncManagerAgent() override = default;

    RSMultiVsyncManagerAgent(const RSMultiVsyncManagerAgent&) = delete;
    RSMultiVsyncManagerAgent& operator=(const RSMultiVsyncManagerAgent&) = delete;

    // Lifecycle & Internal helpers
    void Initialize(const sptr<RSMultiVsyncManager>& manager);
    void Uninitialize();

    // AppDistributor connection management (direct)
    sptr<VSyncConnection> CreateAppVsyncConnection(std::string name,
        const sptr<VSyncIConnectionToken>& token, uint64_t id, uint64_t windowNodeId) override;
    sptr<VSyncConnection> CreateAppVsyncConnection(std::string name,
        const sptr<VSyncIConnectionToken>& token, const VSyncConnParam& param) override;
    VsyncError AddAppVsyncConnection(const sptr<VSyncConnection>& connection, uint64_t windowNodeId) override;
    VsyncError AddAppVsyncConnection(const sptr<VSyncConnection>& connection,
        const VSyncConnParam& param) override;
    sptr<VSyncDistributor> GetVsyncAppDistributor(ScreenId screenId = INVALID_SCREEN_ID) override;
    VsyncError MigrateAppVsyncConnection(const sptr<VSyncConnection>& connection,
        ScreenId targetScreenId) override;

    // Controller
    VsyncError SetPhaseOffset(int64_t appPhaseOffset, int64_t phaseOffset,
        ScreenId screenId = INVALID_SCREEN_ID) override;

    // Generator
    void PrintGeneratorStatus(ScreenId screenId = INVALID_SCREEN_ID) override;
    int64_t GetVSyncPulse(ScreenId screenId = INVALID_SCREEN_ID) override;
    VsyncError ChangeGeneratorRefreshRateModel(
        const std::vector<ListenerData>& listenerData,
        uint32_t generatorRefreshRate,
        int64_t& rsVsyncCount,
        int64_t expectNextVsyncTime,
        ScreenId screenId = INVALID_SCREEN_ID) override;
    bool IsNeedAdaptiveAfterUpdateMode(ScreenId screenId = INVALID_SCREEN_ID) override;
    VsyncError SetVSyncMode(VSyncMode vsyncMode, ScreenId screenId = INVALID_SCREEN_ID) override;
    VsyncError SetVSyncMaxRefreshRate(uint32_t refreshRate, ScreenId screenId = INVALID_SCREEN_ID) override;
    VsyncError SetVSyncMaxTE(uint32_t maxTE, ScreenId screenId = INVALID_SCREEN_ID) override;
    VsyncError SetVSyncMaxTE144(uint32_t maxTE144, ScreenId screenId = INVALID_SCREEN_ID) override;
    VsyncError SetVSyncPhaseByPulseNum(int32_t phaseByPulseNum, ScreenId screenId = INVALID_SCREEN_ID) override;
    uint32_t GetVSyncMaxRefreshRate(ScreenId screenId = INVALID_SCREEN_ID) override;
    int64_t SetCurrentRefreshRate(
        uint32_t currRefreshRate, uint32_t lastRefreshRate,
        ScreenId screenId = INVALID_SCREEN_ID) override;
    bool DVSyncRateChanged(
        uint32_t currRefreshRate, bool& frameRateChanged, bool needChangeDssRefreshRate,
        ScreenId screenId = INVALID_SCREEN_ID) override;
    int64_t GetVSyncOffset(ScreenId screenId = INVALID_SCREEN_ID) override;

    // Distributor — RS Distributor — Non-DVSync
    void PrintConnectionsStatus(ScreenId screenId = INVALID_SCREEN_ID) override;
    bool IsVsyncRSDistributorExist(ScreenId screenId = INVALID_SCREEN_ID) override;
    uint64_t CheckVsyncReceivedAndGetRelTs(uint64_t timestamp, ScreenId screenId = INVALID_SCREEN_ID) override;
    void VsyncRSDistributorHandleTouchEvent(int32_t touchStatus, int32_t touchCnt,
        ScreenId screenId = INVALID_SCREEN_ID) override;
    void SetThermalFrameRateLimit(uint32_t frameRate, ScreenId screenId = INVALID_SCREEN_ID) override;
    uint32_t GetRefreshRate(ScreenId screenId = INVALID_SCREEN_ID) override;

    // Distributor — RS Distributor — DVSync-related
    void ForceRsDVsync(const std::string& sceneId, ScreenId screenId = INVALID_SCREEN_ID) override;
    void DVSyncUpdate(uint64_t dvsyncTime, uint64_t vsyncTime, ScreenId screenId = INVALID_SCREEN_ID) override;
    void SetTaskEndWithTime(uint64_t time, ScreenId screenId = INVALID_SCREEN_ID) override;
    void NotifyPackageEvent(const std::vector<std::string>& packageList,
        ScreenId screenId = INVALID_SCREEN_ID) override;
    void SetHardwareTaskNum(uint32_t num, ScreenId screenId = INVALID_SCREEN_ID) override;
    uint64_t GetRealTimeOffsetOfDvsync(int64_t time, int64_t& preTime, ScreenId screenId = INVALID_SCREEN_ID) override;
    void SetFrameIsRender(bool isRender, ScreenId screenId = INVALID_SCREEN_ID) override;
    int64_t GetUiCommandDelayTime(ScreenId screenId = INVALID_SCREEN_ID) override;
    void SetVSyncTimeUpdated(ScreenId screenId = INVALID_SCREEN_ID) override;
    bool NeedUpdateVSyncTime(int32_t& pid, ScreenId screenId = INVALID_SCREEN_ID) override;
    int64_t GetLastUpdateTime(ScreenId screenId = INVALID_SCREEN_ID) override;
    bool IsUiDvsyncOn(ScreenId screenId = INVALID_SCREEN_ID) override;
    bool GetWaitForDvsyncFrame(ScreenId screenId = INVALID_SCREEN_ID) override;
    void SetWaitForDvsyncFrame(bool wait, ScreenId screenId = INVALID_SCREEN_ID) override;
    bool DvsyncNeedSkipRsCommitDelay(ScreenId screenId = INVALID_SCREEN_ID) const override;

    // Distributor — App Distributor — Non-DVSync
    void SetBufferInfo(const BufferInfo& bufferInfo, ScreenId screenId = INVALID_SCREEN_ID) override;
    VsyncError SetQosVSyncAppRateByPidPublic(uint32_t pid, uint32_t rate, bool isSystemAnimateScene,
        ScreenId screenId = INVALID_SCREEN_ID) override;
    bool IsVsyncAppDistributorExist(ScreenId screenId = INVALID_SCREEN_ID) override;
    VsyncError SetQosVSyncRateByConnId(
        uint64_t connId, int32_t rate,
        ScreenId screenId = INVALID_SCREEN_ID) override;
    std::vector<uint64_t> GetSurfaceNodeLinkerIds(uint64_t windowNodeId) override;
    std::vector<uint64_t> GetVsyncNameLinkerIds(uint32_t pid, const std::string& name,
        ScreenId screenId = INVALID_SCREEN_ID) override;
    VsyncError SetVsyncRateDiscountLTPS(uint32_t pid, const std::string& name,
        uint32_t rateDiscount, ScreenId screenId = INVALID_SCREEN_ID) override;

    // Sampler
    void SetAdaptive(bool isAdaptive, ScreenId screenId = INVALID_SCREEN_ID) override;

private:
    sptr<VSyncGenerator> GetVsyncGenerator(ScreenId screenId = INVALID_SCREEN_ID) override;
    sptr<VSyncSampler> GetVsyncSampler(ScreenId screenId = INVALID_SCREEN_ID) override;

    sptr<IVSyncHandle> DoGetHandle(ScreenId screenId = INVALID_SCREEN_ID) const;
    sptr<IVSyncHandle> DoGetHandle(ScreenId screenId, VsyncError& error) const;

    wptr<RSMultiVsyncManager> manager_;
};

} // namespace Rosen
} // namespace OHOS

#endif // RS_MULTI_VSYNC_MANAGER_AGENT_H
