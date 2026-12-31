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

#ifndef RS_VSYNC_MANAGER_AGENT_H
#define RS_VSYNC_MANAGER_AGENT_H

#include "vsync_generator.h"
#include "vsync_distributor.h"
#include "vsync_iconnection_token.h"
#include "ivsync_manager_agent.h"

namespace OHOS {
namespace Rosen {

class RSVsyncManager;

class RSVsyncManagerAgent : public IVSyncManagerAgent {
public:
    RSVsyncManagerAgent(sptr<VSyncGenerator> vsyncGenerator, sptr<VSyncDistributor> rsVsyncDistributor,
        sptr<VSyncDistributor> appVSyncDistributor);
    ~RSVsyncManagerAgent();

    void Initialize(const sptr<RSVsyncManager>& manager);
    void Uninitialize();

    // AppDistributor connection management (direct)
    sptr<VSyncConnection> CreateAppVsyncConnection(std::string name,
        const sptr<VSyncIConnectionToken>& token, uint64_t id, uint64_t windowNodeId);
    sptr<VSyncConnection> CreateAppVsyncConnection(std::string name,
        const sptr<VSyncIConnectionToken>& token, const VSyncConnParam& param);
    VsyncError AddAppVsyncConnection(const sptr<VSyncConnection>& connection, uint64_t windowNodeId);
    VsyncError AddAppVsyncConnection(const sptr<VSyncConnection>& connection, const VSyncConnParam& param);
    VsyncError MigrateAppVsyncConnection(const sptr<VSyncConnection>& connection, ScreenId targetScreenId);

    // Controller
    VsyncError SetPhaseOffset(
        int64_t appPhaseOffset, int64_t phaseOffset,
        ScreenId screenId = INVALID_SCREEN_ID);

    // Generator
    void PrintGeneratorStatus(ScreenId screenId = INVALID_SCREEN_ID);
    int64_t GetVSyncPulse(ScreenId screenId = INVALID_SCREEN_ID);
    VsyncError ChangeGeneratorRefreshRateModel(
        const std::vector<ListenerData>& listenerData,
        uint32_t generatorRefreshRate,
        int64_t& rsVsyncCount,
        int64_t expectNextVsyncTime,
        ScreenId screenId = INVALID_SCREEN_ID);
    bool IsNeedAdaptiveAfterUpdateMode(ScreenId screenId = INVALID_SCREEN_ID);
    VsyncError SetVSyncMode(VSyncMode vsyncMode, ScreenId screenId = INVALID_SCREEN_ID);
    VsyncError SetVSyncMaxRefreshRate(uint32_t refreshRate, ScreenId screenId = INVALID_SCREEN_ID);
    VsyncError SetVSyncMaxTE(uint32_t maxTE, ScreenId screenId = INVALID_SCREEN_ID);
    VsyncError SetVSyncMaxTE144(uint32_t maxTE144, ScreenId screenId = INVALID_SCREEN_ID);
    VsyncError SetVSyncPhaseByPulseNum(int32_t phaseByPulseNum, ScreenId screenId = INVALID_SCREEN_ID);
    uint32_t GetVSyncMaxRefreshRate(ScreenId screenId = INVALID_SCREEN_ID);
    int64_t SetCurrentRefreshRate(
        uint32_t currRefreshRate, uint32_t lastRefreshRate,
        ScreenId screenId = INVALID_SCREEN_ID);
    bool DVSyncRateChanged(
        uint32_t currRefreshRate, bool& frameRateChanged, bool needChangeDssRefreshRate,
        ScreenId screenId = INVALID_SCREEN_ID);
    int64_t GetVSyncOffset(ScreenId screenId = INVALID_SCREEN_ID);

    // Distributor — RS Distributor — Non-DVSync
    void PrintConnectionsStatus(ScreenId screenId = INVALID_SCREEN_ID);
    bool IsVsyncRSDistributorExist(ScreenId screenId = INVALID_SCREEN_ID);
    uint64_t CheckVsyncReceivedAndGetRelTs(uint64_t timestamp, ScreenId screenId = INVALID_SCREEN_ID);
    void VsyncRSDistributorHandleTouchEvent(int32_t touchStatus, int32_t touchCnt,
        ScreenId screenId = INVALID_SCREEN_ID);
    void SetThermalFrameRateLimit(uint32_t frameRate, ScreenId screenId = INVALID_SCREEN_ID);
    uint32_t GetRefreshRate(ScreenId screenId = INVALID_SCREEN_ID);

    // Distributor — RS Distributor — DVSync-related
    void ForceRsDVsync(const std::string& sceneId, ScreenId screenId = INVALID_SCREEN_ID);
    void DVSyncUpdate(uint64_t dvsyncTime, uint64_t vsyncTime, ScreenId screenId = INVALID_SCREEN_ID);
    void SetTaskEndWithTime(uint64_t time, ScreenId screenId = INVALID_SCREEN_ID);
    void NotifyPackageEvent(const std::vector<std::string>& packageList, ScreenId screenId = INVALID_SCREEN_ID);
    void SetHardwareTaskNum(uint32_t num, ScreenId screenId = INVALID_SCREEN_ID);
    uint64_t GetRealTimeOffsetOfDvsync(int64_t time, int64_t& preTime, ScreenId screenId = INVALID_SCREEN_ID);
    void SetFrameIsRender(bool isRender, ScreenId screenId = INVALID_SCREEN_ID);
    int64_t GetUiCommandDelayTime(ScreenId screenId = INVALID_SCREEN_ID);
    void SetVSyncTimeUpdated(ScreenId screenId = INVALID_SCREEN_ID);
    bool NeedUpdateVSyncTime(int32_t& pid, ScreenId screenId = INVALID_SCREEN_ID);
    int64_t GetLastUpdateTime(ScreenId screenId = INVALID_SCREEN_ID);
    bool IsUiDvsyncOn(ScreenId screenId = INVALID_SCREEN_ID);
    bool GetWaitForDvsyncFrame(ScreenId screenId = INVALID_SCREEN_ID);
    void SetWaitForDvsyncFrame(bool wait, ScreenId screenId = INVALID_SCREEN_ID);
    bool DvsyncNeedSkipRsCommitDelay(ScreenId screenId = INVALID_SCREEN_ID) const;

    // Distributor — App Distributor — Non-DVSync
    sptr<VSyncDistributor> GetVsyncAppDistributor(ScreenId screenId = INVALID_SCREEN_ID);
    void SetBufferInfo(const BufferInfo& bufferInfo, ScreenId screenId = INVALID_SCREEN_ID);
    VsyncError SetQosVSyncAppRateByPidPublic(uint32_t pid, uint32_t rate, bool isSystemAnimateScene,
        ScreenId screenId = INVALID_SCREEN_ID);
    bool IsVsyncAppDistributorExist(ScreenId screenId = INVALID_SCREEN_ID);
    VsyncError SetQosVSyncRateByConnId(
        uint64_t connId, int32_t rate,
        ScreenId screenId = INVALID_SCREEN_ID);
    std::vector<uint64_t> GetSurfaceNodeLinkerIds(uint64_t windowNodeId);
    std::vector<uint64_t> GetVsyncNameLinkerIds(uint32_t pid, const std::string& name,
        ScreenId screenId = INVALID_SCREEN_ID);
    VsyncError SetVsyncRateDiscountLTPS(uint32_t pid, const std::string& name,
        uint32_t rateDiscount, ScreenId screenId = INVALID_SCREEN_ID);

    // Sampler
    void SetAdaptive(bool isAdaptive, ScreenId screenId = INVALID_SCREEN_ID);

private:
    sptr<VSyncGenerator> GetVsyncGenerator(ScreenId screenId = INVALID_SCREEN_ID);
    sptr<VSyncSampler> GetVsyncSampler(ScreenId screenId = INVALID_SCREEN_ID);

    sptr<VSyncGenerator> vsyncGenerator_ = nullptr;
    sptr<VSyncDistributor> rsVsyncDistributor_ = nullptr;
    sptr<VSyncDistributor> appVSyncDistributor_ = nullptr;
    wptr<RSVsyncManager> manager_;
    std::atomic<bool> waitForDVSyncFrame_ = false;
};
} // namespace Rosen
} // namespace OHOS
#endif