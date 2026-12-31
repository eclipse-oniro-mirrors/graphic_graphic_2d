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

#ifndef VSYNC_IVSYNC_MANAGER_AGENT_H
#define VSYNC_IVSYNC_MANAGER_AGENT_H

#include <cstdint>
#include <refbase.h>
#include <string>
#include <vector>
#include "vsync_distributor.h"
#include "vsync_sampler.h"
#include "screen_manager/screen_types.h"

namespace OHOS {
namespace Rosen {
class VSyncIConnectionToken;

struct ListenerData {
    std::vector<std::pair<uint64_t, uint32_t>> refreshRates;
    int32_t phaseByPulseNum = 0;
    bool isApp = true;
    bool isNeedUpdateAppOffset = false;
};

// IVSyncManagerAgent: global agent interface.
// Provides per-screen component accessors and IVSyncHandle equivalents with explicit ScreenId routing.
class IVSyncManagerAgent : public RefBase {
public:
    virtual ~IVSyncManagerAgent() = default;

    // AppDistributor connection management (direct)
    virtual sptr<VSyncConnection> CreateAppVsyncConnection(std::string name,
        const sptr<VSyncIConnectionToken>& token, uint64_t id, uint64_t windowNodeId) = 0;
    virtual sptr<VSyncConnection> CreateAppVsyncConnection(std::string name,
        const sptr<VSyncIConnectionToken>& token, const VSyncConnParam& param) = 0;
    virtual VsyncError AddAppVsyncConnection(const sptr<VSyncConnection>& connection, uint64_t windowNodeId) = 0;
    virtual VsyncError AddAppVsyncConnection(const sptr<VSyncConnection>& connection, const VSyncConnParam& param) = 0;
    virtual VsyncError MigrateAppVsyncConnection(const sptr<VSyncConnection>& connection,
        ScreenId targetScreenId) = 0;

    // Controller
    virtual VsyncError SetPhaseOffset(
        int64_t appPhaseOffset,
        int64_t phaseOffset,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;

    // Generator
    virtual void PrintGeneratorStatus(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual int64_t GetVSyncPulse(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual VsyncError ChangeGeneratorRefreshRateModel(
        const std::vector<ListenerData>& listenerData,
        uint32_t generatorRefreshRate,
        int64_t& rsVsyncCount,
        int64_t expectNextVsyncTime,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual bool IsNeedAdaptiveAfterUpdateMode(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual VsyncError SetVSyncMode(VSyncMode vsyncMode, ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual VsyncError SetVSyncMaxRefreshRate(uint32_t refreshRate, ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual VsyncError SetVSyncMaxTE(uint32_t maxTE, ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual VsyncError SetVSyncMaxTE144(uint32_t maxTE144, ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual VsyncError SetVSyncPhaseByPulseNum(int32_t phaseByPulseNum, ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual uint32_t GetVSyncMaxRefreshRate(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual int64_t SetCurrentRefreshRate(
        uint32_t currRefreshRate, uint32_t lastRefreshRate,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual bool DVSyncRateChanged(
        uint32_t currRefreshRate, bool& frameRateChanged, bool needChangeDssRefreshRate,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual int64_t GetVSyncOffset(ScreenId screenId = INVALID_SCREEN_ID) = 0;

    // Distributor — RS Distributor — Non-DVSync
    virtual void PrintConnectionsStatus(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual bool IsVsyncRSDistributorExist(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual uint64_t CheckVsyncReceivedAndGetRelTs(uint64_t timestamp,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual void VsyncRSDistributorHandleTouchEvent(int32_t touchStatus, int32_t touchCnt,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual void SetThermalFrameRateLimit(uint32_t frameRate,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual uint32_t GetRefreshRate(ScreenId screenId = INVALID_SCREEN_ID) = 0;

    // Distributor — RS Distributor — DVSync-related
    virtual void ForceRsDVsync(const std::string& sceneId,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual void DVSyncUpdate(uint64_t dvsyncTime, uint64_t vsyncTime,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual void SetTaskEndWithTime(uint64_t time,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual void NotifyPackageEvent(const std::vector<std::string>& packageList,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual void SetHardwareTaskNum(uint32_t num,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual uint64_t GetRealTimeOffsetOfDvsync(int64_t time, int64_t& preTime,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual void SetFrameIsRender(bool isRender,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual int64_t GetUiCommandDelayTime(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual void SetVSyncTimeUpdated(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual bool NeedUpdateVSyncTime(int32_t& pid,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual int64_t GetLastUpdateTime(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual bool IsUiDvsyncOn(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual bool GetWaitForDvsyncFrame(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual void SetWaitForDvsyncFrame(bool wait,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual bool DvsyncNeedSkipRsCommitDelay(ScreenId screenId = INVALID_SCREEN_ID) const = 0;

    // Distributor — App Distributor — Non-DVSync
    virtual sptr<VSyncDistributor> GetVsyncAppDistributor(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual void SetBufferInfo(const BufferInfo& bufferInfo,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual VsyncError SetQosVSyncAppRateByPidPublic(uint32_t pid, uint32_t rate, bool isSystemAnimateScene,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual bool IsVsyncAppDistributorExist(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual VsyncError SetQosVSyncRateByConnId(uint64_t connId, int32_t rate,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual std::vector<uint64_t> GetSurfaceNodeLinkerIds(uint64_t windowNodeId) = 0;
    virtual std::vector<uint64_t> GetVsyncNameLinkerIds(uint32_t pid, const std::string& name,
        ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual VsyncError SetVsyncRateDiscountLTPS(uint32_t pid, const std::string& name,
        uint32_t rateDiscount, ScreenId screenId = INVALID_SCREEN_ID) = 0;

    // Sampler
    virtual void SetAdaptive(bool isAdaptive, ScreenId screenId = INVALID_SCREEN_ID) = 0;

private:
    friend sptr<VSyncGenerator> CreateVSyncGenerator(ScreenId screenId);
    friend sptr<VSyncSampler> CreateVSyncSampler(ScreenId screenId);
    virtual sptr<VSyncGenerator> GetVsyncGenerator(ScreenId screenId = INVALID_SCREEN_ID) = 0;
    virtual sptr<VSyncSampler> GetVsyncSampler(ScreenId screenId = INVALID_SCREEN_ID) = 0;
};

// IVSyncHandle: per-screen business interface.
// All methods are inherently scoped to a specific screen; no screenId parameter needed.
class IVSyncHandle : public RefBase {
public:
    virtual ~IVSyncHandle() = default;

    // Controller
    virtual VsyncError SetPhaseOffset(int64_t appPhaseOffset, int64_t phaseOffset) = 0;

    // Generator
    virtual void PrintGeneratorStatus() = 0;
    virtual int64_t GetVSyncPulse() = 0;
    virtual VsyncError ChangeGeneratorRefreshRateModel(
        const std::vector<ListenerData>& listenerData,
        uint32_t generatorRefreshRate,
        int64_t& rsVsyncCount,
        int64_t expectNextVsyncTime) = 0;
    virtual bool IsNeedAdaptiveAfterUpdateMode() = 0;
    virtual VsyncError SetVSyncMode(VSyncMode vsyncMode) = 0;
    virtual VsyncError SetVSyncMaxRefreshRate(uint32_t refreshRate) = 0;
    virtual VsyncError SetVSyncMaxTE(uint32_t maxTE) = 0;
    virtual VsyncError SetVSyncMaxTE144(uint32_t maxTE144) = 0;
    virtual VsyncError SetVSyncPhaseByPulseNum(int32_t phaseByPulseNum) = 0;
    virtual uint32_t GetVSyncMaxRefreshRate() = 0;
    virtual int64_t SetCurrentRefreshRate(uint32_t currRefreshRate, uint32_t lastRefreshRate) = 0;
    virtual bool DVSyncRateChanged(uint32_t currRefreshRate, bool& frameRateChanged,
        bool needChangeDssRefreshRate) = 0;
    virtual int64_t GetVSyncOffset() = 0;

    // Distributor — RS Distributor — Non-DVSync
    virtual void PrintConnectionsStatus() = 0;
    virtual bool IsVsyncRSDistributorExist() = 0;
    virtual uint64_t CheckVsyncReceivedAndGetRelTs(uint64_t timestamp) = 0;
    virtual void VsyncRSDistributorHandleTouchEvent(int32_t touchStatus, int32_t touchCnt) = 0;
    virtual void SetThermalFrameRateLimit(uint32_t frameRate) = 0;
    virtual uint32_t GetRefreshRate() = 0;

    // Distributor — RS Distributor — DVSync-related
    virtual void ForceRsDVsync(const std::string& sceneId) = 0;
    virtual void DVSyncUpdate(uint64_t dvsyncTime, uint64_t vsyncTime) = 0;
    virtual void SetTaskEndWithTime(uint64_t time) = 0;
    virtual void NotifyPackageEvent(const std::vector<std::string>& packageList) = 0;
    virtual void SetHardwareTaskNum(uint32_t num) = 0;
    virtual uint64_t GetRealTimeOffsetOfDvsync(int64_t time, int64_t& preTime) = 0;
    virtual void SetFrameIsRender(bool isRender) = 0;
    virtual int64_t GetUiCommandDelayTime() = 0;
    virtual void SetVSyncTimeUpdated() = 0;
    virtual bool NeedUpdateVSyncTime(int32_t& pid) = 0;
    virtual int64_t GetLastUpdateTime() = 0;
    virtual bool IsUiDvsyncOn() = 0;
    virtual bool GetWaitForDvsyncFrame() = 0;
    virtual void SetWaitForDvsyncFrame(bool wait) = 0;
    virtual bool DvsyncNeedSkipRsCommitDelay() const = 0;

    // Distributor — App Distributor — Non-DVSync
    virtual void SetBufferInfo(const BufferInfo& bufferInfo) = 0;
    virtual VsyncError SetQosVSyncAppRateByPidPublic(uint32_t pid, uint32_t rate, bool isSystemAnimateScene) = 0;
    virtual bool IsVsyncAppDistributorExist() = 0;
    virtual VsyncError SetQosVSyncRateByConnId(uint64_t connId, int32_t rate) = 0;
    virtual std::vector<uint64_t> GetVsyncNameLinkerIds(uint32_t pid, const std::string& name) = 0;
    virtual VsyncError SetVsyncRateDiscountLTPS(uint32_t pid, const std::string& name,
        uint32_t rateDiscount) = 0;

    // Sampler
    virtual void SetAdaptive(bool isAdaptive) = 0;
};

} // namespace Rosen
} // namespace OHOS

#endif // VSYNC_IVSYNC_MANAGER_AGENT_H
