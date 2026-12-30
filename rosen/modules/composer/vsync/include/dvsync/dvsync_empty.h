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

#ifndef VSYNC_DVSYNC_EMPTY_H
#define VSYNC_DVSYNC_EMPTY_H

#include "idvsync.h"

namespace OHOS {
namespace Rosen {

class DVSyncEmpty : public IDVSync {
public:
    bool IsInitialized() const override;

    // Initialization
    bool SetDistributor(bool isRs, const sptr<VSyncDistributor>& distributor) override;
    void InitDvsyncController(const sptr<VSyncGenerator>& gen, int64_t offset,
                              sptr<VSyncController>& controller) override;

    // Connection management
    void SetConnection(bool isRs, const sptr<VSyncConnection>& connection) override;

    // VSync event callbacks
    void RecordVSync(const sptr<VSyncDistributor>& distributor, int64_t now, int64_t period,
                     uint32_t refreshRate, bool isDVSyncController) override;
    void RecordEnableVsync(const sptr<VSyncDistributor>& distributor) override;
    void RecordRNV(const sptr<VSyncConnection>& connection, const std::string& fromWhom,
                   VSyncMode vsyncMode, int64_t lastVSyncTS, int64_t requestVsyncTime) override;
    void DisableVSync(const sptr<VSyncDistributor>& distributor) override;

    // DVSync algorithm interfaces (called by Distributor)
    bool NeedSkipAndUpdateTs(const sptr<VSyncConnection>& connection, int64_t& timeStamp) override;
    bool NeedSkipUi(const sptr<VSyncConnection>& connection) override;
    bool NeedPreexecuteAndUpdateTs(const sptr<VSyncConnection>& connection, int64_t& timeStamp,
                                   int64_t& period) override;
    bool NeedSkipRsCommitDelay() override;
    bool NeedUpdateVSyncTime(int32_t& pid) override;
    void SetVSyncTimeUpdated() override;
    int64_t GetLastUpdateTime() override;
    void DVSyncUpdate(uint64_t dvsyncTime, uint64_t vsyncTime) override;
    void ForceRsDVsync(const std::string& sceneId) override;
    int64_t GetUiCommandDelayTime() override;
    void SetHardwareTaskNum(uint32_t num) override;
    void SetPhysicalScreenNum(uint32_t num) override;
    void SetTaskEndWithTime(uint64_t time) override;
    void UpdatePendingReferenceTime(int64_t& timeStamp) override;
    uint64_t GetRealTimeOffsetOfDvsync(int64_t time, int64_t& preTime) override;
    uint64_t CheckVsyncReceivedAndGetRelTs(uint64_t timestamp) override;
    int64_t GetOccurPeriod() override;
    uint32_t GetOccurRefreshRate() override;
    int64_t GetVsyncCount(int64_t& vsyncCount) override;
    void NotifyPackageEvent(const std::vector<std::string>& packageList) override;
    void HandleTouchEvent(int32_t touchStatus, int32_t touchCnt) override;
    bool SetBufferInfo(uint64_t id, const std::string& name, int32_t queueSize,
                       int32_t bufferCount, int64_t lastConsumeTime) override;
    void GetConnectionApp(sptr<VSyncConnection>& connection) override;
    void GetVSyncConnectionApp(sptr<VSyncConnection>& connection) override;

    // App DVSync
    bool IsAppDVSyncOn() override;
    bool IsAppRequested() override;
    bool SetAppRequestedStatus(const sptr<VSyncConnection>& connection, bool isAppRequested) override;
    void SetAppDVSyncSwitch(const sptr<VSyncConnection>& connection, bool start, bool isNative,
                            FromWhom fromWhom = DEFAULT_FROMWHOM,
                            DvsyncDisableReason disableReason = DEFAULT_DVSYNCDISABLEREASON) override;
    void SetUiDVSyncConfig(int32_t bufferCount, bool compositeSceneEnable, bool nativeDelayEnable,
                           const std::vector<std::string>& rsDvsyncAnimationList) override;
    void MarkRSRendering(bool isRender) override;

    // DVSync algorithm interfaces (called by Generator)
    void UpdateReferenceTimeAndPeriod(bool& isLtpoNeedChange, int64_t& occurDvsyncReferenceTime,
                                      int64_t& dvsyncPeriodRecord) override;
    int64_t SetCurrentRefreshRate(uint32_t currRefreshRate, uint32_t lastRefreshRate) override;
    bool DVSyncRateChanged(uint32_t currRefreshRate, uint32_t& dvsyncRate) override;
    void SetToCurrentPeriod() override;
    int64_t GetCurrDelayTime() override;
};

} // namespace Rosen
} // namespace OHOS

#endif // VSYNC_DVSYNC_EMPTY_H
