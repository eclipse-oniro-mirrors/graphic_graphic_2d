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

#ifndef VSYNC_IDVSYNC_H
#define VSYNC_IDVSYNC_H

#include <cstdint>
#include <refbase.h>
#include <string>
#include <vector>

#include "vsync_type.h"

namespace OHOS {
namespace Rosen {

class VSyncConnection;
class VSyncController;
class VSyncDistributor;
class VSyncGenerator;

class IDVSync : public RefBase {
public:
    ~IDVSync() override = default;
    virtual bool IsInitialized() const = 0;

    // Initialization
    virtual bool SetDistributor(bool isRs, const sptr<VSyncDistributor>& distributor) = 0;
    virtual void InitDvsyncController(const sptr<VSyncGenerator>& gen, int64_t offset,
                                      sptr<VSyncController>& controller) = 0;

    // Connection management
    virtual void SetConnection(bool isRs, const sptr<VSyncConnection>& connection) = 0;

    // VSync event callbacks
    virtual void RecordVSync(const sptr<VSyncDistributor>& distributor, int64_t now, int64_t period,
                             uint32_t refreshRate, bool isDVSyncController) = 0;
    virtual void RecordEnableVsync(const sptr<VSyncDistributor>& distributor) = 0;
    virtual void RecordRNV(const sptr<VSyncConnection>& connection, const std::string& fromWhom,
                           VSyncMode vsyncMode, int64_t lastVSyncTS, int64_t requestVsyncTime) = 0;
    virtual void DisableVSync(const sptr<VSyncDistributor>& distributor) = 0;

    // DVSync algorithm interfaces (called by Distributor)
    virtual bool NeedSkipAndUpdateTs(const sptr<VSyncConnection>& connection, int64_t& timeStamp) = 0;
    virtual bool NeedSkipUi(const sptr<VSyncConnection>& connection) = 0;
    virtual bool NeedPreexecuteAndUpdateTs(const sptr<VSyncConnection>& connection, int64_t& timeStamp,
                                           int64_t& period) = 0;
    virtual bool NeedSkipRsCommitDelay() = 0;
    virtual bool NeedUpdateVSyncTime(int32_t& pid) = 0;
    virtual void SetVSyncTimeUpdated() = 0;
    virtual int64_t GetLastUpdateTime() = 0;
    virtual void DVSyncUpdate(uint64_t dvsyncTime, uint64_t vsyncTime) = 0;
    virtual void ForceRsDVsync(const std::string& sceneId) = 0;
    virtual int64_t GetUiCommandDelayTime() = 0;
    virtual void SetHardwareTaskNum(uint32_t num) = 0;
    virtual void SetPhysicalScreenNum(uint32_t num) = 0;
    virtual void SetTaskEndWithTime(uint64_t time) = 0;
    virtual void UpdatePendingReferenceTime(int64_t& timeStamp) = 0;
    virtual uint64_t GetRealTimeOffsetOfDvsync(int64_t time, int64_t& preTime) = 0;
    virtual uint64_t CheckVsyncReceivedAndGetRelTs(uint64_t timestamp) = 0;
    virtual int64_t GetOccurPeriod() = 0;
    virtual uint32_t GetOccurRefreshRate() = 0;
    virtual int64_t GetVsyncCount(int64_t& vsyncCount) = 0;
    virtual void NotifyPackageEvent(const std::vector<std::string>& packageList) = 0;
    virtual void HandleTouchEvent(int32_t touchStatus, int32_t touchCnt) = 0;
    virtual bool SetBufferInfo(uint64_t id, const std::string& name, int32_t queueSize,
                               int32_t bufferCount, int64_t lastConsumeTime) = 0;
    virtual void GetConnectionApp(sptr<VSyncConnection>& connection) = 0;
    virtual void GetVSyncConnectionApp(sptr<VSyncConnection>& connection) = 0;

    // App DVSync
    virtual bool IsAppDVSyncOn() = 0;
    virtual bool IsAppRequested() = 0;
    virtual bool SetAppRequestedStatus(const sptr<VSyncConnection>& connection, bool isAppRequested) = 0;
    virtual void SetAppDVSyncSwitch(const sptr<VSyncConnection>& connection, bool start, bool isNative,
                                    FromWhom fromWhom = DEFAULT_FROMWHOM,
                                    DvsyncDisableReason disableReason = DEFAULT_DVSYNCDISABLEREASON) = 0;
    virtual void SetUiDVSyncConfig(int32_t bufferCount, bool compositeSceneEnable, bool nativeDelayEnable,
                                   const std::vector<std::string>& rsDvsyncAnimationList) = 0;
    virtual void MarkRSRendering(bool isRender) = 0;

    // DVSync algorithm interfaces (called by Generator)
    virtual void UpdateReferenceTimeAndPeriod(bool& isLtpoNeedChange, int64_t& occurDvsyncReferenceTime,
                                              int64_t& dvsyncPeriodRecord) = 0;
    virtual int64_t SetCurrentRefreshRate(uint32_t currRefreshRate, uint32_t lastRefreshRate) = 0;
    virtual bool DVSyncRateChanged(uint32_t currRefreshRate, uint32_t& dvsyncRate) = 0;
    virtual void SetToCurrentPeriod() = 0;
    virtual int64_t GetCurrDelayTime() = 0;
};

} // namespace Rosen
} // namespace OHOS

#endif // VSYNC_IDVSYNC_H
