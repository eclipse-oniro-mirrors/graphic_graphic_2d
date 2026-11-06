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

#include "dvsync/dvsync_empty.h"

namespace OHOS {
namespace Rosen {

bool DVSyncEmpty::IsInitialized() const { return false; }

// Initialization
bool DVSyncEmpty::SetDistributor(bool, const sptr<VSyncDistributor>&) { return false; }
void DVSyncEmpty::InitDvsyncController(const sptr<VSyncGenerator>&, int64_t, sptr<VSyncController>&) {}

// Connection management
void DVSyncEmpty::SetConnection(bool, const sptr<VSyncConnection>&) {}

// VSync event callbacks
void DVSyncEmpty::RecordVSync(const sptr<VSyncDistributor>&, int64_t, int64_t, uint32_t, bool) {}
void DVSyncEmpty::RecordEnableVsync(const sptr<VSyncDistributor>&) {}
void DVSyncEmpty::RecordRNV(const sptr<VSyncConnection>&, const std::string&, VSyncMode, int64_t,
    int64_t) {}
void DVSyncEmpty::DisableVSync(const sptr<VSyncDistributor>&) {}

// DVSync algorithm interfaces (called by Distributor)
bool DVSyncEmpty::NeedSkipAndUpdateTs(const sptr<VSyncConnection>&, int64_t&) { return false; }
bool DVSyncEmpty::NeedSkipUi(const sptr<VSyncConnection>&) { return false; }
bool DVSyncEmpty::NeedPreexecuteAndUpdateTs(const sptr<VSyncConnection>&, int64_t&, int64_t&)
{
    return false;
}
bool DVSyncEmpty::NeedSkipRsCommitDelay() { return false; }
bool DVSyncEmpty::NeedUpdateVSyncTime(int32_t&) { return false; }
void DVSyncEmpty::SetVSyncTimeUpdated() {}
int64_t DVSyncEmpty::GetLastUpdateTime() { return 0; }
void DVSyncEmpty::DVSyncUpdate(uint64_t, uint64_t) {}
void DVSyncEmpty::ForceRsDVsync(const std::string&) {}
int64_t DVSyncEmpty::GetUiCommandDelayTime() { return 0; }
void DVSyncEmpty::SetHardwareTaskNum(uint32_t) {}
void DVSyncEmpty::SetPhysicalScreenNum(uint32_t) {}
void DVSyncEmpty::SetTaskEndWithTime(uint64_t) {}
void DVSyncEmpty::UpdatePendingReferenceTime(int64_t&) {}
uint64_t DVSyncEmpty::GetRealTimeOffsetOfDvsync(int64_t, int64_t&) { return 0; }
uint64_t DVSyncEmpty::CheckVsyncReceivedAndGetRelTs(uint64_t timestamp) { return timestamp; }
int64_t DVSyncEmpty::GetOccurPeriod() { return 0; }
uint32_t DVSyncEmpty::GetOccurRefreshRate() { return 0; }
int64_t DVSyncEmpty::GetVsyncCount(int64_t& vsyncCount) { return ++vsyncCount; }
void DVSyncEmpty::NotifyPackageEvent(const std::vector<std::string>&) {}
void DVSyncEmpty::HandleTouchEvent(int32_t, int32_t) {}
bool DVSyncEmpty::SetBufferInfo(uint64_t, const std::string&, int32_t, int32_t, int64_t) { return false; }
void DVSyncEmpty::GetConnectionApp(sptr<VSyncConnection>&) {}
void DVSyncEmpty::GetVSyncConnectionApp(sptr<VSyncConnection>&) {}

// App DVSync
bool DVSyncEmpty::IsAppDVSyncOn() { return false; }
bool DVSyncEmpty::IsAppRequested() { return false; }
bool DVSyncEmpty::SetAppRequestedStatus(const sptr<VSyncConnection>&, bool) { return false; }
void DVSyncEmpty::SetAppDVSyncSwitch(const sptr<VSyncConnection>&, bool, bool, FromWhom,
    DvsyncDisableReason) {}
void DVSyncEmpty::SetUiDVSyncConfig(int32_t, bool, bool, const std::vector<std::string>&) {}
void DVSyncEmpty::MarkRSRendering(bool) {}

// DVSync algorithm interfaces (called by Generator)
void DVSyncEmpty::UpdateReferenceTimeAndPeriod(bool&, int64_t&, int64_t&) {}
int64_t DVSyncEmpty::SetCurrentRefreshRate(uint32_t, uint32_t) { return 0; }
bool DVSyncEmpty::DVSyncRateChanged(uint32_t, uint32_t&) { return false; }
void DVSyncEmpty::SetToCurrentPeriod() {}
int64_t DVSyncEmpty::GetCurrDelayTime() { return 0; }

} // namespace Rosen
} // namespace OHOS
