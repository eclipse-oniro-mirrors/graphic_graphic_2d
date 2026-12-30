/*
 * Copyright (c) 2021 Huawei Device Co., Ltd.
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

#ifndef VSYNC_VSYNC_SAMPLER_H
#define VSYNC_VSYNC_SAMPLER_H

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <refbase.h>
#include "graphic_common.h"
#include <screen_manager/screen_types.h>

namespace OHOS {
namespace AppExecFwk {
class EventHandler;
}
namespace Rosen {
class VSyncGenerator;
class VSyncSampler : public RefBase {
public:
    using SetScreenVsyncEnabledCallback = std::function<void(uint64_t, bool)>;
    using UpdateVsyncEnabledScreenIdCallback = std::function<bool(uint64_t)>;
    using JudgeVSyncEnabledScreenWhilePowerStatusChangedCallback = std::function<uint64_t(uint64_t,
        ScreenPowerStatus, uint64_t)>;
    using UpdateFoldScreenConnectStatusLockedCallback = std::function<void(uint64_t, bool)>;
    using SetScreenVsyncEnableByIdCallback = std::function<void(uint64_t, uint64_t, bool)>;
    using GetScreenVsyncEnableByIdCallback = std::function<uint64_t(uint64_t)>;
    VSyncSampler() = default;
    virtual ~VSyncSampler() noexcept = default;
    virtual sptr<VSyncGenerator> GetGenerator() const = 0;
    virtual bool AddSample(int64_t timestamp) = 0;
    virtual int64_t GetPeriod() const = 0;
    virtual int64_t GetPhase() const = 0;
    virtual int64_t GetRefrenceTime() const = 0;
    virtual bool AddPresentFenceTime(uint32_t screenId, int64_t timestamp) = 0;
    virtual void SetHardwareVSyncStatus(bool enabled) = 0;
    virtual void RegSetScreenVsyncEnabledCallback(SetScreenVsyncEnabledCallback cb) = 0;
    virtual void SetScreenVsyncEnabledInRSMainThread(uint64_t screenId, bool enabled) = 0;
    virtual int64_t GetHardwarePeriod() const = 0;
    virtual void SetPendingPeriod(int64_t period) = 0;
    virtual void Dump(std::string &result) = 0;
    virtual void ClearAllSamples() = 0;
    virtual void SetVsyncSamplerEnabled(bool enabled) = 0;
    virtual bool GetVsyncSamplerEnabled() = 0;
    virtual int32_t StartSample(bool forceReSample) = 0;
    virtual void SetVsyncEnabledScreenId(uint64_t vsyncEnabledScreenId) = 0;
    virtual uint64_t GetVsyncEnabledScreenId() = 0;
    virtual void SetAdaptive(bool isAdaptive) = 0;
    virtual bool GetAdaptive() = 0;
    virtual void RecordDisplayVSyncStatus(bool enabled) = 0;
    virtual void RollbackHardwareVSyncStatus() = 0;
    virtual void RegSetScreenVsyncEnabledCallbackForRenderService(uint64_t vsyncEnabledScreenId,
        std::shared_ptr<AppExecFwk::EventHandler> handler) = 0;
    virtual void ProcessVSyncScreenIdWhilePowerStatusChanged(uint64_t id, ScreenPowerStatus status,
        std::shared_ptr<AppExecFwk::EventHandler> handler, bool isFold) = 0;
    virtual uint64_t JudgeVSyncEnabledScreenWhileHotPlug(uint64_t screenId, bool connected) = 0;
    virtual void RegUpdateVsyncEnabledScreenIdCallback(UpdateVsyncEnabledScreenIdCallback cb) = 0;
    virtual void RegJudgeVSyncEnabledScreenWhilePowerStatusChangedCallback(
        JudgeVSyncEnabledScreenWhilePowerStatusChangedCallback cb) = 0;
    virtual void RegUpdateFoldScreenConnectStatusLockedCallback(UpdateFoldScreenConnectStatusLockedCallback cb) = 0;
    virtual void RegSetScreenVsyncEnableByIdCallback(SetScreenVsyncEnableByIdCallback cb) = 0;
    virtual void RegGetScreenVsyncEnableByIdCallback(GetScreenVsyncEnableByIdCallback cb) = 0;
    // used by rs fast consume
    virtual void SetMultiTeCalibrationAllowed(bool allowed) = 0;
    // Calibration state handover: exports/imports the converged period/phase/referenceTime
    // so that a fallback sampler can keep emitting at the last screen's rate.
    virtual void SetCalibrationState(int64_t period, int64_t phase, int64_t referenceTime) = 0;
    virtual void GetCalibrationState(int64_t& period, int64_t& phase, int64_t& referenceTime) const = 0;

    std::function<void()> CreateClearAllSamplesCallback();

protected:
    SetScreenVsyncEnabledCallback setScreenVsyncEnabledCallback_ = nullptr;
};

sptr<VSyncSampler> CreateVSyncSampler(ScreenId screenId = INVALID_SCREEN_ID);

namespace impl {
class VSyncSampler : public OHOS::Rosen::VSyncSampler {
public:
    static sptr<OHOS::Rosen::VSyncSampler> GetInstance() noexcept;

    VSyncSampler();
    VSyncSampler(const sptr<OHOS::Rosen::VSyncGenerator>& generator);

    // nocopyable
    VSyncSampler(const VSyncSampler &) = delete;
    VSyncSampler &operator=(const VSyncSampler &) = delete;
    virtual sptr<OHOS::Rosen::VSyncGenerator> GetGenerator() const override;
    virtual bool AddSample(int64_t timestamp) override;
    virtual int64_t GetPeriod() const override;
    virtual int64_t GetPhase() const override;
    virtual int64_t GetRefrenceTime() const override;
    virtual bool AddPresentFenceTime(uint32_t screenId, int64_t timestamp) override;
    virtual void SetHardwareVSyncStatus(bool enabled) override;
    virtual void RegSetScreenVsyncEnabledCallback(SetScreenVsyncEnabledCallback cb) override;
    virtual void SetScreenVsyncEnabledInRSMainThread(uint64_t screenId, bool enabled) override;
    virtual int64_t GetHardwarePeriod() const override;
    virtual void SetPendingPeriod(int64_t period) override;
    virtual void Dump(std::string &result) override;
    virtual void ClearAllSamples() override;
    virtual void SetVsyncSamplerEnabled(bool enabled) override;
    virtual bool GetVsyncSamplerEnabled() override;
    virtual int32_t StartSample(bool forceReSample) override;
    virtual void SetVsyncEnabledScreenId(uint64_t vsyncEnabledScreenId) override;
    virtual uint64_t GetVsyncEnabledScreenId() override;
    virtual void SetAdaptive(bool isAdaptive) override;
    virtual bool GetAdaptive() override;
    virtual void RecordDisplayVSyncStatus(bool enabled) override;
    virtual void RollbackHardwareVSyncStatus() override;
    virtual void RegSetScreenVsyncEnabledCallbackForRenderService(uint64_t vsyncEnabledScreenId,
        std::shared_ptr<AppExecFwk::EventHandler> handler) override;
    virtual void ProcessVSyncScreenIdWhilePowerStatusChanged(uint64_t id, ScreenPowerStatus status,
        std::shared_ptr<AppExecFwk::EventHandler> handler, bool isFold) override;
    virtual uint64_t JudgeVSyncEnabledScreenWhileHotPlug(uint64_t screenId, bool connected) override;
    virtual void RegUpdateVsyncEnabledScreenIdCallback(UpdateVsyncEnabledScreenIdCallback cb) override;
    virtual void RegJudgeVSyncEnabledScreenWhilePowerStatusChangedCallback(
        JudgeVSyncEnabledScreenWhilePowerStatusChangedCallback cb) override;
    virtual void RegUpdateFoldScreenConnectStatusLockedCallback(
        UpdateFoldScreenConnectStatusLockedCallback cb) override;
    virtual void RegSetScreenVsyncEnableByIdCallback(SetScreenVsyncEnableByIdCallback cb) override;
    virtual void RegGetScreenVsyncEnableByIdCallback(GetScreenVsyncEnableByIdCallback cb) override;
    // used by rs fast consume
    virtual void SetMultiTeCalibrationAllowed(bool allowed) override;
    virtual void SetCalibrationState(int64_t period, int64_t phase, int64_t referenceTime) override;
    virtual void GetCalibrationState(int64_t& period, int64_t& phase, int64_t& referenceTime) const override;

private:
    friend class OHOS::Rosen::VSyncSampler;
    enum : uint32_t { MAX_SAMPLES = 32 };
    enum : uint32_t { MIN_SAMPLES_FOR_UPDATE = 6 };
    enum : uint32_t { MAX_SAMPLES_WITHOUT_PRESENT = 4 };
    enum : uint32_t { NUM_PRESENT = 8 };

    ~VSyncSampler() override;

    void UpdateModeLocked();
    void UpdateErrorLocked();
    void ResetErrorLocked();
    void UpdateReferenceTimeLocked();
    void CheckIfFirstRefreshAfterIdleLocked();
    void ComputePhaseLocked();
    void SetScreenVsyncEnabledInRSMainThreadLocked(uint64_t screenId, bool enabled);

    // Adaptive Sync
    void UpdateModeForASLocked();
    void ResetCountForASLocked();

    int64_t period_;
    int64_t phase_;
    int64_t referenceTime_;
    double error_;
    int64_t samples_[MAX_SAMPLES] = {0};
    int64_t presentFenceTime_[NUM_PRESENT] = {-1};
    uint32_t firstSampleIndex_;
    uint32_t numSamples_;
    bool modeUpdated_;
    uint32_t numResyncSamplesSincePresent_ = 0;
    uint32_t presentFenceTimeOffset_ = 0;

    mutable std::mutex mutex_;

    sptr<OHOS::Rosen::VSyncGenerator> generator_;

    static std::once_flag createFlag_;
    static sptr<OHOS::Rosen::VSyncSampler> instance_;
    bool hardwareVSyncStatus_ = true;
    bool displayVSyncStatus_ = false;
    int64_t pendingPeriod_ = 0;
    std::atomic<bool> enableVsyncSample_ = true;
    uint64_t vsyncEnabledScreenId_ = UINT64_MAX;

    // used by rs fast consume
    bool fastConsumeEnded_ = true;
    // Adaptive Sync
    bool isAdaptive_ = false;
    int64_t lastAdaptiveTime_ = 0;
    UpdateVsyncEnabledScreenIdCallback updateVsyncEnabledScreenIdCallback_;
    JudgeVSyncEnabledScreenWhilePowerStatusChangedCallback judgeVSyncEnabledScreenWhilePowerStatusChangedCallback_;
    UpdateFoldScreenConnectStatusLockedCallback updateFoldScreenConnectStatusLockedCallback_;
    SetScreenVsyncEnableByIdCallback setScreenVsyncEnableByIdCallback_;
    GetScreenVsyncEnableByIdCallback getScreenVsyncEnableByIdCallback_;
    int64_t diffSum_ = 0;
    uint32_t frameCount_ = 0;
};
} // impl
} // namespace Rosen
} // namespace OHOS

#endif // VSYNC_VSYNC_SAMPLER_H
