/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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
#include "boot_animation_controller.h"

#include "boot_animation_factory.h"
#include "config_policy_utils.h"
#include <if_system_ability_manager.h>
#include <ipc_skeleton.h>
#include <iremote_object.h>
#include <iservice_registry.h>
#include <parameters.h>
#include <system_ability_definition.h>
#include "util.h"

namespace OHOS {
namespace {
    const std::string BOOT_CUSTOM_CONFIG_PATH_SUFFIX = "etc/bootanimation/bootanimation_custom_config.json";
    const std::string BOOT_CUSTOM_CONFIG_PATH_ENTERPRISE_DEVICE
        = "/data/service/el1/public/edm/config/system/all/graphic/bootanimation/bootanimation_custom_config.json";
    const std::string SYS_PARAM_IS_ENTERPRISE_DEVICE = "const.edm.is_enterprise_device_provisioned";
#ifdef IS_CAR
    // 0: 电源状态str，休眠，不播开机动画
    // 1: 电源状态standby，提前投票，持续等待active
    // 2: 电源状态active，冷启动，播开机动画
    // -1: 异常场景
    static constexpr int BOOT_CONDITION_NOT_SATISFIED = -1;
    static constexpr int POWER_STR = 0;
    static constexpr int POWER_STANDBY = 1;
    static constexpr int POWER_ACTIVE = 2;
#endif
}

void BootAnimationController::Start()
{
    LOGI("BootAnimationController START");
#ifdef IS_CAR
    int powerState = WaitPowerStateChange();
    if (powerState == POWER_STR) {
        LOGI("power state STR, vote boot animation complete without playing");
        VoteBootAnimationComplete();
        return;
    }
    LOGI("power state %{public}d, normal cold boot, play boot animation", powerState);
#endif
    WaitRenderServiceInit();
    std::string path = GetConfigFilePath();
    if (!ParseBootConfig(path, duration_, isCompatible_, isMultiDisplay_, animationConfigs_)) {
        LOGI("parse config json error, create default config");
        isCompatible_ = true;
        CreateDefaultBootConfig();
    }

    BootStrategyType bootType = GetBootType();
    strategy_ = BootAnimationFactory::GetBootStrategy(bootType);
    if (strategy_) {
        strategy_->configPath_ = path;
        strategy_->Display(duration_, animationConfigs_);
    }
}

#ifdef IS_CAR
#include <dlfcn.h>
#if (defined(__aarch64__) || defined(__x86_64__))
#define CHECK_START_ANIMATION_EXT_PATH "/system/lib64/libcar_bootanimation_ext.z.so"
#else
#define CHECK_START_ANIMATION_EXT_PATH "/system/lib/libcar_bootanimation_ext.z.so"
#endif
#define CHECK_START_ANIMATION_EXT_FUNC_NAME "IsActiveState"
typedef int (*IsActiveStateFunc)();

int BootAnimationController::WaitPowerStateChange() const
{
    LOGI("WaitPowerStateChange");
    void *handler = dlopen(CHECK_START_ANIMATION_EXT_PATH, RTLD_LAZY | RTLD_NODELETE);
    if (handler == nullptr) {
        LOGE("WaitPowerStateChange Dlopen failed, reason: %{public}s", dlerror());
        return BOOT_CONDITION_NOT_SATISFIED;
    }
    LOGI("WaitPowerStateChange dlopen success");
    IsActiveStateFunc CheckPowerStateFunc = (IsActiveStateFunc)dlsym(handler, CHECK_START_ANIMATION_EXT_FUNC_NAME);
    if (CheckPowerStateFunc == nullptr) {
        LOGE("WaitPowerStateChange find function failed, reason: %{public}s", dlerror());
        dlclose(handler);
        return BOOT_CONDITION_NOT_SATISFIED;
    }
    LOGI("WaitPowerStateChange find function success");
    int powerState = BOOT_CONDITION_NOT_SATISFIED;
    bool bootEventVoted = false;
    while (true) {
        powerState = CheckPowerStateFunc();
        if (powerState == POWER_ACTIVE || powerState == POWER_STR) {
            break;
        }
        if (powerState == POWER_STANDBY && !bootEventVoted) {
            VoteBootAnimationComplete();
            bootEventVoted = true;
        }
        usleep(SLEEP_TIME_US);
    }
    dlclose(handler);
    LOGI("WaitPowerStateChange End, powerState: %{public}d", powerState);
    return powerState;
}

void BootAnimationController::VoteBootAnimationComplete() const
{
    if (!system::GetBoolParameter(BOOT_ANIMATION_READY, false)) {
        system::SetParameter(BOOT_ANIMATION_READY, "true");
    }
    if (!system::GetBoolParameter(BOOT_ANIMATION_STARTED, false)) {
        system::SetParameter(BOOT_ANIMATION_STARTED, "true");
    }
    if (!system::GetBoolParameter(BOOT_ANIMATION_FINISHED, false)) {
        system::SetParameter(BOOT_ANIMATION_FINISHED, "true");
    }
    LOGI("boot animation voted complete");
}
#endif

void BootAnimationController::WaitRenderServiceInit() const
{
    bool isRsInited = false;
    while (!isRsInited) {
        sptr<ISystemAbilityManager> saMgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
        if (saMgr == nullptr) {
            LOGI("saMgr is null, please wait...");
            usleep(SLEEP_TIME_US);
            continue;
        }
        sptr<IRemoteObject> renderObj = saMgr->CheckSystemAbility(RENDER_SERVICE);
        if (renderObj == nullptr || !system::GetBoolParameter("bootevent.renderservice.ready", false)) {
            usleep(SLEEP_TIME_US);
        } else {
            LOGI("renderService is initialized");
            isRsInited = true;
        }
    }
}

std::string BootAnimationController::GetConfigFilePath()
{
    std::string isEnterpriseDevice = system::GetParameter(SYS_PARAM_IS_ENTERPRISE_DEVICE, "");
    LOGI("isEnterpriseDevice: %{public}s", isEnterpriseDevice.c_str());
    if (isEnterpriseDevice == "true" && IsFileExisted(BOOT_CUSTOM_CONFIG_PATH_ENTERPRISE_DEVICE)) {
        LOGI("is enterprise device");
        return BOOT_CUSTOM_CONFIG_PATH_ENTERPRISE_DEVICE;
    }
    char buf[MAX_PATH_LEN] = {0};
    char *path = GetOneCfgFile(BOOT_CUSTOM_CONFIG_PATH_SUFFIX.c_str(), buf, MAX_PATH_LEN);
    if (path != nullptr) {
        return path;
    }
    LOGW("path not find %{public}s", BOOT_CUSTOM_CONFIG_PATH_SUFFIX.c_str());
    return "";
}

void BootAnimationController::CreateDefaultBootConfig()
{
    BootAnimationConfig config;
    config.screenId = 0;
    animationConfigs_.emplace_back(config);
}

BootStrategyType BootAnimationController::GetBootType() const
{
    if (isCompatible_) {
        return BootStrategyType::COMPATIBLE;
    }

    if (isMultiDisplay_ || animationConfigs_.size() == 1) {
        return BootStrategyType::INDEPENDENT;
    }

    return BootStrategyType::ASSOCIATIVE;
}
} // namespace OHOS
