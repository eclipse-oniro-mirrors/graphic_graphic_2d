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

#include "multi_vsync_manager.h"
#include "multi_vsync_manager_agent.h"
#include "vsync_iconnection_token.h"
#include "vsync_handle.h"
#include "vsync_utils.h"
#include "hgm_core.h"
#include <algorithm>
#include <gtest/gtest.h>
#include <string>

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {

class MultiVsyncManagerTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();

    static inline sptr<RSMultiVsyncManager> vsyncManager_;
    static inline sptr<RSScreenManager> screenManager_;
    static constexpr ScreenId TEST_SCREEN_ID = 100;
    static constexpr ScreenId TEST_SCREEN_ID2 = 200;
    static constexpr const int32_t waitSystemAbilityReportDataSeconds_ = 2;
};

void MultiVsyncManagerTest::SetUpTestCase()
{
    screenManager_ = sptr<RSScreenManager>::MakeSptr();
    vsyncManager_ = sptr<RSMultiVsyncManager>::MakeSptr();
    if (!vsyncManager_->init(screenManager_)) {
        RS_LOGE("multi vsync manager case::%{public}s: vsync init failed", __func__);
    }
}

void MultiVsyncManagerTest::TearDownTestCase()
{
    sleep(waitSystemAbilityReportDataSeconds_);
    vsyncManager_ = nullptr;
    screenManager_ = nullptr;
}

namespace {
/*
 * Function: init
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test init success
 */
HWTEST_F(MultiVsyncManagerTest, init, Function | MediumTest | Level0)
{
    auto manager = sptr<RSMultiVsyncManager>::MakeSptr();
    ASSERT_TRUE(manager->init(screenManager_));
}

/*
 * Function: init
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test init with null screenManager returns false
 */
HWTEST_F(MultiVsyncManagerTest, init_NullScreenManager, Function | MediumTest | Level0)
{
    auto manager = sptr<RSMultiVsyncManager>::MakeSptr();
    ASSERT_FALSE(manager->init(nullptr));
}

/*
 * Function: VsyncComponentInit
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test VsyncComponentInit with null screenManager returns false
 */
HWTEST_F(MultiVsyncManagerTest, VsyncComponentInit_NullScreenManager, Function | MediumTest | Level0)
{
    auto manager = sptr<RSMultiVsyncManager>::MakeSptr();
    ASSERT_FALSE(manager->VsyncComponentInit());
}

/*
 * Function: GetVsyncManagerAgent
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncManagerAgent returns non-null agent
 */
HWTEST_F(MultiVsyncManagerTest, GetVsyncManagerAgent, Function | MediumTest | Level0)
{
    auto agent = vsyncManager_->GetVsyncManagerAgent();
    ASSERT_NE(agent, nullptr);
}

/*
 * Function: GetVsyncAppDistributor
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncAppDistributor default and specific screen
 */
HWTEST_F(MultiVsyncManagerTest, GetVsyncAppDistributor, Function | MediumTest | Level0)
{
    auto defaultDistributor = vsyncManager_->GetVsyncAppDistributor();
    ASSERT_NE(defaultDistributor, nullptr);
    auto screenDistributor = vsyncManager_->GetVsyncAppDistributor(TEST_SCREEN_ID);
    ASSERT_NE(screenDistributor, nullptr);
}

/*
 * Function: GetVsyncRSDistributor
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncRSDistributor default and specific screen
 */
HWTEST_F(MultiVsyncManagerTest, GetVsyncRSDistributor, Function | MediumTest | Level0)
{
    auto defaultDistributor = vsyncManager_->GetVsyncRSDistributor();
    ASSERT_NE(defaultDistributor, nullptr);
    auto screenDistributor = vsyncManager_->GetVsyncRSDistributor(TEST_SCREEN_ID);
    ASSERT_NE(screenDistributor, nullptr);
}

/*
 * Function: GetVsyncGenerator
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncGenerator default and specific screen
 */
HWTEST_F(MultiVsyncManagerTest, GetVsyncGenerator, Function | MediumTest | Level0)
{
    auto defaultGenerator = vsyncManager_->GetVsyncGenerator();
    ASSERT_NE(defaultGenerator, nullptr);
    auto screenGenerator = vsyncManager_->GetVsyncGenerator(TEST_SCREEN_ID);
    ASSERT_NE(screenGenerator, nullptr);
}

/*
 * Function: GetVsyncRSController
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncRSController default and specific screen
 */
HWTEST_F(MultiVsyncManagerTest, GetVsyncRSController, Function | MediumTest | Level0)
{
    auto defaultController = vsyncManager_->GetVsyncRSController();
    ASSERT_NE(defaultController, nullptr);
    auto screenController = vsyncManager_->GetVsyncRSController(TEST_SCREEN_ID);
    ASSERT_NE(screenController, nullptr);
}

/*
 * Function: GetVsyncAppController
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncAppController default and specific screen
 */
HWTEST_F(MultiVsyncManagerTest, GetVsyncAppController, Function | MediumTest | Level0)
{
    auto defaultController = vsyncManager_->GetVsyncAppController();
    ASSERT_NE(defaultController, nullptr);
    auto screenController = vsyncManager_->GetVsyncAppController(TEST_SCREEN_ID);
    ASSERT_NE(screenController, nullptr);
}

/*
 * Function: GetVsyncSampler
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetVsyncSampler default and specific screen
 */
HWTEST_F(MultiVsyncManagerTest, GetVsyncSampler, Function | MediumTest | Level0)
{
    auto defaultSampler = vsyncManager_->GetVsyncSampler();
    ASSERT_NE(defaultSampler, nullptr);
    auto screenSampler = vsyncManager_->GetVsyncSampler(TEST_SCREEN_ID);
    ASSERT_NE(screenSampler, nullptr);
}

/*
 * Function: OnScreenConnected
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test OnScreenConnected creates handle for screen
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenConnected, Function | MediumTest | Level0)
{
    ScreenId id = vsyncManager_->OnScreenConnected(TEST_SCREEN_ID, nullptr);
    ASSERT_EQ(id, TEST_SCREEN_ID);
    auto screenIds = vsyncManager_->GetAllScreenIds();
    ASSERT_TRUE(std::find(screenIds.begin(), screenIds.end(), TEST_SCREEN_ID) != screenIds.end());
}

/*
 * Function: OnScreenConnected
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test OnScreenConnected inserts physical screen id
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenConnected_InsertPhysicalScreen, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 101;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    auto handle = vsyncManager_->GetHandle(screenId);
    ASSERT_NE(handle, nullptr);
}

/*
 * Function: OnScreenDisconnected
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test OnScreenDisconnected removes screen and clears handle
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenDisconnected, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 102;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    vsyncManager_->OnScreenDisconnected(screenId, nullptr);
    auto screenIds = vsyncManager_->GetAllScreenIds();
    ASSERT_TRUE(std::find(screenIds.begin(), screenIds.end(), screenId) == screenIds.end());
}

/*
 * Function: OnScreenDisconnected
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test OnScreenDisconnected clears mainScreenId_
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenDisconnected_ClearsMainScreenId, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 103;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(screenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    vsyncManager_->OnScreenDisconnected(screenId, nullptr);
    ASSERT_EQ(vsyncManager_->mainScreenId_, INVALID_SCREEN_ID);
}

/*
 * Function: GetHandle
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetHandle returns null handle for unknown screen
 */
HWTEST_F(MultiVsyncManagerTest, GetHandle_UnknownScreen, Function | MediumTest | Level0)
{
    auto handle = vsyncManager_->GetHandle(99999);
    ASSERT_NE(handle, nullptr);
}

/*
 * Function: GetHandleImpl
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetHandleImpl returns correct handle for connected screen
 */
HWTEST_F(MultiVsyncManagerTest, GetHandleImpl_ConnectedScreen, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 104;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    auto handle = vsyncManager_->GetHandleImpl(screenId);
    ASSERT_NE(handle, nullptr);
    ASSERT_EQ(handle->GetScreenId(), screenId);
}

/*
 * Function: GetAllScreenIds
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetAllScreenIds after connecting multiple screens
 */
HWTEST_F(MultiVsyncManagerTest, GetAllScreenIds, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId1 = 105;
    constexpr ScreenId screenId2 = 106;
    vsyncManager_->OnScreenConnected(screenId1, nullptr);
    vsyncManager_->OnScreenConnected(screenId2, nullptr);
    auto screenIds = vsyncManager_->GetAllScreenIds();
    ASSERT_GE(screenIds.size(), 2);
}

/*
 * Function: AddRSVsyncConnection
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test AddRSVsyncConnection success and null cases
 */
HWTEST_F(MultiVsyncManagerTest, AddRSVsyncConnection, Function | MediumTest | Level0)
{
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = vsyncManager_->CreateRSVSyncConnection("test_rs", token->AsObject());
    ASSERT_NE(conn, nullptr);
    auto res = vsyncManager_->AddRSVsyncConnection(conn);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
    res = vsyncManager_->AddRSVsyncConnection(nullptr);
    ASSERT_EQ(res, VSYNC_ERROR_NULLPTR);
}

/*
 * Function: AddRSVsyncConnection, AddAppVsyncConnection
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Switch the main screen between creating and adding RS and floating app connections.
 */
HWTEST_F(MultiVsyncManagerTest, MainScreenSwitchBetweenCreateAndAdd, Function | MediumTest | Level0)
{
    auto manager = sptr<RSMultiVsyncManager>::MakeSptr();
    ASSERT_TRUE(manager->init(screenManager_));
    manager->OnScreenConnected(TEST_SCREEN_ID, nullptr);
    manager->OnScreenConnected(TEST_SCREEN_ID2, nullptr);
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto rs = manager->CreateRSVSyncConnection("rs", token->AsObject());
    VSyncConnParam param;
    auto agent = manager->GetVsyncManagerAgent();
    ASSERT_NE(agent, nullptr);
    auto app = agent->CreateAppVsyncConnection("app", token, param);
    ASSERT_NE(rs, nullptr);
    ASSERT_NE(app, nullptr);
    ASSERT_EQ(rs->GetDistributor(), manager->GetVsyncRSDistributor(TEST_SCREEN_ID));
    ASSERT_EQ(app->GetDistributor(), manager->GetVsyncAppDistributor(TEST_SCREEN_ID));

    auto property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    manager->OnScreenPropertyChanged(TEST_SCREEN_ID2, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(manager->AddRSVsyncConnection(rs), VSYNC_ERROR_OK);
    ASSERT_EQ(manager->AddAppVsyncConnection(app, param), VSYNC_ERROR_OK);

    auto rsDistributor = manager->GetVsyncRSDistributor(TEST_SCREEN_ID2);
    auto appDistributor = manager->GetVsyncAppDistributor(TEST_SCREEN_ID2);
    ASSERT_EQ(rs->GetDistributor(), rsDistributor);
    ASSERT_EQ(app->GetDistributor(), appDistributor);
    ASSERT_EQ(rsDistributor->GetVSyncConnection(rs->id_), rs);
    ASSERT_EQ(appDistributor->GetVSyncConnection(app->id_), app);
    ASSERT_TRUE(manager->GetVsyncRSDistributor(TEST_SCREEN_ID)->GetAllConnections().empty());
    ASSERT_TRUE(manager->GetVsyncAppDistributor(TEST_SCREEN_ID)->GetAllConnections().empty());
}

/*
 * Function: AddRSVsyncConnection
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Restore the original distributor if adding a connection after screen attachment fails.
 */
HWTEST_F(MultiVsyncManagerTest, AddConnectionFailureRestoresDistributor, Function | MediumTest | Level0)
{
    auto manager = sptr<RSMultiVsyncManager>::MakeSptr();
    ASSERT_TRUE(manager->init(screenManager_));
    auto conn = manager->CreateRSVSyncConnection("rs");
    ASSERT_NE(conn, nullptr);
    auto oldDistributor = conn->GetDistributor();
    manager->OnScreenConnected(TEST_SCREEN_ID, nullptr);
    ASSERT_NE(oldDistributor, manager->GetVsyncRSDistributor());
    conn->proxyPid_ = -1;
    ASSERT_EQ(manager->AddRSVsyncConnection(conn), VSYNC_ERROR_API_FAILED);
    ASSERT_EQ(conn->GetDistributor(), oldDistributor);
    ASSERT_TRUE(manager->GetVsyncRSDistributor()->GetAllConnections().empty());
}

/*
 * Function: CreateRSVSyncConnection
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test CreateRSVSyncConnection returns valid connection
 */
HWTEST_F(MultiVsyncManagerTest, CreateRSVSyncConnection, Function | MediumTest | Level0)
{
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = vsyncManager_->CreateRSVSyncConnection("test_rs2", token->AsObject());
    ASSERT_NE(conn, nullptr);
}

/*
 * Function: MigrateAppVsyncConnection
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test MigrateAppVsyncConnection success and failure cases
 */
HWTEST_F(MultiVsyncManagerTest, MigrateAppVsyncConnection, Function | MediumTest | Level0)
{
    constexpr ScreenId srcScreenId = 107;
    constexpr ScreenId dstScreenId = 108;
    vsyncManager_->OnScreenConnected(srcScreenId, nullptr);
    vsyncManager_->OnScreenConnected(dstScreenId, nullptr);

    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = vsyncManager_->CreateRSVSyncConnection("test_migrate", token->AsObject(), srcScreenId);
    ASSERT_NE(conn, nullptr);
    auto res = vsyncManager_->AddRSVsyncConnection(conn, srcScreenId);
    ASSERT_EQ(res, VSYNC_ERROR_OK);

    res = vsyncManager_->MigrateAppVsyncConnection(conn, dstScreenId);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
    res = vsyncManager_->MigrateAppVsyncConnection(nullptr, dstScreenId);
    ASSERT_EQ(res, VSYNC_ERROR_NULLPTR);
    auto distributor = conn->GetDistributor();
    res = vsyncManager_->MigrateAppVsyncConnection(conn, INVALID_SCREEN_ID);
    ASSERT_EQ(res, VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(conn->GetDistributor(), distributor);
}

/*
 * Function: OnScreenPropertyChanged_PowerStatusOn
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test OnScreenPropertyChanged with POWER_STATUS_ON
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenPropertyChanged_PowerStatusOn, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 109;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    vsyncManager_->physicalScreens_.erase(screenId);
    sptr<ScreenProperty<uint32_t>> property = sptr<ScreenProperty<uint32_t>>::MakeSptr();
    property->Set(static_cast<uint32_t>(ScreenPowerStatus::POWER_STATUS_ON));
    vsyncManager_->OnScreenPropertyChanged(screenId, ScreenPropertyType::POWER_STATUS, property, nullptr, false);
    ASSERT_TRUE(vsyncManager_->physicalScreens_.find(screenId) != vsyncManager_->physicalScreens_.end());
}

/*
 * Function: OnScreenPropertyChanged_PowerStatusOff
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test OnScreenPropertyChanged with POWER_STATUS_OFF
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenPropertyChanged_PowerStatusOff, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 110;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    vsyncManager_->physicalScreens_.insert(screenId);
    sptr<ScreenProperty<uint32_t>> property = sptr<ScreenProperty<uint32_t>>::MakeSptr();
    property->Set(static_cast<uint32_t>(ScreenPowerStatus::POWER_STATUS_OFF));
    vsyncManager_->OnScreenPropertyChanged(screenId, ScreenPropertyType::POWER_STATUS, property, nullptr, false);
    ASSERT_TRUE(vsyncManager_->physicalScreens_.find(screenId) == vsyncManager_->physicalScreens_.end());
}

/*
 * Function: OnScreenPropertyChanged_PowerStatusOff_MigrateFloatingConnections
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Powering off an extended screen moves only floating connections to the main screen.
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenPropertyChanged_PowerStatusOff_MigrateFloatingConnections,
    Function | MediumTest | Level0)
{
    auto manager = sptr<RSMultiVsyncManager>::MakeSptr();
    ASSERT_TRUE(manager->init(screenManager_));
    ASSERT_EQ(manager->OnScreenConnected(TEST_SCREEN_ID, nullptr), TEST_SCREEN_ID);
    ASSERT_EQ(manager->OnScreenConnected(TEST_SCREEN_ID2, nullptr), TEST_SCREEN_ID2);
    ASSERT_EQ(manager->mainScreenId_, TEST_SCREEN_ID);
    auto mainApp = manager->GetVsyncAppDistributor(TEST_SCREEN_ID);
    auto extendedApp = manager->GetVsyncAppDistributor(TEST_SCREEN_ID2);
    auto mainRS = manager->GetVsyncRSDistributor(TEST_SCREEN_ID);
    ASSERT_NE(mainApp, nullptr);
    ASSERT_NE(extendedApp, nullptr);
    ASSERT_NE(mainApp, extendedApp);

    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto rs = manager->CreateRSVSyncConnection("rs", token->AsObject());
    ASSERT_EQ(manager->AddRSVsyncConnection(rs), VSYNC_ERROR_OK);
    auto floating = sptr<VSyncConnection>::MakeSptr(extendedApp, "floating", token->AsObject(), 1);
    auto fixed = sptr<VSyncConnection>::MakeSptr(extendedApp, "fixed", token->AsObject(), 2);
    floating->SetConnectionBindType(ConnectionBindType::MAIN_SCREEN);
    fixed->SetConnectionBindType(ConnectionBindType::FIXED_SCREEN);
    ASSERT_EQ(extendedApp->AddConnection(floating), VSYNC_ERROR_OK);
    ASSERT_EQ(extendedApp->AddConnection(fixed), VSYNC_ERROR_OK);

    auto property = sptr<ScreenProperty<uint32_t>>::MakeSptr();
    property->Set(static_cast<uint32_t>(ScreenPowerStatus::POWER_STATUS_OFF));
    manager->OnScreenPropertyChanged(TEST_SCREEN_ID2, ScreenPropertyType::POWER_STATUS, property, nullptr, false);

    EXPECT_EQ(manager->mainScreenId_, TEST_SCREEN_ID);
    EXPECT_EQ(manager->GetVsyncAppDistributor(TEST_SCREEN_ID2), extendedApp);
    EXPECT_EQ(rs->GetDistributor(), mainRS);
    EXPECT_EQ(floating->GetDistributor(), mainApp);
    EXPECT_EQ(mainApp->GetVSyncConnection(floating->id_), floating);
    EXPECT_EQ(extendedApp->GetVSyncConnection(floating->id_), nullptr);
    EXPECT_EQ(fixed->GetDistributor(), extendedApp);
    EXPECT_EQ(extendedApp->GetVSyncConnection(fixed->id_), fixed);
    EXPECT_EQ(mainApp->GetVSyncConnection(fixed->id_), nullptr);
    EXPECT_EQ(floating->bindType_, ConnectionBindType::MAIN_SCREEN);
}

/*
 * Function: OnScreenPropertyChanged_PowerStatusSuspend
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test OnScreenPropertyChanged with POWER_STATUS_SUSPEND
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenPropertyChanged_PowerStatusSuspend, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 111;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    size_t prevSize = vsyncManager_->physicalScreens_.size();
    sptr<ScreenProperty<uint32_t>> property = sptr<ScreenProperty<uint32_t>>::MakeSptr();
    property->Set(static_cast<uint32_t>(ScreenPowerStatus::POWER_STATUS_SUSPEND));
    vsyncManager_->OnScreenPropertyChanged(screenId, ScreenPropertyType::POWER_STATUS, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->physicalScreens_.size(), prevSize);
}

/*
 * Function: OnScreenPropertyChanged_NullProperty
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test OnScreenPropertyChanged with null property
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenPropertyChanged_NullProperty, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 112;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    size_t prevSize = vsyncManager_->physicalScreens_.size();
    vsyncManager_->OnScreenPropertyChanged(screenId, ScreenPropertyType::POWER_STATUS, nullptr, nullptr, false);
    ASSERT_EQ(vsyncManager_->physicalScreens_.size(), prevSize);
}

/*
 * Function: OnScreenPropertyChanged_IsMainScreenTrue
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test OnScreenPropertyChanged sets main screen
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenPropertyChanged_IsMainScreenTrue, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 113;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(screenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->mainScreenId_, screenId);
}

/*
 * Function: OnScreenPropertyChanged_IsMainScreenFalse
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test OnScreenPropertyChanged clears main screen when false
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenPropertyChanged_IsMainScreenFalse, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 114;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(screenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    property->Set(false);
    vsyncManager_->OnScreenPropertyChanged(screenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->mainScreenId_, INVALID_SCREEN_ID);
}

/*
 * Function: OnScreenPropertyChanged_IsMainScreenNull
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test OnScreenPropertyChanged with null IS_MAIN_SCREEN property
*/
HWTEST_F(MultiVsyncManagerTest, OnScreenPropertyChanged_IsMainScreenNull, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 115;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    // A null property must be ignored: mainScreenId_ stays whatever it was before the call.
    // The fixture is shared, so capture the current value instead of assuming INVALID_SCREEN_ID.
    ScreenId before = vsyncManager_->mainScreenId_;
    vsyncManager_->OnScreenPropertyChanged(screenId, ScreenPropertyType::IS_MAIN_SCREEN, nullptr, nullptr, false);
    ASSERT_EQ(vsyncManager_->mainScreenId_, before);
}

/*
 * Function: OnScreenPropertyChanged_ResolutionRefreshRate
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test OnScreenPropertyChanged with RESOLUTION_REFRESHRATE
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenPropertyChanged_ResolutionRefreshRate, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 116;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    using T = typename PropertyTypeMapper<ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE>::value_type;
    sptr<ScreenProperty<T>> property = sptr<ScreenProperty<T>>::MakeSptr();
    property->Set(std::make_tuple<uint32_t, uint32_t, uint32_t>(1080, 1920, 60));
    vsyncManager_->OnScreenPropertyChanged(
        screenId, ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE, property, nullptr, false);
    ASSERT_NE(vsyncManager_->GetVsyncSampler(screenId), nullptr);
}

/*
 * Function: HandleMainScreenPropertyChanged_Migration
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test main screen switch triggers connection migration
 */
HWTEST_F(MultiVsyncManagerTest, HandleMainScreenPropertyChanged_Migration, Function | MediumTest | Level0)
{
    constexpr ScreenId oldMainScreenId = 117;
    constexpr ScreenId newMainScreenId = 118;
    vsyncManager_->OnScreenConnected(oldMainScreenId, nullptr);
    vsyncManager_->OnScreenConnected(newMainScreenId, nullptr);

    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        oldMainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    property->Set(false);
    vsyncManager_->OnScreenPropertyChanged(
        oldMainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        newMainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->mainScreenId_, newMainScreenId);
}

/*
 * Function: RegSetScreenVsyncEnabledCallbackForRenderService
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test RegSetScreenVsyncEnabledCallbackForRenderService
 */
HWTEST_F(MultiVsyncManagerTest, RegSetScreenVsyncEnabledCallbackForRenderService, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 119;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    vsyncManager_->RegSetScreenVsyncEnabledCallbackForRenderService(screenId, nullptr);
    auto handle = vsyncManager_->GetHandleImpl(screenId);
    ASSERT_NE(handle, nullptr);
}

/*
 * Function: InitDVSyncParams
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test InitDVSyncParams in normal and multi-process mode
 */
HWTEST_F(MultiVsyncManagerTest, InitDVSyncParams, Function | MediumTest | Level0)
{
    auto param = RSVsyncUtils::InitDVSyncParams(false);
    ASSERT_FALSE(param.bufferCountParams.empty());
    auto paramMulti = RSVsyncUtils::InitDVSyncParams(true);
    ASSERT_FALSE(paramMulti.bufferCountParams.empty());
}

/*
 * Function: PropertyToString
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test PropertyToString for supported and unknown properties
 */
HWTEST_F(MultiVsyncManagerTest, PropertyToString, Function | MediumTest | Level0)
{
    sptr<ScreenProperty<uint32_t>> powerProp = sptr<ScreenProperty<uint32_t>>::MakeSptr();
    powerProp->Set(static_cast<uint32_t>(ScreenPowerStatus::POWER_STATUS_ON));
    auto str = RSMultiVsyncManager::PropertyToString(ScreenPropertyType::POWER_STATUS, powerProp);
    ASSERT_FALSE(str.empty());

    sptr<ScreenProperty<bool>> mainProp = sptr<ScreenProperty<bool>>::MakeSptr();
    mainProp->Set(true);
    str = RSMultiVsyncManager::PropertyToString(ScreenPropertyType::IS_MAIN_SCREEN, mainProp);
    ASSERT_EQ(str, "true");

    using T = typename PropertyTypeMapper<ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE>::value_type;
    auto modeProp = sptr<ScreenProperty<T>>::MakeSptr();
    modeProp->Set(T {1920, 1080, 60});
    str = RSMultiVsyncManager::PropertyToString(ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE, modeProp);
    ASSERT_EQ(str, "1920x1080@60");

    str = RSMultiVsyncManager::PropertyToString(ScreenPropertyType::ID, nullptr);
    ASSERT_EQ(str, "unknown");
}

/*
 * Function: PropertyToString_Null
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test PropertyToString with null property
 */
HWTEST_F(MultiVsyncManagerTest, PropertyToString_Null, Function | MediumTest | Level0)
{
    auto str = RSMultiVsyncManager::PropertyToString(ScreenPropertyType::POWER_STATUS, nullptr);
    ASSERT_EQ(str, "null");
    str = RSMultiVsyncManager::PropertyToString(ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE, nullptr);
    ASSERT_EQ(str, "null");
}

/*
 * Function: RegisterSamplerCallbacks
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test RegisterSamplerCallbacks with null sampler does not crash
 */
HWTEST_F(MultiVsyncManagerTest, RegisterSamplerCallbacks_Null, Function | MediumTest | Level0)
{
    vsyncManager_->RegisterSamplerCallbacks(nullptr);
    ASSERT_EQ(vsyncManager_->screenManager_, screenManager_);
}

/*
 * Function: MigrateAppVsyncConnectionLocked_SameDistributor
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test MigrateAppVsyncConnectionLocked returns OK for same distributor
 */
HWTEST_F(MultiVsyncManagerTest, MigrateAppVsyncConnectionLocked_SameDistributor, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 120;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    auto handle = vsyncManager_->GetHandleImpl(screenId);
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = sptr<VSyncConnection>::MakeSptr(handle->GetVsyncAppDistributor(), "test_same", token->AsObject());
    auto res = vsyncManager_->MigrateAppVsyncConnectionLocked(conn, handle->GetVsyncAppDistributor());
    ASSERT_EQ(res, VSYNC_ERROR_OK);
}

/*
 * Function: MigrateAppVsyncConnectionLocked_NullDst
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test MigrateAppVsyncConnectionLocked returns NULLPTR for null distributor
 */
HWTEST_F(MultiVsyncManagerTest, MigrateAppVsyncConnectionLocked_NullDst, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 121;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    auto handle = vsyncManager_->GetHandleImpl(screenId);
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = sptr<VSyncConnection>::MakeSptr(handle->GetVsyncAppDistributor(), "test_null", token->AsObject());
    auto res = vsyncManager_->MigrateAppVsyncConnectionLocked(conn, nullptr);
    ASSERT_EQ(res, VSYNC_ERROR_NULLPTR);
}

/*
 * Function: OnScreenConnected_Duplicate
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test connecting the same screen twice does not duplicate state
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenConnected_Duplicate, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 201;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    size_t firstSize = vsyncManager_->physicalScreens_.size();
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    ASSERT_EQ(vsyncManager_->physicalScreens_.size(), firstSize);
    auto handle = vsyncManager_->GetHandle(screenId);
    ASSERT_NE(handle, nullptr);
}

/*
 * Function: OnScreenDisconnected_NonExistent
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test disconnecting a non-existent screen does not crash
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenDisconnected_NonExistent, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 99999;
    vsyncManager_->OnScreenDisconnected(screenId, nullptr);
    ASSERT_NE(vsyncManager_, nullptr);
}

/*
 * Function: OnScreenDisconnected_MigrateRSToMain
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test disconnecting secondary screen migrates RS connection to main screen
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenDisconnected_MigrateRSToMain, Function | MediumTest | Level0)
{
    constexpr ScreenId mainScreenId = 202;
    constexpr ScreenId secondaryId = 203;
    vsyncManager_->OnScreenConnected(mainScreenId, nullptr);
    vsyncManager_->OnScreenConnected(secondaryId, nullptr);

    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        mainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);

    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = vsyncManager_->CreateRSVSyncConnection("test_rs_migrate_to_main", token->AsObject(), secondaryId);
    ASSERT_NE(conn, nullptr);
    auto res = vsyncManager_->AddRSVsyncConnection(conn, secondaryId);
    ASSERT_EQ(res, VSYNC_ERROR_OK);

    auto secondaryDistributor = vsyncManager_->GetVsyncRSDistributor(secondaryId);
    ASSERT_EQ(conn->GetDistributor(), secondaryDistributor);

    vsyncManager_->OnScreenDisconnected(secondaryId, nullptr);
    auto mainDistributor = vsyncManager_->GetVsyncRSDistributor(mainScreenId);
    ASSERT_EQ(conn->GetDistributor(), mainDistributor);
    ASSERT_EQ(vsyncManager_->mainScreenId_, mainScreenId);
}

/*
 * Function: OnScreenDisconnected_MigrateRSToNull
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test disconnecting the only screen migrates RS connection to null handle
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenDisconnected_MigrateRSToNull, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 204;
    vsyncManager_->OnScreenConnected(screenId, nullptr);

    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        screenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->mainScreenId_, screenId);

    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = vsyncManager_->CreateRSVSyncConnection("test_rs_migrate_to_null", token->AsObject(), screenId);
    ASSERT_NE(conn, nullptr);
    auto res = vsyncManager_->AddRSVsyncConnection(conn, screenId);
    ASSERT_EQ(res, VSYNC_ERROR_OK);

    auto screenDistributor = vsyncManager_->GetVsyncRSDistributor(screenId);
    ASSERT_EQ(conn->GetDistributor(), screenDistributor);

    vsyncManager_->OnScreenDisconnected(screenId, nullptr);
    auto nullDistributor = vsyncManager_->GetVsyncRSDistributor(INVALID_SCREEN_ID);
    ASSERT_EQ(conn->GetDistributor(), nullDistributor);
    ASSERT_EQ(vsyncManager_->mainScreenId_, INVALID_SCREEN_ID);
}

/*
 * Function: OnScreenPropertyChanged_MainScreenSwitch_MigrateRS
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test main screen switch migrates RS connection from old main to new main
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenPropertyChanged_MainScreenSwitch_MigrateRS, Function | MediumTest | Level0)
{
    constexpr ScreenId oldMainScreenId = 205;
    constexpr ScreenId newMainScreenId = 206;
    vsyncManager_->OnScreenConnected(oldMainScreenId, nullptr);
    vsyncManager_->OnScreenConnected(newMainScreenId, nullptr);

    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        oldMainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->mainScreenId_, oldMainScreenId);

    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = vsyncManager_->CreateRSVSyncConnection("test_rs_main_switch", token->AsObject(), oldMainScreenId);
    ASSERT_NE(conn, nullptr);
    auto res = vsyncManager_->AddRSVsyncConnection(conn, oldMainScreenId);
    ASSERT_EQ(res, VSYNC_ERROR_OK);

    auto oldDistributor = vsyncManager_->GetVsyncRSDistributor(oldMainScreenId);
    ASSERT_EQ(conn->GetDistributor(), oldDistributor);

    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        newMainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->mainScreenId_, newMainScreenId);

    auto newDistributor = vsyncManager_->GetVsyncRSDistributor(newMainScreenId);
    ASSERT_EQ(conn->GetDistributor(), newDistributor);
}

/*
 * Function: OnScreenPropertyChanged_PowerStatusOn_AlreadyInSet
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test POWER_STATUS_ON on screen already in physicalScreens_ keeps size unchanged
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenPropertyChanged_PowerStatusOn_AlreadyInSet, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 207;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    size_t prevSize = vsyncManager_->physicalScreens_.size();
    sptr<ScreenProperty<uint32_t>> property = sptr<ScreenProperty<uint32_t>>::MakeSptr();
    property->Set(static_cast<uint32_t>(ScreenPowerStatus::POWER_STATUS_ON));
    vsyncManager_->OnScreenPropertyChanged(screenId, ScreenPropertyType::POWER_STATUS, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->physicalScreens_.size(), prevSize);
    ASSERT_TRUE(vsyncManager_->physicalScreens_.find(screenId) != vsyncManager_->physicalScreens_.end());
}

/*
 * Function: OnScreenPropertyChanged_PowerStatusOff_NotInSet
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test POWER_STATUS_OFF on screen not in physicalScreens_ keeps size unchanged
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenPropertyChanged_PowerStatusOff_NotInSet, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 208;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    vsyncManager_->physicalScreens_.erase(screenId);
    size_t prevSize = vsyncManager_->physicalScreens_.size();
    sptr<ScreenProperty<uint32_t>> property = sptr<ScreenProperty<uint32_t>>::MakeSptr();
    property->Set(static_cast<uint32_t>(ScreenPowerStatus::POWER_STATUS_OFF));
    vsyncManager_->OnScreenPropertyChanged(screenId, ScreenPropertyType::POWER_STATUS, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->physicalScreens_.size(), prevSize);
    ASSERT_TRUE(vsyncManager_->physicalScreens_.find(screenId) == vsyncManager_->physicalScreens_.end());
}

/*
 * Function: OnScreenPropertyChanged_MainScreenFalse_NoChange
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test setting IS_MAIN_SCREEN false for a non-main screen does not change mainScreenId_
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenPropertyChanged_MainScreenFalse_NoChange, Function | MediumTest | Level0)
{
    constexpr ScreenId mainScreenId = 209;
    constexpr ScreenId otherScreenId = 210;
    vsyncManager_->OnScreenConnected(mainScreenId, nullptr);
    vsyncManager_->OnScreenConnected(otherScreenId, nullptr);

    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        mainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->mainScreenId_, mainScreenId);

    property->Set(false);
    vsyncManager_->OnScreenPropertyChanged(
        otherScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->mainScreenId_, mainScreenId);
}

/*
 * Function: init_MultiProcessMode
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test init with multi-process mode flag
 */
HWTEST_F(MultiVsyncManagerTest, init_MultiProcessMode, Function | MediumTest | Level0)
{
    auto manager = sptr<RSMultiVsyncManager>::MakeSptr();
    ASSERT_TRUE(manager->init(screenManager_, true));
}

/*
 * Function: GetHandleImpl_InvalidScreenId_UsesMainScreenId
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetHandleImpl with INVALID_SCREEN_ID falls back to main screen
 */
HWTEST_F(MultiVsyncManagerTest, GetHandleImpl_InvalidScreenId_UsesMainScreenId, Function | MediumTest | Level0)
{
    constexpr ScreenId mainScreenId = 301;
    vsyncManager_->OnScreenConnected(mainScreenId, nullptr);
    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        mainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);

    auto handle = vsyncManager_->GetHandleImpl(INVALID_SCREEN_ID);
    ASSERT_NE(handle, nullptr);
    ASSERT_EQ(handle->GetScreenId(), mainScreenId);
}

/*
 * Function: GetHandle_InvalidScreenId_UsesMainScreenId
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetHandle with INVALID_SCREEN_ID falls back to main screen
 */
HWTEST_F(MultiVsyncManagerTest, GetHandle_InvalidScreenId_UsesMainScreenId, Function | MediumTest | Level0)
{
    constexpr ScreenId mainScreenId = 302;
    vsyncManager_->OnScreenConnected(mainScreenId, nullptr);
    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        mainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);

    auto handle = vsyncManager_->GetHandle(INVALID_SCREEN_ID);
    ASSERT_NE(handle, nullptr);
    auto rsHandle = static_cast<RSVsyncHandle*>(handle.GetRefPtr());
    ASSERT_EQ(rsHandle->GetScreenId(), mainScreenId);
}

/*
 * Function: GetScreenIdsString
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetScreenIdsString contains connected screen ids
 */
HWTEST_F(MultiVsyncManagerTest, GetScreenIdsString, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 303;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    auto str = vsyncManager_->GetScreenIdsString();
    ASSERT_FALSE(str.empty());
    ASSERT_NE(str.find(std::to_string(screenId)), std::string::npos);
}

/*
 * Function: AddRSVsyncConnection_DefaultScreen
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test AddRSVsyncConnection with default screen uses main screen
 */
HWTEST_F(MultiVsyncManagerTest, AddRSVsyncConnection_DefaultScreen, Function | MediumTest | Level0)
{
    constexpr ScreenId mainScreenId = 304;
    vsyncManager_->OnScreenConnected(mainScreenId, nullptr);
    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        mainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);

    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = vsyncManager_->CreateRSVSyncConnection("test_default", token->AsObject());
    ASSERT_NE(conn, nullptr);
    auto res = vsyncManager_->AddRSVsyncConnection(conn);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
}

/*
 * Function: MigrateAppVsyncConnection_TargetNotConnected
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test MigrateAppVsyncConnection to an unconnected screen returns error
 */
HWTEST_F(MultiVsyncManagerTest, MigrateAppVsyncConnection_TargetNotConnected, Function | MediumTest | Level0)
{
    constexpr ScreenId srcScreenId = 305;
    constexpr ScreenId dstScreenId = 306;
    vsyncManager_->OnScreenConnected(srcScreenId, nullptr);

    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = vsyncManager_->CreateRSVSyncConnection("test_target_missing", token->AsObject(), srcScreenId);
    ASSERT_NE(conn, nullptr);
    auto res = vsyncManager_->AddRSVsyncConnection(conn, srcScreenId);
    ASSERT_EQ(res, VSYNC_ERROR_OK);

    res = vsyncManager_->MigrateAppVsyncConnection(conn, dstScreenId);
    ASSERT_EQ(res, VSYNC_ERROR_INVALID_ARGUMENTS);
}

/*
 * Function: OnScreenPropertyChanged_FoldScreenPowerOn
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test POWER_STATUS_ON with fold screen flag
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenPropertyChanged_FoldScreenPowerOn, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 307;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    vsyncManager_->physicalScreens_.erase(screenId);
    sptr<ScreenProperty<uint32_t>> property = sptr<ScreenProperty<uint32_t>>::MakeSptr();
    property->Set(static_cast<uint32_t>(ScreenPowerStatus::POWER_STATUS_ON));
    vsyncManager_->OnScreenPropertyChanged(
        screenId, ScreenPropertyType::POWER_STATUS, property, nullptr, true);
    ASSERT_TRUE(vsyncManager_->physicalScreens_.find(screenId) != vsyncManager_->physicalScreens_.end());
}

/*
 * Function: HandleResolutionRefreshRateChanged_NullProperty
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test RESOLUTION_REFRESHRATE with null property is no-op
 */
HWTEST_F(MultiVsyncManagerTest, HandleResolutionRefreshRateChanged_NullProperty, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 308;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    vsyncManager_->OnScreenPropertyChanged(
        screenId, ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE, nullptr, nullptr, false);
    ASSERT_NE(vsyncManager_->GetVsyncSampler(screenId), nullptr);
}

/*
 * Function: HandleResolutionRefreshRateChanged_VirtualScreen
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test RESOLUTION_REFRESHRATE for virtual/unregistered screen is skipped
 */
HWTEST_F(MultiVsyncManagerTest, HandleResolutionRefreshRateChanged_VirtualScreen, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 309;
    using T = typename PropertyTypeMapper<ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE>::value_type;
    sptr<ScreenProperty<T>> property = sptr<ScreenProperty<T>>::MakeSptr();
    property->Set(std::make_tuple<uint32_t, uint32_t, uint32_t>(1080, 1920, 60));
    vsyncManager_->OnScreenPropertyChanged(
        screenId, ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->GetHandleImpl(screenId), vsyncManager_->nullVsyncHandle_);
}

/*
 * Function: SwapAllAppConnectionsLocked_SameScreen
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test SwapAllAppConnectionsLocked with same source and destination does not crash
 */
HWTEST_F(MultiVsyncManagerTest, SwapAllAppConnectionsLocked_SameScreen, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 310;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    vsyncManager_->SwapAllAppConnectionsLocked(screenId, screenId);
    ASSERT_NE(vsyncManager_->GetVsyncAppDistributor(screenId), nullptr);
}

/*
 * Function: MigrateFloatingAppConnectionsLocked
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test MigrateFloatingAppConnectionsLocked between two screens
 */
HWTEST_F(MultiVsyncManagerTest, MigrateFloatingAppConnectionsLocked, Function | MediumTest | Level0)
{
    constexpr ScreenId srcScreenId = 311;
    constexpr ScreenId dstScreenId = 312;
    vsyncManager_->OnScreenConnected(srcScreenId, nullptr);
    vsyncManager_->OnScreenConnected(dstScreenId, nullptr);
    vsyncManager_->MigrateFloatingAppConnectionsLocked(srcScreenId, dstScreenId);
    ASSERT_NE(vsyncManager_->GetVsyncAppDistributor(srcScreenId), nullptr);
    ASSERT_NE(vsyncManager_->GetVsyncAppDistributor(dstScreenId), nullptr);
}

/*
 * Function: OnScreenDisconnected_MainScreenWithConnection
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test disconnecting main screen clears mainScreenId_ and migrates connection to null handle
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenDisconnected_MainScreenWithConnection, Function | MediumTest | Level0)
{
    constexpr ScreenId mainScreenId = 313;
    vsyncManager_->OnScreenConnected(mainScreenId, nullptr);
    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        mainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);

    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = vsyncManager_->CreateRSVSyncConnection("test_main_disconnect", token->AsObject(), mainScreenId);
    ASSERT_NE(conn, nullptr);
    auto res = vsyncManager_->AddRSVsyncConnection(conn, mainScreenId);
    ASSERT_EQ(res, VSYNC_ERROR_OK);

    vsyncManager_->OnScreenDisconnected(mainScreenId, nullptr);
    ASSERT_EQ(vsyncManager_->mainScreenId_, INVALID_SCREEN_ID);
    ASSERT_EQ(conn->GetDistributor(), vsyncManager_->GetVsyncRSDistributor(INVALID_SCREEN_ID));
}

/*
 * Function: OnScreenDisconnected_NotInVsyncHandles
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test disconnecting a screen in physicalScreens_ but not in vsyncHandles_ does not crash
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenDisconnected_NotInVsyncHandles, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 314;
    vsyncManager_->physicalScreens_.insert(screenId);
    vsyncManager_->OnScreenDisconnected(screenId, nullptr);
    ASSERT_TRUE(vsyncManager_->physicalScreens_.find(screenId) == vsyncManager_->physicalScreens_.end());
}

/*
 * Function: HandleMainScreenPropertyChanged_AlreadyMain
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test setting the current main screen as main again skips migration
 */
HWTEST_F(MultiVsyncManagerTest, HandleMainScreenPropertyChanged_AlreadyMain, Function | MediumTest | Level0)
{
    constexpr ScreenId mainScreenId = 315;
    vsyncManager_->OnScreenConnected(mainScreenId, nullptr);
    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        mainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->mainScreenId_, mainScreenId);

    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = vsyncManager_->CreateRSVSyncConnection("test_already_main", token->AsObject(), mainScreenId);
    ASSERT_NE(conn, nullptr);
    auto res = vsyncManager_->AddRSVsyncConnection(conn, mainScreenId);
    ASSERT_EQ(res, VSYNC_ERROR_OK);

    vsyncManager_->OnScreenPropertyChanged(
        mainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->mainScreenId_, mainScreenId);
    ASSERT_EQ(conn->GetDistributor(), vsyncManager_->GetVsyncRSDistributor(mainScreenId));
}

/*
 * Function: HandleMainScreenPropertyChanged_ClearNonMain
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test clearing IS_MAIN_SCREEN on a non-main screen does not change mainScreenId_
 */
HWTEST_F(MultiVsyncManagerTest, HandleMainScreenPropertyChanged_ClearNonMain, Function | MediumTest | Level0)
{
    constexpr ScreenId mainScreenId = 316;
    constexpr ScreenId otherScreenId = 317;
    vsyncManager_->OnScreenConnected(mainScreenId, nullptr);
    vsyncManager_->OnScreenConnected(otherScreenId, nullptr);
    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        mainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->mainScreenId_, mainScreenId);

    property->Set(false);
    vsyncManager_->OnScreenPropertyChanged(
        otherScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->mainScreenId_, mainScreenId);
}

/*
 * Function: DestroyVsyncHandleLocked_NotLastScreen
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test destroying a handle when other screens remain does not hand over calibration
 */
HWTEST_F(MultiVsyncManagerTest, DestroyVsyncHandleLocked_NotLastScreen, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId1 = 318;
    constexpr ScreenId screenId2 = 319;
    vsyncManager_->OnScreenConnected(screenId1, nullptr);
    vsyncManager_->OnScreenConnected(screenId2, nullptr);
    vsyncManager_->OnScreenDisconnected(screenId1, nullptr);
    ASSERT_EQ(vsyncManager_->vsyncHandles_.find(screenId1), vsyncManager_->vsyncHandles_.end());
    ASSERT_NE(vsyncManager_->vsyncHandles_.find(screenId2), vsyncManager_->vsyncHandles_.end());
}

/*
 * Function: DestroyVsyncHandleLocked_LastScreen_NoCrash
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test destroying the last screen handle completes without crash
 */
HWTEST_F(MultiVsyncManagerTest, DestroyVsyncHandleLocked_LastScreen_NoCrash, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 320;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    ASSERT_NE(vsyncManager_->vsyncHandles_.find(screenId), vsyncManager_->vsyncHandles_.end());
    vsyncManager_->OnScreenDisconnected(screenId, nullptr);
    ASSERT_EQ(vsyncManager_->vsyncHandles_.find(screenId), vsyncManager_->vsyncHandles_.end());
    ASSERT_NE(vsyncManager_->nullVsyncHandle_, nullptr);
}

/*
 * Function: HandleResolutionRefreshRateChanged_HgmEnabled_MultipleCalls
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test repeated RESOLUTION_REFRESHRATE changes on the same screen
 */
HWTEST_F(MultiVsyncManagerTest, HandleResolutionRefreshRateChanged_HgmEnabled_MultipleCalls,
    Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 321;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    using T = typename PropertyTypeMapper<ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE>::value_type;
    sptr<ScreenProperty<T>> property = sptr<ScreenProperty<T>>::MakeSptr();
    property->Set(std::make_tuple<uint32_t, uint32_t, uint32_t>(1080, 1920, 60));
    vsyncManager_->OnScreenPropertyChanged(
        screenId, ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE, property, nullptr, false);
    vsyncManager_->OnScreenPropertyChanged(
        screenId, ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE, property, nullptr, false);
    ASSERT_NE(vsyncManager_->GetVsyncSampler(screenId), nullptr);
}

/*
 * Function: OnScreenPropertyChanged_UnknownType
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test OnScreenPropertyChanged with unsupported property type is no-op
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenPropertyChanged_UnknownType, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 322;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    sptr<ScreenProperty<uint32_t>> property = sptr<ScreenProperty<uint32_t>>::MakeSptr();
    vsyncManager_->OnScreenPropertyChanged(
        screenId, static_cast<ScreenPropertyType>(9999), property, nullptr, false);
    ASSERT_NE(vsyncManager_->GetVsyncSampler(screenId), nullptr);
}

/*
 * Function: RegSetScreenVsyncEnabledCallbackForRenderService_DefaultScreen
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test RegSetScreenVsyncEnabledCallbackForRenderService with default screen
 */
HWTEST_F(MultiVsyncManagerTest, RegSetScreenVsyncEnabledCallbackForRenderService_DefaultScreen,
    Function | MediumTest | Level0)
{
    vsyncManager_->RegSetScreenVsyncEnabledCallbackForRenderService(INVALID_SCREEN_ID, nullptr);
    ASSERT_NE(vsyncManager_->GetVsyncSampler(INVALID_SCREEN_ID), nullptr);
}

/*
 * Function: MigrateAllAppConnectionsLocked_FromSecondaryToMain
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test app connections migrate from secondary screen to main screen on disconnect
 */
HWTEST_F(MultiVsyncManagerTest, MigrateAllAppConnectionsLocked_FromSecondaryToMain, Function | MediumTest | Level0)
{
    constexpr ScreenId mainScreenId = 323;
    constexpr ScreenId secondaryId = 324;
    vsyncManager_->OnScreenConnected(mainScreenId, nullptr);
    vsyncManager_->OnScreenConnected(secondaryId, nullptr);

    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        mainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);

    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = vsyncManager_->CreateRSVSyncConnection("test_app_migrate", token->AsObject(), secondaryId);
    ASSERT_NE(conn, nullptr);
    auto res = vsyncManager_->AddRSVsyncConnection(conn, secondaryId);
    ASSERT_EQ(res, VSYNC_ERROR_OK);

    vsyncManager_->OnScreenDisconnected(secondaryId, nullptr);
    ASSERT_EQ(conn->GetDistributor(), vsyncManager_->GetVsyncRSDistributor(mainScreenId));
}

/*
 * Function: MainScreenSwitch_BackAndForth
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test main screen switches back and forth between two screens
 */
HWTEST_F(MultiVsyncManagerTest, MainScreenSwitch_BackAndForth, Function | MediumTest | Level0)
{
    constexpr ScreenId screenIdA = 401;
    constexpr ScreenId screenIdB = 402;
    vsyncManager_->OnScreenConnected(screenIdA, nullptr);
    vsyncManager_->OnScreenConnected(screenIdB, nullptr);

    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        screenIdA, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->mainScreenId_, screenIdA);

    vsyncManager_->OnScreenPropertyChanged(
        screenIdB, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->mainScreenId_, screenIdB);

    vsyncManager_->OnScreenPropertyChanged(
        screenIdA, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->mainScreenId_, screenIdA);
}

/*
 * Function: PowerStatusSwitch_OnOffOn
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test power status ON->OFF->ON transitions
 */
HWTEST_F(MultiVsyncManagerTest, PowerStatusSwitch_OnOffOn, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 403;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    vsyncManager_->physicalScreens_.erase(screenId);

    sptr<ScreenProperty<uint32_t>> property = sptr<ScreenProperty<uint32_t>>::MakeSptr();
    property->Set(static_cast<uint32_t>(ScreenPowerStatus::POWER_STATUS_ON));
    vsyncManager_->OnScreenPropertyChanged(screenId, ScreenPropertyType::POWER_STATUS, property, nullptr, false);
    ASSERT_TRUE(vsyncManager_->physicalScreens_.find(screenId) != vsyncManager_->physicalScreens_.end());

    property->Set(static_cast<uint32_t>(ScreenPowerStatus::POWER_STATUS_OFF));
    vsyncManager_->OnScreenPropertyChanged(screenId, ScreenPropertyType::POWER_STATUS, property, nullptr, false);
    ASSERT_TRUE(vsyncManager_->physicalScreens_.find(screenId) == vsyncManager_->physicalScreens_.end());

    property->Set(static_cast<uint32_t>(ScreenPowerStatus::POWER_STATUS_ON));
    vsyncManager_->OnScreenPropertyChanged(screenId, ScreenPropertyType::POWER_STATUS, property, nullptr, false);
    ASSERT_TRUE(vsyncManager_->physicalScreens_.find(screenId) != vsyncManager_->physicalScreens_.end());
}

/*
 * Function: AddRSVsyncConnection_SpecificScreen
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test AddRSVsyncConnection with a specific screen ID
 */
HWTEST_F(MultiVsyncManagerTest, AddRSVsyncConnection_SpecificScreen, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 404;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = vsyncManager_->CreateRSVSyncConnection("test_rs_specific", token->AsObject(), screenId);
    ASSERT_NE(conn, nullptr);
    auto res = vsyncManager_->AddRSVsyncConnection(conn, screenId);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
    ASSERT_EQ(conn->GetDistributor(), vsyncManager_->GetVsyncRSDistributor(screenId));
}

/*
 * Function: CreateRSVSyncConnection_SpecificScreen
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test CreateRSVSyncConnection binds to the specified screen's RS distributor
 */
HWTEST_F(MultiVsyncManagerTest, CreateRSVSyncConnection_SpecificScreen, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 405;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = vsyncManager_->CreateRSVSyncConnection("test_rs_create_specific", token->AsObject(), screenId);
    ASSERT_NE(conn, nullptr);
    ASSERT_EQ(conn->GetDistributor(), vsyncManager_->GetVsyncRSDistributor(screenId));
}

/*
 * Function: MigrateAppVsyncConnection_SameScreen
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test MigrateAppVsyncConnection to the same screen returns OK and keeps distributor
 */
HWTEST_F(MultiVsyncManagerTest, MigrateAppVsyncConnection_SameScreen, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 406;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    auto handle = vsyncManager_->GetHandleImpl(screenId);
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = sptr<VSyncConnection>::MakeSptr(handle->GetVsyncAppDistributor(), "test_same_screen",
        token->AsObject());
    auto res = vsyncManager_->MigrateAppVsyncConnection(conn, screenId);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
    ASSERT_EQ(conn->GetDistributor(), handle->GetVsyncAppDistributor());
    ASSERT_EQ(conn->bindType_, ConnectionBindType::FIXED_SCREEN);
}

/*
 * Function: MigrateAppVsyncConnection_DisconnectedTarget
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test MigrateAppVsyncConnection to a disconnected target screen fails
 */
HWTEST_F(MultiVsyncManagerTest, MigrateAppVsyncConnection_DisconnectedTarget, Function | MediumTest | Level0)
{
    constexpr ScreenId srcScreenId = 407;
    constexpr ScreenId dstScreenId = 408;
    vsyncManager_->OnScreenConnected(srcScreenId, nullptr);
    auto handle = vsyncManager_->GetHandleImpl(srcScreenId);
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = sptr<VSyncConnection>::MakeSptr(handle->GetVsyncAppDistributor(), "test_disconnected_target",
        token->AsObject());
    auto res = vsyncManager_->MigrateAppVsyncConnection(conn, dstScreenId);
    ASSERT_EQ(res, VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(conn->bindType_, ConnectionBindType::MAIN_SCREEN);
}

/*
 * Function: GetHandle_AfterDisconnect_ReturnsNullHandle
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetHandle returns nullVsyncHandle_ after the screen is disconnected
 */
HWTEST_F(MultiVsyncManagerTest, GetHandle_AfterDisconnect_ReturnsNullHandle, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 409;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    vsyncManager_->OnScreenDisconnected(screenId, nullptr);
    auto handle = vsyncManager_->GetHandleImpl(screenId);
    ASSERT_NE(handle, nullptr);
    ASSERT_EQ(handle->GetScreenId(), INVALID_SCREEN_ID);
}

/*
 * Function: GetHandle_MultipleScreens_ReturnsCorrectHandle
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetHandle returns the correct handle when multiple screens are connected
 */
HWTEST_F(MultiVsyncManagerTest, GetHandle_MultipleScreens_ReturnsCorrectHandle, Function | MediumTest | Level0)
{
    constexpr ScreenId screenIdA = 410;
    constexpr ScreenId screenIdB = 411;
    vsyncManager_->OnScreenConnected(screenIdA, nullptr);
    vsyncManager_->OnScreenConnected(screenIdB, nullptr);
    auto handleA = vsyncManager_->GetHandleImpl(screenIdA);
    auto handleB = vsyncManager_->GetHandleImpl(screenIdB);
    ASSERT_EQ(handleA->GetScreenId(), screenIdA);
    ASSERT_EQ(handleB->GetScreenId(), screenIdB);
}

/*
 * Function: GetAllScreenIds_AfterMultipleConnectDisconnect
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetAllScreenIds reflects connect and disconnect operations
 */
HWTEST_F(MultiVsyncManagerTest, GetAllScreenIds_AfterMultipleConnectDisconnect, Function | MediumTest | Level0)
{
    constexpr ScreenId screenIdA = 412;
    constexpr ScreenId screenIdB = 413;
    constexpr ScreenId screenIdC = 414;
    vsyncManager_->OnScreenConnected(screenIdA, nullptr);
    vsyncManager_->OnScreenConnected(screenIdB, nullptr);
    vsyncManager_->OnScreenConnected(screenIdC, nullptr);
    vsyncManager_->OnScreenDisconnected(screenIdB, nullptr);
    auto screenIds = vsyncManager_->GetAllScreenIds();
    ASSERT_TRUE(std::find(screenIds.begin(), screenIds.end(), screenIdA) != screenIds.end());
    ASSERT_TRUE(std::find(screenIds.begin(), screenIds.end(), screenIdC) != screenIds.end());
    ASSERT_TRUE(std::find(screenIds.begin(), screenIds.end(), screenIdB) == screenIds.end());
}

/*
 * Function: GetHandleImplLocked_UnknownScreenUsesNullHandle
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetHandleImpl returns nullVsyncHandle_ for an unknown screen ID
 */
HWTEST_F(MultiVsyncManagerTest, GetHandleImplLocked_UnknownScreenUsesNullHandle, Function | MediumTest | Level0)
{
    constexpr ScreenId unknownScreenId = 415;
    auto handle = vsyncManager_->GetHandleImpl(unknownScreenId);
    ASSERT_NE(handle, nullptr);
    ASSERT_EQ(handle, vsyncManager_->nullVsyncHandle_);
    ASSERT_EQ(handle->GetScreenId(), INVALID_SCREEN_ID);
}

/*
 * Function: GetScreenIdsString_MultipleScreens
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test GetScreenIdsString contains IDs of all connected screens
 */
HWTEST_F(MultiVsyncManagerTest, GetScreenIdsString_MultipleScreens, Function | MediumTest | Level0)
{
    constexpr ScreenId screenIdA = 416;
    constexpr ScreenId screenIdB = 417;
    vsyncManager_->OnScreenConnected(screenIdA, nullptr);
    vsyncManager_->OnScreenConnected(screenIdB, nullptr);
    auto str = vsyncManager_->GetScreenIdsString();
    ASSERT_NE(str.find(std::to_string(screenIdA)), std::string::npos);
    ASSERT_NE(str.find(std::to_string(screenIdB)), std::string::npos);
}

/*
 * Function: MigrateFloatingAppConnectionsLocked_WithFloatingConns
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test MigrateFloatingAppConnectionsLocked migrates floating connections between screens
 */
HWTEST_F(MultiVsyncManagerTest, MigrateFloatingAppConnectionsLocked_WithFloatingConns, Function | MediumTest | Level0)
{
    constexpr ScreenId srcScreenId = 418;
    constexpr ScreenId dstScreenId = 419;
    vsyncManager_->OnScreenConnected(srcScreenId, nullptr);
    vsyncManager_->OnScreenConnected(dstScreenId, nullptr);
    auto srcHandle = vsyncManager_->GetHandleImpl(srcScreenId);
    auto dstHandle = vsyncManager_->GetHandleImpl(dstScreenId);

    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = sptr<VSyncConnection>::MakeSptr(srcHandle->GetVsyncAppDistributor(), "floating_conn",
        token->AsObject());
    conn->SetConnectionBindType(ConnectionBindType::MAIN_SCREEN);
    srcHandle->GetVsyncAppDistributor()->AddConnection(conn);

    vsyncManager_->MigrateFloatingAppConnectionsLocked(srcScreenId, dstScreenId);
    ASSERT_EQ(conn->GetDistributor(), dstHandle->GetVsyncAppDistributor());
}
/*
 * Function: SwapAllAppConnectionsLocked_BetweenScreens
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test main screen switch swaps app connections between old and new main screens
 */
HWTEST_F(MultiVsyncManagerTest, SwapAllAppConnectionsLocked_BetweenScreens, Function | MediumTest | Level0)
{
    constexpr ScreenId oldMainScreenId = 501;
    constexpr ScreenId newMainScreenId = 502;
    vsyncManager_->OnScreenConnected(oldMainScreenId, nullptr);
    vsyncManager_->OnScreenConnected(newMainScreenId, nullptr);

    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        oldMainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);

    auto agent = static_cast<RSMultiVsyncManagerAgent*>(vsyncManager_->GetVsyncManagerAgent().GetRefPtr());
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    VSyncConnParam oldMainParam;
    oldMainParam.id = 1;
    oldMainParam.windowNodeId = 10;
    oldMainParam.screenId = oldMainScreenId;
    auto oldMainConn = agent->CreateAppVsyncConnection("old_main_app", token, oldMainParam);
    ASSERT_NE(oldMainConn, nullptr);
    ASSERT_EQ(vsyncManager_->AddAppVsyncConnection(oldMainConn, oldMainParam), VSYNC_ERROR_OK);

    VSyncConnParam newMainParam;
    newMainParam.id = 2;
    newMainParam.windowNodeId = 20;
    newMainParam.screenId = newMainScreenId;
    auto newMainConn = agent->CreateAppVsyncConnection("new_main_app", token, newMainParam);
    ASSERT_NE(newMainConn, nullptr);
    ASSERT_EQ(vsyncManager_->AddAppVsyncConnection(newMainConn, newMainParam), VSYNC_ERROR_OK);

    auto oldMainAppDistributor = vsyncManager_->GetVsyncAppDistributor(oldMainScreenId);
    auto newMainAppDistributor = vsyncManager_->GetVsyncAppDistributor(newMainScreenId);
    ASSERT_EQ(oldMainConn->GetDistributor(), oldMainAppDistributor);
    ASSERT_EQ(newMainConn->GetDistributor(), newMainAppDistributor);

    vsyncManager_->OnScreenPropertyChanged(
        newMainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->mainScreenId_, newMainScreenId);

    ASSERT_EQ(oldMainConn->GetDistributor(), newMainAppDistributor);
    ASSERT_EQ(newMainConn->GetDistributor(), oldMainAppDistributor);

    property->Set(false);
    vsyncManager_->OnScreenPropertyChanged(
        oldMainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->mainScreenId_, newMainScreenId);
    ASSERT_EQ(oldMainConn->GetDistributor(), newMainAppDistributor);
    ASSERT_EQ(newMainConn->GetDistributor(), oldMainAppDistributor);

    // Switch back with demotion arriving before promotion.
    vsyncManager_->OnScreenPropertyChanged(
        newMainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(oldMainConn->GetDistributor(), vsyncManager_->GetVsyncAppDistributor(INVALID_SCREEN_ID));
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        oldMainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(oldMainConn->GetDistributor(), oldMainAppDistributor);
    ASSERT_EQ(newMainConn->GetDistributor(), newMainAppDistributor);
}

/*
 * Function: OnScreenDisconnected
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test connection migration when the main screen disconnects before or after promotion.
 */
HWTEST_F(MultiVsyncManagerTest, MainScreenDisconnectAndPromotion, Function | MediumTest | Level0)
{
    for (bool disconnectFirst : {true, false}) {
        SCOPED_TRACE(disconnectFirst);
        auto manager = sptr<RSMultiVsyncManager>::MakeSptr();
        ASSERT_TRUE(manager->init(screenManager_));
        manager->OnScreenConnected(TEST_SCREEN_ID, nullptr);
        manager->OnScreenConnected(TEST_SCREEN_ID2, nullptr);
        ASSERT_EQ(manager->mainScreenId_, TEST_SCREEN_ID);

        sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
        auto rs = manager->CreateRSVSyncConnection("rs", token->AsObject());
        ASSERT_EQ(manager->AddRSVsyncConnection(rs), VSYNC_ERROR_OK);
        auto agent = manager->GetVsyncManagerAgent();
        ASSERT_NE(agent, nullptr);
        VSyncConnParam param;
        auto floating = agent->CreateAppVsyncConnection("floating", token, param);
        ASSERT_EQ(manager->AddAppVsyncConnection(floating, param), VSYNC_ERROR_OK);
        param.screenId = TEST_SCREEN_ID2;
        param.id = 1;
        auto fixed = agent->CreateAppVsyncConnection("fixed", token, param);
        ASSERT_EQ(manager->AddAppVsyncConnection(fixed, param), VSYNC_ERROR_OK);

        if (disconnectFirst) {
            manager->OnScreenDisconnected(TEST_SCREEN_ID, nullptr);
            ASSERT_EQ(manager->mainScreenId_, INVALID_SCREEN_ID);
            ASSERT_EQ(rs->GetDistributor(), manager->nullVsyncHandle_->GetVsyncRSDistributor());
            ASSERT_EQ(floating->GetDistributor(), manager->nullVsyncHandle_->GetVsyncAppDistributor());
            ASSERT_EQ(fixed->GetDistributor(), manager->GetVsyncAppDistributor(TEST_SCREEN_ID2));
        }
        auto property = sptr<ScreenProperty<bool>>::MakeSptr();
        property->Set(true);
        manager->OnScreenPropertyChanged(TEST_SCREEN_ID2, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
        if (!disconnectFirst) {
            ASSERT_EQ(fixed->GetDistributor(), manager->GetVsyncAppDistributor(TEST_SCREEN_ID));
            manager->OnScreenDisconnected(TEST_SCREEN_ID, nullptr);
        }
        ASSERT_EQ(manager->mainScreenId_, TEST_SCREEN_ID2);
        ASSERT_EQ(rs->GetDistributor(), manager->GetVsyncRSDistributor(TEST_SCREEN_ID2));
        ASSERT_EQ(floating->GetDistributor(), manager->GetVsyncAppDistributor(TEST_SCREEN_ID2));
        ASSERT_EQ(fixed->GetDistributor(), manager->GetVsyncAppDistributor(TEST_SCREEN_ID2));
    }
}

/*
 * Function: MigrateDetachedAppConnectionsLocked_ToNewMain
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test floating app connections migrate to new main screen
 */
HWTEST_F(MultiVsyncManagerTest, MigrateDetachedAppConnectionsLocked_ToNewMain, Function | MediumTest | Level0)
{
    constexpr ScreenId mainScreenId = 503;
    auto agent = static_cast<RSMultiVsyncManagerAgent*>(vsyncManager_->GetVsyncManagerAgent().GetRefPtr());
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    VSyncConnParam param;
    param.id = 1;
    param.windowNodeId = 10;
    param.screenId = INVALID_SCREEN_ID;
    auto conn = agent->CreateAppVsyncConnection("detached_app", token, param);
    ASSERT_NE(conn, nullptr);
    ASSERT_EQ(vsyncManager_->AddAppVsyncConnection(conn, param), VSYNC_ERROR_OK);

    vsyncManager_->OnScreenConnected(mainScreenId, nullptr);
    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        mainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);

    ASSERT_EQ(conn->GetDistributor(), vsyncManager_->GetVsyncAppDistributor(mainScreenId));
}

/*
 * Function: OnScreenDisconnected_MigrateAppConnectionsToMain
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test disconnecting secondary screen migrates app connection to main screen
 */
HWTEST_F(MultiVsyncManagerTest, OnScreenDisconnected_MigrateAppConnectionsToMain, Function | MediumTest | Level0)
{
    constexpr ScreenId mainScreenId = 504;
    constexpr ScreenId secondaryId = 505;
    vsyncManager_->OnScreenConnected(mainScreenId, nullptr);
    vsyncManager_->OnScreenConnected(secondaryId, nullptr);

    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        mainScreenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);

    auto agent = static_cast<RSMultiVsyncManagerAgent*>(vsyncManager_->GetVsyncManagerAgent().GetRefPtr());
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    VSyncConnParam param;
    param.id = 1;
    param.windowNodeId = 10;
    param.screenId = secondaryId;
    auto conn = agent->CreateAppVsyncConnection("secondary_app", token, param);
    ASSERT_NE(conn, nullptr);
    ASSERT_EQ(vsyncManager_->AddAppVsyncConnection(conn, param), VSYNC_ERROR_OK);

    vsyncManager_->OnScreenDisconnected(secondaryId, nullptr);
    ASSERT_EQ(conn->GetDistributor(), vsyncManager_->GetVsyncAppDistributor(mainScreenId));
}

/*
 * Function: CreateRSVSyncConnection_NoMainConnected
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test CreateRSVSyncConnection with default screen uses null handle when no main screen
 */
HWTEST_F(MultiVsyncManagerTest, CreateRSVSyncConnection_NoMainConnected, Function | MediumTest | Level0)
{
    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = vsyncManager_->CreateRSVSyncConnection("no_main_rs", token->AsObject());
    ASSERT_NE(conn, nullptr);
    ASSERT_EQ(conn->GetDistributor(), vsyncManager_->GetVsyncRSDistributor(INVALID_SCREEN_ID));
}

HWTEST_F(MultiVsyncManagerTest, AddAppVsyncConnection_MissingDistributor, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 428;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    auto handle = vsyncManager_->GetHandleImpl(screenId);
    auto saved = handle->appVSyncDistributor_;
    ASSERT_NE(saved, nullptr);
    handle->appVSyncDistributor_ = nullptr;

    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = sptr<VSyncConnection>::MakeSptr(saved, "app_null_dist", token->AsObject());
    VSyncConnParam param;
    param.id = 99;
    param.windowNodeId = 990;
    param.screenId = screenId;
    ASSERT_EQ(vsyncManager_->AddAppVsyncConnection(conn, param), VSYNC_ERROR_NULLPTR);

    handle->appVSyncDistributor_ = saved;
    vsyncManager_->OnScreenDisconnected(screenId, nullptr);
}

HWTEST_F(MultiVsyncManagerTest, AddRSVsyncConnection_NullAndMissingDistributor, Function | MediumTest | Level0)
{
    ASSERT_EQ(vsyncManager_->AddRSVsyncConnection(nullptr, INVALID_SCREEN_ID), VSYNC_ERROR_NULLPTR);

    constexpr ScreenId screenId = 427;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    auto handle = vsyncManager_->GetHandleImpl(screenId);
    auto rsDistributor = handle->GetVsyncRSDistributor();
    ASSERT_NE(rsDistributor, nullptr);
    sptr<VSyncDistributor> saved = handle->rsVSyncDistributor_;
    handle->rsVSyncDistributor_ = nullptr;

    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = sptr<VSyncConnection>::MakeSptr(saved, "rs_null_dist", token->AsObject());
    ASSERT_EQ(vsyncManager_->AddRSVsyncConnection(conn, screenId), VSYNC_ERROR_NULLPTR);

    handle->rsVSyncDistributor_ = saved;
    vsyncManager_->OnScreenDisconnected(screenId, nullptr);
}

HWTEST_F(MultiVsyncManagerTest, MigrateAllConnectionsLocked_NullOrSameDistributor, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 420;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    auto distributor = vsyncManager_->GetVsyncAppDistributor(screenId);
    ASSERT_NE(distributor, nullptr);

    vsyncManager_->MigrateAllConnectionsLocked(nullptr, distributor);
    vsyncManager_->MigrateAllConnectionsLocked(distributor, nullptr);
    vsyncManager_->MigrateAllConnectionsLocked(distributor, distributor);
    ASSERT_EQ(vsyncManager_->GetVsyncAppDistributor(screenId), distributor);
    vsyncManager_->OnScreenDisconnected(screenId, nullptr);
}

HWTEST_F(MultiVsyncManagerTest, MigrateAppVsyncConnectionLocked_RollbackOnAddFailure, Function | MediumTest | Level0)
{
    constexpr ScreenId srcScreenId = 421;
    constexpr ScreenId dstScreenId = 422;
    vsyncManager_->OnScreenConnected(srcScreenId, nullptr);
    vsyncManager_->OnScreenConnected(dstScreenId, nullptr);
    auto srcDistributor = vsyncManager_->GetVsyncAppDistributor(srcScreenId);
    auto dstDistributor = vsyncManager_->GetVsyncAppDistributor(dstScreenId);
    ASSERT_NE(srcDistributor, nullptr);
    ASSERT_NE(dstDistributor, nullptr);

    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto conn = sptr<VSyncConnection>::MakeSptr(srcDistributor, "rollback_conn", token->AsObject());
    ASSERT_EQ(srcDistributor->AddConnection(conn), VSYNC_ERROR_OK);
    // The connection already lives in dst, so AddConnection fails and triggers the rollback path.
    ASSERT_EQ(dstDistributor->AddConnection(conn), VSYNC_ERROR_OK);

    auto res = vsyncManager_->MigrateAppVsyncConnectionLocked(conn, dstDistributor);
    ASSERT_EQ(res, VSYNC_ERROR_INVALID_ARGUMENTS);
    ASSERT_EQ(conn->GetDistributor(), srcDistributor);

    (void)srcDistributor->RemoveConnection(conn);
    (void)dstDistributor->RemoveConnection(conn);
    vsyncManager_->OnScreenDisconnected(dstScreenId, nullptr);
    vsyncManager_->OnScreenDisconnected(srcScreenId, nullptr);
}

HWTEST_F(MultiVsyncManagerTest, MigrateFloatingAppConnectionsLocked_DistributorBranches, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 425;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    auto distributor = vsyncManager_->GetVsyncAppDistributor(screenId);
    ASSERT_NE(distributor, nullptr);

    vsyncManager_->MigrateFloatingAppConnectionsLocked(nullptr, distributor);
    vsyncManager_->MigrateFloatingAppConnectionsLocked(distributor, nullptr);
    vsyncManager_->MigrateFloatingAppConnectionsLocked(distributor, distributor);
    ASSERT_EQ(vsyncManager_->GetVsyncAppDistributor(screenId), distributor);

    vsyncManager_->OnScreenDisconnected(screenId, nullptr);
}

HWTEST_F(MultiVsyncManagerTest, MigrateFloatingAppConnectionsLocked_SameScreen, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 426;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    auto distributor = vsyncManager_->GetVsyncAppDistributor(screenId);
    ASSERT_NE(distributor, nullptr);

    vsyncManager_->MigrateFloatingAppConnectionsLocked(screenId, screenId);
    ASSERT_EQ(vsyncManager_->GetVsyncAppDistributor(screenId), distributor);

    vsyncManager_->OnScreenDisconnected(screenId, nullptr);
}

HWTEST_F(MultiVsyncManagerTest, OnScreenPropertyChanged_PowerStatus_BothComponentsNull,
    Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 113;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    auto handle = vsyncManager_->GetHandleImpl(screenId);
    ASSERT_NE(handle, nullptr);
    auto rsHandle = static_cast<RSVsyncHandle*>(handle.GetRefPtr());
    auto savedSampler = rsHandle->vsyncSampler_;
    auto savedRs = rsHandle->rsVSyncDistributor_;
    rsHandle->vsyncSampler_ = nullptr;
    rsHandle->rsVSyncDistributor_ = nullptr;
    size_t prevSize = vsyncManager_->physicalScreens_.size();

    sptr<ScreenProperty<uint32_t>> property = sptr<ScreenProperty<uint32_t>>::MakeSptr();
    property->Set(static_cast<uint32_t>(ScreenPowerStatus::POWER_STATUS_ON));
    vsyncManager_->OnScreenPropertyChanged(screenId, ScreenPropertyType::POWER_STATUS, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->physicalScreens_.size(), prevSize);

    rsHandle->vsyncSampler_ = savedSampler;
    rsHandle->rsVSyncDistributor_ = savedRs;
    vsyncManager_->OnScreenDisconnected(screenId, nullptr);
}

HWTEST_F(MultiVsyncManagerTest, RegSetScreenVsyncEnabledForRenderService_NullSampler,
    Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 112;
    vsyncManager_->OnScreenConnected(screenId, nullptr);
    auto handle = vsyncManager_->GetHandleImpl(screenId);
    ASSERT_NE(handle, nullptr);
    auto savedSampler = static_cast<RSVsyncHandle*>(handle.GetRefPtr())->vsyncSampler_;
    static_cast<RSVsyncHandle*>(handle.GetRefPtr())->vsyncSampler_ = nullptr;
    vsyncManager_->RegSetScreenVsyncEnabledCallbackForRenderService(screenId, nullptr);
    static_cast<RSVsyncHandle*>(handle.GetRefPtr())->vsyncSampler_ = savedSampler;
    SUCCEED();
}

HWTEST_F(MultiVsyncManagerTest, SetPhysicalScreenNumOnAllHandles_SkipsNullDistributor,
    Function | MediumTest | Level0)
{
    constexpr ScreenId detachedScreenId = 321;
    constexpr ScreenId triggerScreenId = 322;
    vsyncManager_->OnScreenConnected(detachedScreenId, nullptr);
    auto handle = vsyncManager_->GetHandleImpl(detachedScreenId);
    ASSERT_NE(handle, nullptr);
    auto rsHandle = static_cast<RSVsyncHandle*>(handle.GetRefPtr());
    auto savedRs = rsHandle->rsVSyncDistributor_;
    rsHandle->rsVSyncDistributor_ = nullptr;

    ASSERT_EQ(vsyncManager_->GetVsyncRSDistributor(detachedScreenId), nullptr);
    // Connecting another screen re-broadcasts the count to every handle.
    ASSERT_EQ(vsyncManager_->OnScreenConnected(triggerScreenId, nullptr), triggerScreenId);
    // The detached handle stays null: the broadcast ran and skipped it without recreating it.
    ASSERT_EQ(vsyncManager_->GetVsyncRSDistributor(detachedScreenId), nullptr);

    rsHandle->rsVSyncDistributor_ = savedRs;
    vsyncManager_->OnScreenDisconnected(triggerScreenId, nullptr);
    vsyncManager_->OnScreenDisconnected(detachedScreenId, nullptr);
}

HWTEST_F(MultiVsyncManagerTest, SwapAllAppConnectionsLocked_DifferentScreens, Function | MediumTest | Level0)
{
    constexpr ScreenId srcScreenId = 423;
    constexpr ScreenId dstScreenId = 424;
    vsyncManager_->OnScreenConnected(srcScreenId, nullptr);
    vsyncManager_->OnScreenConnected(dstScreenId, nullptr);
    auto srcDistributor = vsyncManager_->GetVsyncAppDistributor(srcScreenId);
    auto dstDistributor = vsyncManager_->GetVsyncAppDistributor(dstScreenId);
    ASSERT_NE(srcDistributor, nullptr);
    ASSERT_NE(dstDistributor, nullptr);

    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    auto srcConn = sptr<VSyncConnection>::MakeSptr(srcDistributor, "swap_src", token->AsObject());
    auto dstConn = sptr<VSyncConnection>::MakeSptr(dstDistributor, "swap_dst", token->AsObject());
    ASSERT_EQ(srcDistributor->AddConnection(srcConn), VSYNC_ERROR_OK);
    ASSERT_EQ(dstDistributor->AddConnection(dstConn), VSYNC_ERROR_OK);

    vsyncManager_->SwapAllAppConnectionsLocked(srcScreenId, dstScreenId);
    ASSERT_EQ(dstConn->GetDistributor(), srcDistributor);
    ASSERT_NE(srcConn->GetDistributor(), srcDistributor);

    (void)srcDistributor->RemoveConnection(dstConn);
    if (srcConn->GetDistributor() != nullptr) {
        (void)srcConn->GetDistributor()->RemoveConnection(srcConn);
    }
    vsyncManager_->OnScreenDisconnected(dstScreenId, nullptr);
    vsyncManager_->OnScreenDisconnected(srcScreenId, nullptr);
}

HWTEST_F(MultiVsyncManagerTest, InitVsyncGeneratorForDVsyncLocked_NullGenerator, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 610;
    ASSERT_EQ(vsyncManager_->OnScreenConnected(screenId, nullptr), screenId);
    auto idsBefore = vsyncManager_->GetAllScreenIds();
    auto idsAfter = vsyncManager_->GetAllScreenIds();
    ASSERT_EQ(idsAfter.size(), idsBefore.size());
    ASSERT_TRUE(std::find(idsAfter.begin(), idsAfter.end(), screenId) != idsAfter.end());
    ASSERT_NE(vsyncManager_->GetVsyncGenerator(screenId), nullptr);

    vsyncManager_->OnScreenDisconnected(screenId, nullptr);
}

HWTEST_F(MultiVsyncManagerTest, MigrateAllAppConnectionsLocked_TwoParamGuards, Function | MediumTest | Level0)
{
    constexpr ScreenId screenIdA = 611;
    constexpr ScreenId unknownScreenId = 61999;
    ASSERT_EQ(vsyncManager_->OnScreenConnected(screenIdA, nullptr), screenIdA);
    size_t countBefore = vsyncManager_->GetAllScreenIds().size();

    // Same source and destination screen returns early.
    vsyncManager_->MigrateAllAppConnectionsLocked(screenIdA, screenIdA);
    // Destination screen not in vsyncHandles_ returns early.
    vsyncManager_->MigrateAllAppConnectionsLocked(screenIdA, unknownScreenId);
    // Source screen not in vsyncHandles_ returns early.
    vsyncManager_->MigrateAllAppConnectionsLocked(unknownScreenId, screenIdA);

    ASSERT_EQ(vsyncManager_->GetAllScreenIds().size(), countBefore);
    ASSERT_NE(vsyncManager_->GetVsyncAppDistributor(screenIdA), nullptr);

    vsyncManager_->OnScreenDisconnected(screenIdA, nullptr);
}

HWTEST_F(MultiVsyncManagerTest, MigrateAppVsyncConnectionLocked_FromNullSourceDistributor,
    Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 612;
    ASSERT_EQ(vsyncManager_->OnScreenConnected(screenId, nullptr), screenId);
    auto handle = vsyncManager_->GetHandleImpl(screenId);
    ASSERT_NE(handle, nullptr);
    auto dstDistributor = handle->GetVsyncAppDistributor();
    ASSERT_NE(dstDistributor, nullptr);

    sptr<VSyncIConnectionToken> token = new IRemoteStub<VSyncIConnectionToken>();
    // A connection not bound to any distributor exercises the srcDistributor == nullptr branch.
    auto conn = sptr<VSyncConnection>::MakeSptr(nullptr, "migrate_from_null_src", token->AsObject());
    ASSERT_NE(conn, nullptr);
    ASSERT_EQ(conn->GetDistributor(), nullptr);

    auto res = vsyncManager_->MigrateAppVsyncConnectionLocked(conn, dstDistributor);
    ASSERT_EQ(res, VSYNC_ERROR_OK);
    ASSERT_EQ(conn->GetDistributor(), dstDistributor);

    (void)dstDistributor->RemoveConnection(conn);
    vsyncManager_->OnScreenDisconnected(screenId, nullptr);
}

HWTEST_F(MultiVsyncManagerTest, OnScreenDisconnected_ClearsPrevMainScreenId, Function | MediumTest | Level0)
{
    constexpr ScreenId screenId = 613;
    ASSERT_EQ(vsyncManager_->OnScreenConnected(screenId, nullptr), screenId);

    sptr<ScreenProperty<bool>> property = sptr<ScreenProperty<bool>>::MakeSptr();
    property->Set(true);
    vsyncManager_->OnScreenPropertyChanged(
        screenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->mainScreenId_, screenId);

    // Demoting the current main records it in prevMainScreenId_ and clears mainScreenId_.
    property->Set(false);
    vsyncManager_->OnScreenPropertyChanged(
        screenId, ScreenPropertyType::IS_MAIN_SCREEN, property, nullptr, false);
    ASSERT_EQ(vsyncManager_->prevMainScreenId_, screenId);
    ASSERT_EQ(vsyncManager_->mainScreenId_, INVALID_SCREEN_ID);

    // Disconnecting the recorded previous main must clear prevMainScreenId_.
    vsyncManager_->OnScreenDisconnected(screenId, nullptr);
    ASSERT_EQ(vsyncManager_->prevMainScreenId_, INVALID_SCREEN_ID);
}

class RSMultiVsyncManagerTest : public testing::Test {
public:
    void SetUp() override;
    void TearDown() override;

    sptr<RSMultiVsyncManager> multiVsyncManager_ = nullptr;
    sptr<RSScreenManager> multiScreenManager_ = nullptr;
    static constexpr ScreenId TEST_SCREEN_ID = 100;
    static constexpr ScreenId TEST_SCREEN_ID_SECOND = 101;
    static constexpr ScreenId UNKNOWN_SCREEN_ID = 999;
};

void RSMultiVsyncManagerTest::SetUp()
{
    multiScreenManager_ = sptr<RSScreenManager>::MakeSptr();
    multiVsyncManager_ = sptr<RSMultiVsyncManager>::MakeSptr();
    ASSERT_TRUE(multiVsyncManager_->init(multiScreenManager_));
}

void RSMultiVsyncManagerTest::TearDown()
{
    multiVsyncManager_ = nullptr;
    multiScreenManager_ = nullptr;
}

/*
* Function: MultiOnScreenConnectedTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: OnScreenConnected creates a per-screen handle and returns the screen id
*/
HWTEST_F(RSMultiVsyncManagerTest, MultiOnScreenConnectedTest, Function | MediumTest| Level0)
{
    EXPECT_EQ(multiVsyncManager_->OnScreenConnected(TEST_SCREEN_ID, nullptr), TEST_SCREEN_ID);
    auto screenIds = multiVsyncManager_->GetAllScreenIds();
    ASSERT_EQ(screenIds.size(), 1u);
    EXPECT_EQ(screenIds[0], TEST_SCREEN_ID);
    EXPECT_EQ(multiVsyncManager_->physicalScreens_.size(), 1u);
    // The first connected screen becomes the main screen, so the default GetHandle() resolves to
    // the same per-screen handle as GetHandle(TEST_SCREEN_ID).
    EXPECT_EQ(multiVsyncManager_->GetHandle(TEST_SCREEN_ID), multiVsyncManager_->GetHandle());
}

/*
* Function: MultiRegSetScreenVsyncEnabledCallbackForRenderServiceTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: the callback is registered on the screen sampler and the enabled id is set
 */
HWTEST_F(RSMultiVsyncManagerTest, MultiRegSetScreenVsyncEnabledCallbackForRenderServiceTest,
    Function | MediumTest| Level0)
{
    multiVsyncManager_->OnScreenConnected(TEST_SCREEN_ID, nullptr);
    auto sampler = multiVsyncManager_->GetVsyncSampler(TEST_SCREEN_ID);
    ASSERT_NE(sampler, nullptr);
    multiVsyncManager_->RegSetScreenVsyncEnabledCallbackForRenderService(TEST_SCREEN_ID, nullptr);
    EXPECT_EQ(sampler->GetVsyncEnabledScreenId(), TEST_SCREEN_ID);
    auto samplerImpl = static_cast<impl::VSyncSampler*>(sampler.GetRefPtr());
    EXPECT_NE(samplerImpl->setScreenVsyncEnabledCallback_, nullptr);
    // unknown screen id falls back to nullVsyncHandle_ and must not crash
    multiVsyncManager_->RegSetScreenVsyncEnabledCallbackForRenderService(UNKNOWN_SCREEN_ID, nullptr);
}

/*
* Function: MultiSetPhysicalScreenNumOnAllHandlesLockedTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: broadcast skips null handles and tolerates repeated calls
 */
HWTEST_F(RSMultiVsyncManagerTest, MultiSetPhysicalScreenNumOnAllHandlesLockedTest,
    Function | MediumTest| Level3)
{
    multiVsyncManager_->OnScreenConnected(TEST_SCREEN_ID, nullptr);
    multiVsyncManager_->OnScreenConnected(TEST_SCREEN_ID_SECOND, nullptr);
    ASSERT_EQ(multiVsyncManager_->physicalScreens_.size(), 2u);
    multiVsyncManager_->vsyncHandles_[TEST_SCREEN_ID_SECOND] = nullptr;
    multiVsyncManager_->SetPhysicalScreenNumOnAllHandlesLocked();
    multiVsyncManager_->vsyncHandles_.erase(TEST_SCREEN_ID_SECOND);
    multiVsyncManager_->SetPhysicalScreenNumOnAllHandlesLocked();
    EXPECT_EQ(multiVsyncManager_->vsyncHandles_.size(), 1u);
}

/*
* Function: MultiCalibrationHandoverOnDisconnectTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: last screen's calibration state is handed over to nullVsyncHandle_ on disconnect
 */
HWTEST_F(RSMultiVsyncManagerTest, MultiCalibrationHandoverOnDisconnectTest,
    Function | MediumTest| Level0)
{
    multiVsyncManager_->OnScreenConnected(TEST_SCREEN_ID, nullptr);
    auto sampler = multiVsyncManager_->GetVsyncSampler(TEST_SCREEN_ID);
    ASSERT_NE(sampler, nullptr);
    int64_t period = 8333333; // 120Hz
    int64_t phase = 1000;
    int64_t referenceTime = 123456789;
    sampler->SetCalibrationState(period, phase, referenceTime);

    multiVsyncManager_->OnScreenDisconnected(TEST_SCREEN_ID, nullptr);
    EXPECT_TRUE(multiVsyncManager_->GetAllScreenIds().empty());

    ASSERT_NE(multiVsyncManager_->nullVsyncHandle_, nullptr);
    auto nullSampler = multiVsyncManager_->nullVsyncHandle_->GetVsyncSampler();
    ASSERT_NE(nullSampler, nullptr);
    int64_t outPeriod = 0;
    int64_t outPhase = 0;
    int64_t outReferenceTime = 0;
    nullSampler->GetCalibrationState(outPeriod, outPhase, outReferenceTime);
    EXPECT_EQ(outPeriod, period);
    EXPECT_EQ(outPhase, phase);
    EXPECT_EQ(outReferenceTime, referenceTime);
}

/*
* Function: MultiOnScreenDisconnectedUnknownTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: disconnecting an unknown screen keeps existing handles untouched
 */
HWTEST_F(RSMultiVsyncManagerTest, MultiOnScreenDisconnectedUnknownTest, Function | MediumTest| Level3)
{
    multiVsyncManager_->OnScreenConnected(TEST_SCREEN_ID, nullptr);
    multiVsyncManager_->OnScreenDisconnected(UNKNOWN_SCREEN_ID, nullptr);
    EXPECT_EQ(multiVsyncManager_->GetAllScreenIds().size(), 1u);
    EXPECT_EQ(multiVsyncManager_->physicalScreens_.size(), 1u);
}

/*
* Function: MultiHandleResolutionRefreshRateChangedTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: null property is tolerated by the new dispatch branch and handler
 */
HWTEST_F(RSMultiVsyncManagerTest, MultiHandleResolutionRefreshRateChangedTest,
    Function | MediumTest| Level3)
{
    multiVsyncManager_->OnScreenConnected(TEST_SCREEN_ID, nullptr);
    multiVsyncManager_->OnScreenPropertyChanged(TEST_SCREEN_ID,
        ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE, nullptr, nullptr, false);
    multiVsyncManager_->HandleResolutionRefreshRateChanged(TEST_SCREEN_ID, nullptr);
    SUCCEED();
}

/*
* Function: MultiVsyncHandleDestroyTest
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Destroy unregisters the sampler callback that outlives the handle
 */
HWTEST_F(RSMultiVsyncManagerTest, MultiVsyncHandleDestroyTest, Function | MediumTest| Level0)
{
    multiVsyncManager_->OnScreenConnected(TEST_SCREEN_ID, nullptr);
    multiVsyncManager_->RegSetScreenVsyncEnabledCallbackForRenderService(TEST_SCREEN_ID, nullptr);
    auto sampler = multiVsyncManager_->GetVsyncSampler(TEST_SCREEN_ID);
    ASSERT_NE(sampler, nullptr);
    auto samplerImpl = static_cast<impl::VSyncSampler*>(sampler.GetRefPtr());
    ASSERT_NE(samplerImpl->setScreenVsyncEnabledCallback_, nullptr);

    auto handle = multiVsyncManager_->GetHandleImpl(TEST_SCREEN_ID);
    ASSERT_NE(handle, nullptr);
    handle->Destroy();
    EXPECT_EQ(samplerImpl->setScreenVsyncEnabledCallback_, nullptr);
}

/*
* Function: MultiHandleResolutionRefreshRateChanged_HgmDisabled
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription: Test HandleResolutionRefreshRateChanged returns early when HGM ability is disabled
*/
HWTEST_F(RSMultiVsyncManagerTest, MultiHandleResolutionRefreshRateChanged_HgmDisabled, Function | MediumTest | Level3)
{
    multiVsyncManager_->OnScreenConnected(TEST_SCREEN_ID, nullptr);
    auto sampler = multiVsyncManager_->GetVsyncSampler(TEST_SCREEN_ID);
    ASSERT_NE(sampler, nullptr);
    int64_t periodBefore = sampler->GetPeriod();

    // HGM ability disabled: HandleResolutionRefreshRateChanged returns early without touching the sampler.
    auto& hgmCore = HgmCore::Instance();
    bool savedHgmAbility = hgmCore.hgmAbilityEnabled_;
    hgmCore.hgmAbilityEnabled_ = false;
    using T = typename PropertyTypeMapper<ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE>::value_type;
    sptr<ScreenProperty<T>> property = sptr<ScreenProperty<T>>::MakeSptr();
    property->Set(std::make_tuple(1080u, 1920u, 60u));
    multiVsyncManager_->OnScreenPropertyChanged(
        TEST_SCREEN_ID, ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE, property, nullptr, false);
    hgmCore.hgmAbilityEnabled_ = savedHgmAbility;

    EXPECT_EQ(sampler->GetPeriod(), periodBefore);
}

/*
 * Function: MultiHandleResolutionRefreshRateChanged_SamplerNull
 * Type: Function
 * Rank: Important(2)
 * EnvConditions: N/A
 * CaseDescription: Test HandleResolutionRefreshRateChanged returns early when sampler is null
 */
HWTEST_F(RSMultiVsyncManagerTest, MultiHandleResolutionRefreshRateChanged_SamplerNull, Function | MediumTest | Level3)
{
    multiVsyncManager_->OnScreenConnected(TEST_SCREEN_ID, nullptr);
    auto handle = multiVsyncManager_->GetHandleImpl(TEST_SCREEN_ID);
    ASSERT_NE(handle, nullptr);
    auto savedSampler = handle->GetVsyncSampler();
    // temporarily detach sampler to cover null-sampler branch
    static_cast<RSVsyncHandle*>(handle.GetRefPtr())->vsyncSampler_ = nullptr;
    using T = typename PropertyTypeMapper<ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE>::value_type;
    sptr<ScreenProperty<T>> property = sptr<ScreenProperty<T>>::MakeSptr();
    property->Set(std::make_tuple(1080u, 1920u, 60u));
    multiVsyncManager_->OnScreenPropertyChanged(
        TEST_SCREEN_ID, ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE, property, nullptr, false);
    static_cast<RSVsyncHandle*>(handle.GetRefPtr())->vsyncSampler_ = savedSampler;
    SUCCEED();
}

HWTEST_F(RSMultiVsyncManagerTest, MultiHandleResolutionRefreshRateChanged_UnknownRateSkipsPendingPeriod,
    Function | MediumTest | Level3)
{
    multiVsyncManager_->OnScreenConnected(TEST_SCREEN_ID, nullptr);
    auto sampler = multiVsyncManager_->GetVsyncSampler(TEST_SCREEN_ID);
    ASSERT_NE(sampler, nullptr);
    auto samplerImpl = static_cast<impl::VSyncSampler*>(sampler.GetRefPtr());
    samplerImpl->pendingPeriod_ = -1;

    auto& hgmCore = HgmCore::Instance();
    bool savedHgmAbility = hgmCore.hgmAbilityEnabled_;
    hgmCore.hgmAbilityEnabled_ = true;
    using T = typename PropertyTypeMapper<ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE>::value_type;
    sptr<ScreenProperty<T>> property = sptr<ScreenProperty<T>>::MakeSptr();
    // 7Hz is not part of the ideal-period table, so GetIdealPeriod returns 0.
    property->Set(std::make_tuple(1080u, 1920u, 7u));
    multiVsyncManager_->OnScreenPropertyChanged(
        TEST_SCREEN_ID, ScreenPropertyType::PHYSICAL_RESOLUTION_REFRESHRATE, property, nullptr, false);
    hgmCore.hgmAbilityEnabled_ = savedHgmAbility;

    EXPECT_EQ(samplerImpl->pendingPeriod_, -1);
}
} // namespace
} // namespace Rosen
} // namespace OHOS
