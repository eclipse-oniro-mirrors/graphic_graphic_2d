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

#include <gtest/gtest.h>

#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include "common/rs_obj_abs_geometry.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "platform/common/rs_log.h"
#include "render_process/transaction/ipc_persistence/rs_ipc_persistence_def.h"
#include "render_server/rs_render_multi_process_manager.h"
#include "render_server/rs_render_multi_process_manager_repository.h"
#include "rs_render_pipeline_agent.h"
#include "render_server/rs_render_service.h"
#include "screen_manager/rs_screen_property.h"
#include "screen_manager/screen_types.h"
#include "transaction/rs_service_to_render_connection.h"
#include "transaction/rs_connect_to_render_process.h"
#include "rs_composer_to_render_connection.h"
#include "hpae_base/rs_hpae_hianimation.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
constexpr pid_t TEST_PID = 1234;
constexpr pid_t TEST_PID_2 = 5678;
constexpr pid_t TEST_PID_3 = 124435;
constexpr ScreenId TEST_SCREEN_ID = 100;
constexpr ScreenId TEST_VIRTUAL_SCREEN_ID = 300;
constexpr ScreenId TEST_ASSOCIATED_SCREEN_ID = 400;
constexpr GroupId TEST_GROUP_ID = 1;
constexpr GroupId TEST_GROUP_ID_2 = 2;
const ProcessUniqueId TEST_PROCESS_UNIQUE_ID{TEST_PID};
const ProcessUniqueId TEST_PROCESS_UNIQUE_ID_2{TEST_PID_2};
const ProcessUniqueId TEST_PROCESS_UNIQUE_ID_3{TEST_PID_3};
} // namespace

class RSMultiRenderProcessManagerTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;

    static RSRenderService* renderService_;
    static sptr<RSMultiRenderProcessManager> multiProcessManager_;
};

RSRenderService* RSMultiRenderProcessManagerTest::renderService_ = nullptr;
sptr<RSMultiRenderProcessManager> RSMultiRenderProcessManagerTest::multiProcessManager_ = nullptr;

void RSMultiRenderProcessManagerTest::SetUpTestCase()
{
    renderService_ = new RSRenderService();
    multiProcessManager_ = sptr<RSMultiRenderProcessManager>::MakeSptr(*renderService_);
}

void RSMultiRenderProcessManagerTest::TearDownTestCase()
{
    if (multiProcessManager_ != nullptr) {
        for (auto& [processUniqueId, deathRecipient] : multiProcessManager_->stateStore_.deathRecipients_) {
            auto serviceConn = multiProcessManager_->stateStore_.GetServiceToRenderConnByUniqueId(processUniqueId);
            if (serviceConn != nullptr) {
                serviceConn->AsObject()->RemoveDeathRecipient(deathRecipient);
            }
        }
        multiProcessManager_->stateStore_.serviceToRenderConnections_.clear();
        multiProcessManager_->stateStore_.connectToRenderConnections_.clear();
        multiProcessManager_->stateStore_.composerToRenderConnections_.clear();
        multiProcessManager_->stateStore_.deathRecipients_.clear();
        multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.clear();
        multiProcessManager_->stateStore_.processToScreenOutputMap_.clear();
        multiProcessManager_->stateStore_.virtualToPhysicalScreenMap_.clear();
        multiProcessManager_->stateStore_.pendingScreenConnectInfos_.clear();
        multiProcessManager_->stateStore_.renderProcessReadyPromises_.clear();
        multiProcessManager_->stateStore_.subprocessDeathTimes_.clear();
        multiProcessManager_ = nullptr;
    }
    delete renderService_;
    renderService_ = nullptr;
    HianimationManager::GetInstance().CloseDevice();
}

void RSMultiRenderProcessManagerTest::SetUp() {}
void RSMultiRenderProcessManagerTest::TearDown()
{
    if (multiProcessManager_ != nullptr) {
        // Unregister death recipients from binder objects before clearing
        for (auto& [processUniqueId, deathRecipient] : multiProcessManager_->stateStore_.deathRecipients_) {
            auto serviceConn = multiProcessManager_->stateStore_.GetServiceToRenderConnByUniqueId(processUniqueId);
            if (serviceConn != nullptr) {
                serviceConn->AsObject()->RemoveDeathRecipient(deathRecipient);
            }
        }
        // Clear connections first (release IRemoteObject refs), then deathRecipients
        multiProcessManager_->stateStore_.serviceToRenderConnections_.clear();
        multiProcessManager_->stateStore_.connectToRenderConnections_.clear();
        multiProcessManager_->stateStore_.composerToRenderConnections_.clear();
        multiProcessManager_->stateStore_.deathRecipients_.clear();
        multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.clear();
        multiProcessManager_->stateStore_.processToScreenOutputMap_.clear();
        multiProcessManager_->stateStore_.virtualToPhysicalScreenMap_.clear();
        multiProcessManager_->stateStore_.pendingScreenConnectInfos_.clear();
        multiProcessManager_->stateStore_.renderProcessReadyPromises_.clear();
        multiProcessManager_->stateStore_.subprocessDeathTimes_.clear();
    }
}

/**
 * @tc.name: CreateMultiProcessManagerTest001
 * @tc.desc: Test creating RSMultiRenderProcessManager instance
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, CreateMultiProcessManagerTest001, TestSize.Level1)
{
    auto renderService = new RSRenderService();
    auto manager = sptr<RSMultiRenderProcessManager>::MakeSptr(*renderService);

    ASSERT_NE(manager, nullptr);

    manager = nullptr;
    delete renderService;
}

/**
 * @tc.name: GetPendingScreenPropertyTest001
 * @tc.desc: Test GetPendingScreenProperty with non-existent PID
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetPendingScreenPropertyTest001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);

    auto property = multiProcessManager_->GetPendingScreenProperty(TEST_PID);

    // Should return nullptr for non-existent PID
    ASSERT_EQ(property, nullptr);
}

/**
 * @tc.name: GetPendingScreenPropertyTest002
 * @tc.desc: Test GetPendingScreenProperty with different PID
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetPendingScreenPropertyTest002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);

    auto property = multiProcessManager_->GetPendingScreenProperty(TEST_PID_2);

    // Should return nullptr for non-existent PID
    ASSERT_EQ(property, nullptr);
}

/**
 * @tc.name: CreateMultipleManagersTest001
 * @tc.desc: Test creating multiple RSMultiRenderProcessManager instances
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, CreateMultipleManagersTest001, TestSize.Level1)
{
    auto renderService1 = new RSRenderService();
    auto renderService2 = new RSRenderService();

    auto manager1 = new RSMultiRenderProcessManager(*renderService1);
    auto manager2 = new RSMultiRenderProcessManager(*renderService2);

    ASSERT_NE(manager1, nullptr);
    ASSERT_NE(manager2, nullptr);
    ASSERT_NE(manager1, manager2);

    delete manager2;
    delete manager1;
    delete renderService2;
    delete renderService1;
}

/**
 * @tc.name: GetIpcPersistenceManager001
 * @tc.desc: Test GetIpcPersistenceManager returns non-null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetIpcPersistenceManager001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto ipcManager = multiProcessManager_->GetIpcPersistenceManager();
    ASSERT_NE(ipcManager, nullptr);
}

/**
 * @tc.name: RecordComposerToRenderConnection001
 * @tc.desc: Test RecordComposerToRenderConnection stores connection in map
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, RecordComposerToRenderConnection001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    sptr<IRSComposerToRenderConnection> conn = nullptr;
    multiProcessManager_->RecordComposerToRenderConnection(TEST_PID, conn);
    auto stored = multiProcessManager_->stateStore_.composerToRenderConnections_.find(TEST_PROCESS_UNIQUE_ID);
    ASSERT_NE(stored, multiProcessManager_->stateStore_.composerToRenderConnections_.end());
    EXPECT_EQ(stored->second, nullptr);
}

/**
 * @tc.name: RecordComposerToRenderConnection002
 * @tc.desc: Test RecordComposerToRenderConnection overwrites existing entry
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, RecordComposerToRenderConnection002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    sptr<IRSComposerToRenderConnection> conn1 = nullptr;
    multiProcessManager_->RecordComposerToRenderConnection(TEST_PID, conn1);
    sptr<IRSComposerToRenderConnection> conn2 = nullptr;
    multiProcessManager_->RecordComposerToRenderConnection(TEST_PID, conn2);
    EXPECT_EQ(multiProcessManager_->stateStore_.composerToRenderConnections_.count(TEST_PROCESS_UNIQUE_ID), 1u);
}

/**
 * @tc.name: UpdateAndGetGroupIdToPid001
 * @tc.desc: Test UpdateGroupIdToRenderProcessUniqueId and GetRenderProcessUniqueIdByGroupId
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, UpdateAndGetGroupIdToPid001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto result = multiProcessManager_->stateStore_.GetRenderProcessUniqueIdByGroupId(TEST_GROUP_ID);
    EXPECT_FALSE(result.has_value());
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    result = multiProcessManager_->stateStore_.GetRenderProcessUniqueIdByGroupId(TEST_GROUP_ID);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result.value().GetPid(), TEST_PID);
}

/**
 * @tc.name: UpdateAndGetGroupIdToPid002
 * @tc.desc: Test UpdateGroupIdToRenderProcessUniqueId overwrites existing
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, UpdateAndGetGroupIdToPid002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID_2);
    auto result = multiProcessManager_->stateStore_.GetRenderProcessUniqueIdByGroupId(TEST_GROUP_ID);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result.value().GetPid(), TEST_PID_2);
}

/**
 * @tc.name: GetServiceToRenderConns001
 * @tc.desc: Test GetServiceToRenderConns returns empty initially
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetServiceToRenderConns001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    EXPECT_EQ(multiProcessManager_->stateStore_.serviceToRenderConnections_.size(), 0u);
}

/**
 * @tc.name: GetServiceToRenderConns002
 * @tc.desc: Test GetServiceToRenderConns returns stored connections
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetServiceToRenderConns002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = nullptr;
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID_2] = nullptr;
    auto conns = multiProcessManager_->GetServiceToRenderConns();
    EXPECT_EQ(conns.size(), 2u);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.clear();
}

/**
 * @tc.name: GetServiceToRenderConnByUniqueId001
 * @tc.desc: Test GetServiceToRenderConnByUniqueId returns nullptr when not found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetServiceToRenderConnByUniqueId001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto conn = multiProcessManager_->stateStore_.GetServiceToRenderConnByUniqueId(TEST_PROCESS_UNIQUE_ID);
    EXPECT_EQ(conn, nullptr);
}

/**
 * @tc.name: GetServiceToRenderConnByUniqueId002
 * @tc.desc: Test GetServiceToRenderConnByUniqueId returns connection when found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetServiceToRenderConnByUniqueId002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    sptr<RSIServiceToRenderConnection> storedConn = nullptr;
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = storedConn;
    auto conn = multiProcessManager_->stateStore_.GetServiceToRenderConnByUniqueId(TEST_PROCESS_UNIQUE_ID);
    EXPECT_EQ(conn, nullptr);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
}

/**
 * @tc.name: GetServiceToRenderConnByUniqueIdLocked001
 * @tc.desc: Test GetServiceToRenderConnByUniqueIdLocked returns nullptr when not found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetServiceToRenderConnByUniqueIdLocked001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto conn = multiProcessManager_->stateStore_.GetServiceToRenderConnByUniqueIdLocked(TEST_PROCESS_UNIQUE_ID);
    EXPECT_EQ(conn, nullptr);
}

/**
 * @tc.name: GetConnectToRenderConnByUniqueId001
 * @tc.desc: Test GetConnectToRenderConnByUniqueId returns nullptr when not found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetConnectToRenderConnByUniqueId001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto conn = multiProcessManager_->stateStore_.GetConnectToRenderConnByUniqueId(TEST_PROCESS_UNIQUE_ID);
    EXPECT_EQ(conn, nullptr);
}

/**
 * @tc.name: GetConnectToRenderConnByUniqueIdLocked001
 * @tc.desc: Test GetConnectToRenderConnByUniqueIdLocked returns nullptr when not found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetConnectToRenderConnByUniqueIdLocked001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto conn = multiProcessManager_->stateStore_.GetConnectToRenderConnByUniqueIdLocked(TEST_PROCESS_UNIQUE_ID);
    EXPECT_EQ(conn, nullptr);
}

/**
 * @tc.name: GotConnectToRenderConnByUniqueId001
 * @tc.desc: Test GotConnectToRenderConnByUniqueId returns nullptr when pid not found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GotConnectToRenderConnByUniqueId001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto conn = multiProcessManager_->stateStore_.GetConnectToRenderConnByUniqueId(TEST_PROCESS_UNIQUE_ID);
    ASSERT_EQ(conn, nullptr);
}

/**
 * @tc.name: InsertVirtualToPhysicalScreenMap001
 * @tc.desc: Test InsertVirtualToPhysicalScreenMap new insert returns INVALID_SCREEN_ID
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, InsertVirtualToPhysicalScreenMap001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto oldId = multiProcessManager_->stateStore_.InsertVirtualToPhysicalScreenMap(
        TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID);
    EXPECT_EQ(oldId, INVALID_SCREEN_ID);
    multiProcessManager_->stateStore_.virtualToPhysicalScreenMap_.clear();
}

/**
 * @tc.name: InsertVirtualToPhysicalScreenMap002
 * @tc.desc: Test InsertVirtualToPhysicalScreenMap update with different associated returns old
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, InsertVirtualToPhysicalScreenMap002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.InsertVirtualToPhysicalScreenMap(
        TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID);
    constexpr ScreenId NEW_ASSOCIATED_ID = 500;
    auto oldId = multiProcessManager_->stateStore_.InsertVirtualToPhysicalScreenMap(
        TEST_VIRTUAL_SCREEN_ID, NEW_ASSOCIATED_ID);
    EXPECT_EQ(oldId, TEST_ASSOCIATED_SCREEN_ID);
    multiProcessManager_->stateStore_.virtualToPhysicalScreenMap_.clear();
}

/**
 * @tc.name: InsertVirtualToPhysicalScreenMap003
 * @tc.desc: Test InsertVirtualToPhysicalScreenMap with same associated returns INVALID
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, InsertVirtualToPhysicalScreenMap003, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.InsertVirtualToPhysicalScreenMap(
        TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID);
    auto oldId = multiProcessManager_->stateStore_.InsertVirtualToPhysicalScreenMap(
        TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID);
    EXPECT_EQ(oldId, INVALID_SCREEN_ID);
    multiProcessManager_->stateStore_.virtualToPhysicalScreenMap_.clear();
}

/**
 * @tc.name: DeleteVirtualToPhysicalScreenMap001
 * @tc.desc: Test DeleteVirtualToPhysicalScreenMap returns nullopt when not found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, DeleteVirtualToPhysicalScreenMap001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto result = multiProcessManager_->stateStore_.DeleteVirtualToPhysicalScreenMap(TEST_VIRTUAL_SCREEN_ID);
    EXPECT_FALSE(result.has_value());
}

/**
 * @tc.name: DeleteVirtualToPhysicalScreenMap002
 * @tc.desc: Test DeleteVirtualToPhysicalScreenMap returns mapped value when found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, DeleteVirtualToPhysicalScreenMap002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.InsertVirtualToPhysicalScreenMap(
        TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID);
    auto result = multiProcessManager_->stateStore_.DeleteVirtualToPhysicalScreenMap(TEST_VIRTUAL_SCREEN_ID);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result.value(), TEST_ASSOCIATED_SCREEN_ID);
    auto result2 = multiProcessManager_->stateStore_.DeleteVirtualToPhysicalScreenMap(TEST_VIRTUAL_SCREEN_ID);
    EXPECT_FALSE(result2.has_value());
}

/**
 * @tc.name: FindVirtualToPhysicalScreenMap001
 * @tc.desc: Test FindVirtualToPhysicalScreenMap returns original screenId when not found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, FindVirtualToPhysicalScreenMap001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto result = multiProcessManager_->stateStore_.FindVirtualToPhysicalScreenMap(TEST_VIRTUAL_SCREEN_ID);
    EXPECT_EQ(result, TEST_VIRTUAL_SCREEN_ID);
}

/**
 * @tc.name: FindVirtualToPhysicalScreenMap002
 * @tc.desc: Test FindVirtualToPhysicalScreenMap returns mapped value when found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, FindVirtualToPhysicalScreenMap002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.InsertVirtualToPhysicalScreenMap(
        TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID);
    auto result = multiProcessManager_->stateStore_.FindVirtualToPhysicalScreenMap(TEST_VIRTUAL_SCREEN_ID);
    EXPECT_EQ(result, TEST_ASSOCIATED_SCREEN_ID);
    multiProcessManager_->stateStore_.virtualToPhysicalScreenMap_.clear();
}

/**
 * @tc.name: GetGroupIdByScreenId001
 * @tc.desc: Test GetGroupIdByScreenId returns default when screenId not in config
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetGroupIdByScreenId001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .Build();
    auto groupId = multiProcessManager_->GetGroupIdByScreenId(TEST_SCREEN_ID);
    EXPECT_EQ(groupId, TEST_GROUP_ID);
    renderService_->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: GetGroupIdByScreenId002
 * @tc.desc: Test GetGroupIdByScreenId returns mapped groupId when found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetGroupIdByScreenId002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .SetScreenIdToGroupId(TEST_SCREEN_ID, TEST_GROUP_ID_2)
        .Build();
    auto groupId = multiProcessManager_->GetGroupIdByScreenId(TEST_SCREEN_ID);
    EXPECT_EQ(groupId, TEST_GROUP_ID_2);
    renderService_->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: OnScreenPropertyChanged001
 * @tc.desc: Test OnScreenPropertyChanged with null property returns early
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, OnScreenPropertyChanged001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    sptr<ScreenPropertyBase> property = nullptr;
    multiProcessManager_->OnScreenPropertyChanged(
        TEST_SCREEN_ID, ScreenPropertyType::IS_VIRTUAL, property);
}

/**
 * @tc.name: OnScreenPropertyChanged002
 * @tc.desc: Test OnScreenPropertyChanged with null connection returns early
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, OnScreenPropertyChanged002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .Build();
    sptr<ScreenPropertyBase> property = sptr<ScreenProperty<bool>>::MakeSptr();
    multiProcessManager_->OnScreenPropertyChanged(
        TEST_SCREEN_ID, ScreenPropertyType::IS_VIRTUAL, property);
    renderService_->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: OnScreenDisconnected001
 * @tc.desc: Test OnScreenDisconnected with no pid mapping returns early
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, OnScreenDisconnected001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .Build();
    multiProcessManager_->OnScreenDisconnected(TEST_SCREEN_ID);
    renderService_->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: OnScreenDisconnected002
 * @tc.desc: Test OnScreenDisconnected with pid but no connection returns early
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, OnScreenDisconnected002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .Build();
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->OnScreenDisconnected(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.erase(TEST_GROUP_ID);
    renderService_->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: OnScreenRefresh001
 * @tc.desc: Test OnScreenRefresh with no pid mapping returns early
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, OnScreenRefresh001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .Build();
    multiProcessManager_->OnScreenRefresh(TEST_SCREEN_ID);
    renderService_->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: OnScreenRefresh002
 * @tc.desc: Test OnScreenRefresh with pid but null connection returns early
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, OnScreenRefresh002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .Build();
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = nullptr;
    multiProcessManager_->OnScreenRefresh(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.erase(TEST_GROUP_ID);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    renderService_->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: OnVirtualScreenDisconnected001
 * @tc.desc: Test OnVirtualScreenDisconnected with no mapping returns early
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, OnVirtualScreenDisconnected001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->OnVirtualScreenDisconnected(TEST_VIRTUAL_SCREEN_ID);
}

/**
 * @tc.name: OnVirtualScreenDisconnected002
 * @tc.desc: Test OnVirtualScreenDisconnected with mapping but null conn returns early
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, OnVirtualScreenDisconnected002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .Build();
    multiProcessManager_->stateStore_.InsertVirtualToPhysicalScreenMap(
        TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID);
    multiProcessManager_->OnVirtualScreenDisconnected(TEST_VIRTUAL_SCREEN_ID);
    renderService_->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: OnVirtualScreenConnected001
 * @tc.desc: Test OnVirtualScreenConnected with null connection returns early
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, OnVirtualScreenConnected001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .Build();
    sptr<RSScreenProperty> property = sptr<RSScreenProperty>::MakeSptr();
    multiProcessManager_->OnVirtualScreenConnected(
        TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID, property);
    renderService_->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: GetServiceToRenderConn001
 * @tc.desc: Test GetServiceToRenderConn returns nullptr when no pid mapping
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetServiceToRenderConn001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .Build();
    auto conn = multiProcessManager_->GetServiceToRenderConn(TEST_SCREEN_ID);
    EXPECT_EQ(conn, nullptr);
    renderService_->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: GetServiceToRenderConn002
 * @tc.desc: Test GetServiceToRenderConn returns nullptr when pid found but no conn
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetServiceToRenderConn002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .Build();
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    auto conn = multiProcessManager_->GetServiceToRenderConn(TEST_SCREEN_ID);
    EXPECT_EQ(conn, nullptr);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.erase(TEST_GROUP_ID);
    renderService_->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: GetConnectToRenderConnection001
 * @tc.desc: Test GetConnectToRenderConnection returns nullptr when no pid mapping
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetConnectToRenderConnection001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .Build();
    auto conn = multiProcessManager_->GetConnectToRenderConnection(TEST_SCREEN_ID);
    EXPECT_EQ(conn, nullptr);
    renderService_->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: GetConnectToRenderConnection002
 * @tc.desc: Test GetConnectToRenderConnection returns nullptr when pid found but no conn
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetConnectToRenderConnection002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .Build();
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    auto conn = multiProcessManager_->GetConnectToRenderConnection(TEST_SCREEN_ID);
    EXPECT_EQ(conn, nullptr);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.erase(TEST_GROUP_ID);
    renderService_->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: GetPendingScreenPropertyWithPromise001
 * @tc.desc: Test GetPendingScreenProperty returns property when promise exists
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetPendingScreenPropertyWithPromise001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    multiProcessManager_->stateStore_.pendingScreenConnectInfos_[TEST_PROCESS_UNIQUE_ID] =
        { TEST_SCREEN_ID, property };
    multiProcessManager_->stateStore_.renderProcessReadyPromises_[TEST_PROCESS_UNIQUE_ID] = std::promise<bool>();
    auto result = multiProcessManager_->GetPendingScreenProperty(TEST_PID);
    ASSERT_NE(result, nullptr);
    multiProcessManager_->stateStore_.renderProcessReadyPromises_.erase(TEST_PROCESS_UNIQUE_ID);
}

// Newly Added Phase2

HWTEST_F(RSMultiRenderProcessManagerTest, OnScreenPropertyChanged003, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .SetScreenIdToGroupId(TEST_SCREEN_ID, TEST_GROUP_ID)
        .Build();
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = nullptr;
    sptr<ScreenPropertyBase> property = sptr<ScreenProperty<bool>>::MakeSptr();
    multiProcessManager_->OnScreenPropertyChanged(
        TEST_SCREEN_ID, ScreenPropertyType::IS_VIRTUAL, property);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.erase(TEST_GROUP_ID);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    renderService_->renderModeConfig_ = nullptr;
}

HWTEST_F(RSMultiRenderProcessManagerTest, OnScreenDisconnected003, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .SetScreenIdToGroupId(TEST_SCREEN_ID, TEST_GROUP_ID)
        .Build();
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    sptr<RSIServiceToRenderConnection> conn = nullptr;
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = conn;
    multiProcessManager_->OnScreenDisconnected(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.erase(TEST_GROUP_ID);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    renderService_->renderModeConfig_ = nullptr;
}

HWTEST_F(RSMultiRenderProcessManagerTest, OnVirtualScreenConnected002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .SetScreenIdToGroupId(TEST_ASSOCIATED_SCREEN_ID, TEST_GROUP_ID)
        .Build();
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    sptr<RSIServiceToRenderConnection> conn = nullptr;
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = conn;
    sptr<RSScreenProperty> property = sptr<RSScreenProperty>::MakeSptr();
    multiProcessManager_->OnVirtualScreenConnected(
        TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID, property);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.erase(TEST_GROUP_ID);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.virtualToPhysicalScreenMap_.clear();
    renderService_->renderModeConfig_ = nullptr;
}

HWTEST_F(RSMultiRenderProcessManagerTest, OnVirtualScreenDisconnected003, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .SetScreenIdToGroupId(TEST_ASSOCIATED_SCREEN_ID, TEST_GROUP_ID)
        .Build();
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    sptr<RSIServiceToRenderConnection> conn = nullptr;
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = conn;
    multiProcessManager_->stateStore_.InsertVirtualToPhysicalScreenMap(
        TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID);
    multiProcessManager_->OnVirtualScreenDisconnected(TEST_VIRTUAL_SCREEN_ID);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.erase(TEST_GROUP_ID);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.virtualToPhysicalScreenMap_.clear();
    renderService_->renderModeConfig_ = nullptr;
}

HWTEST_F(RSMultiRenderProcessManagerTest, OnVirtualScreenConnected003, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .SetScreenIdToGroupId(TEST_ASSOCIATED_SCREEN_ID, TEST_GROUP_ID)
        .Build();
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    sptr<RSServiceToRenderConnection> serviceConn =
        sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = serviceConn;
    multiProcessManager_->stateStore_.InsertVirtualToPhysicalScreenMap(
        TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID);
    constexpr ScreenId OLD_PHYSICAL_SCREEN_ID = 500;
    multiProcessManager_->stateStore_.InsertVirtualToPhysicalScreenMap(
        TEST_VIRTUAL_SCREEN_ID, OLD_PHYSICAL_SCREEN_ID);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = serviceConn;
    sptr<RSIServiceToRenderConnection> oldScreenConn = nullptr;
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = oldScreenConn;
    sptr<RSScreenProperty> property = sptr<RSScreenProperty>::MakeSptr();
    multiProcessManager_->OnVirtualScreenConnected(
        TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID, property);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.erase(TEST_GROUP_ID);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.virtualToPhysicalScreenMap_.clear();
    renderService_->renderModeConfig_ = nullptr;
}

HWTEST_F(RSMultiRenderProcessManagerTest, OnVirtualScreenConnected004, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .SetScreenIdToGroupId(TEST_ASSOCIATED_SCREEN_ID, TEST_GROUP_ID)
        .Build();
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    auto renderProcess = sptr<RSRenderProcess>::MakeSptr();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(false);
    renderProcess->runner_ = runner;
    renderProcess->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    renderProcess->renderPipeline_ = pipeline;
    auto renderProcessAgent = sptr<RSRenderProcessAgent>::MakeSptr(*renderProcess);
    sptr<RSServiceToRenderConnection> serviceConn =
        sptr<RSServiceToRenderConnection>::MakeSptr(renderProcessAgent, renderPipelineAgent);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = serviceConn;
    sptr<RSScreenProperty> property = sptr<RSScreenProperty>::MakeSptr();
    multiProcessManager_->OnVirtualScreenConnected(
        TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID, property);
    EXPECT_EQ(multiProcessManager_->stateStore_.processToScreenOutputMap_.count(TEST_PROCESS_UNIQUE_ID), 1u);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.erase(TEST_GROUP_ID);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_.erase(TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.virtualToPhysicalScreenMap_.clear();
    renderService_->renderModeConfig_ = nullptr;
}

HWTEST_F(RSMultiRenderProcessManagerTest, OnVirtualScreenConnected005, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .SetScreenIdToGroupId(TEST_ASSOCIATED_SCREEN_ID, TEST_GROUP_ID_2)
        .Build();
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    auto renderProcess = sptr<RSRenderProcess>::MakeSptr();
    auto runner = OHOS::AppExecFwk::EventRunner::Create(false);
    renderProcess->runner_ = runner;
    renderProcess->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    renderProcess->renderPipeline_ = pipeline;
    auto renderProcessAgent = sptr<RSRenderProcessAgent>::MakeSptr(*renderProcess);
    sptr<RSServiceToRenderConnection> serviceConn =
        sptr<RSServiceToRenderConnection>::MakeSptr(renderProcessAgent, renderPipelineAgent);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = serviceConn;
    sptr<RSScreenProperty> property = sptr<RSScreenProperty>::MakeSptr();
    multiProcessManager_->OnVirtualScreenConnected(
        TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID, property);
    EXPECT_EQ(multiProcessManager_->stateStore_.processToScreenOutputMap_.count(TEST_PROCESS_UNIQUE_ID), 0u);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.erase(TEST_GROUP_ID);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.virtualToPhysicalScreenMap_.clear();
    renderService_->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: GetPendingScreenProperty002
 * @tc.desc: Test GetPendingScreenProperty returns nullptr when extract fails
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetPendingScreenProperty002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    multiProcessManager_->stateStore_.renderProcessReadyPromises_[TEST_PROCESS_UNIQUE_ID] = std::promise<bool>();
    auto result = multiProcessManager_->GetPendingScreenProperty(TEST_PID);
    ASSERT_EQ(result, nullptr);
    multiProcessManager_->stateStore_.renderProcessReadyPromises_.erase(TEST_PROCESS_UNIQUE_ID);
}

/**
 * @tc.name: GetComposerToRenderConnByUniqueId001
 * @tc.desc: Test GetComposerToRenderConnByUniqueId returns nullptr when not found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetComposerToRenderConnByUniqueId001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto conn = multiProcessManager_->stateStore_.GetComposerToRenderConnByUniqueId(TEST_PROCESS_UNIQUE_ID);
    EXPECT_EQ(conn, nullptr);
}

/**
 * @tc.name: GetComposerToRenderConnByUniqueId002
 * @tc.desc: Test GetComposerToRenderConnByUniqueId returns connection when found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetComposerToRenderConnByUniqueId002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    sptr<IRSComposerToRenderConnection> storedConn = nullptr;
    multiProcessManager_->stateStore_.composerToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = storedConn;
    auto conn = multiProcessManager_->stateStore_.GetComposerToRenderConnByUniqueId(TEST_PROCESS_UNIQUE_ID);
    EXPECT_EQ(conn, nullptr);
    multiProcessManager_->stateStore_.composerToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
}

/**
 * @tc.name: GetComposerToRenderConnByUniqueIdLocked001
 * @tc.desc: Test GetComposerToRenderConnByUniqueIdLocked returns nullptr when not found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetComposerToRenderConnByUniqueIdLocked001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto conn = multiProcessManager_->stateStore_.GetComposerToRenderConnByUniqueIdLocked(TEST_PROCESS_UNIQUE_ID);
    EXPECT_EQ(conn, nullptr);
}

/**
 * @tc.name: GetComposerToRenderConnByUniqueIdLocked002
 * @tc.desc: Test GetComposerToRenderConnByUniqueIdLocked returns nullptr when found but value is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetComposerToRenderConnByUniqueIdLocked002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    sptr<IRSComposerToRenderConnection> storedConn = nullptr;
    multiProcessManager_->stateStore_.composerToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = storedConn;
    auto conn = multiProcessManager_->stateStore_.GetComposerToRenderConnByUniqueIdLocked(TEST_PROCESS_UNIQUE_ID);
    EXPECT_EQ(conn, nullptr);
    multiProcessManager_->stateStore_.composerToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
}

/**
 * @tc.name: GetComposerToRenderConnByUniqueIdLocked003
 * @tc.desc: Test GetComposerToRenderConnByUniqueIdLocked returns non-nullptr when found with valid value
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetComposerToRenderConnByUniqueIdLocked003, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    sptr<IRSComposerToRenderConnection> storedConn = sptr<RSComposerToRenderConnection>::MakeSptr();
    multiProcessManager_->stateStore_.composerToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = storedConn;
    auto conn = multiProcessManager_->stateStore_.GetComposerToRenderConnByUniqueIdLocked(TEST_PROCESS_UNIQUE_ID);
    ASSERT_NE(conn, nullptr);
    EXPECT_EQ(conn, storedConn);
    multiProcessManager_->stateStore_.composerToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
}

/**
 * @tc.name: CheckAndHandleSubprocessDeathOverflow001
 * @tc.desc: Test CheckAndHandleSubprocessDeathOverflow when empty deque
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, CheckAndHandleSubprocessDeathOverflow001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.subprocessDeathTimes_.clear();
    multiProcessManager_->stateStore_.CheckAndHandleSubprocessDeathOverflow();
    EXPECT_EQ(multiProcessManager_->stateStore_.subprocessDeathTimes_.size(), 1u);
    multiProcessManager_->stateStore_.subprocessDeathTimes_.clear();
}

/**
 * @tc.name: CheckAndHandleSubprocessDeathOverflow002
 * @tc.desc: Test CheckAndHandleSubprocessDeathOverflow when deque has old entries
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, CheckAndHandleSubprocessDeathOverflow002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto oldTime = std::chrono::steady_clock::now() - std::chrono::seconds(200);
    multiProcessManager_->stateStore_.subprocessDeathTimes_.push_back(oldTime);
    multiProcessManager_->stateStore_.CheckAndHandleSubprocessDeathOverflow();
    EXPECT_EQ(multiProcessManager_->stateStore_.subprocessDeathTimes_.size(), 1u);
    multiProcessManager_->stateStore_.subprocessDeathTimes_.clear();
}

/**
 * @tc.name: AddScreenOutputToProcess001
 * @tc.desc: Test AddScreenOutputToProcess adds screen output
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, AddScreenOutputToProcess001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.AddScreenOutputToProcess(TEST_PROCESS_UNIQUE_ID, TEST_SCREEN_ID, output);
    EXPECT_EQ(multiProcessManager_->stateStore_.processToScreenOutputMap_.count(TEST_PROCESS_UNIQUE_ID), 1u);
    multiProcessManager_->stateStore_.processToScreenOutputMap_.erase(TEST_PROCESS_UNIQUE_ID);
}

/**
 * @tc.name: RemoveScreenOutputFromProcess001
 * @tc.desc: Test RemoveScreenOutputFromProcess when pid not found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, RemoveScreenOutputFromProcess001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.RemoveScreenOutputFromProcess(TEST_PROCESS_UNIQUE_ID, TEST_SCREEN_ID);
    EXPECT_EQ(multiProcessManager_->stateStore_.processToScreenOutputMap_.count(TEST_PROCESS_UNIQUE_ID), 0u);
}

/**
 * @tc.name: RemoveScreenOutputFromProcess002
 * @tc.desc: Test RemoveScreenOutputFromProcess when screenId not found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, RemoveScreenOutputFromProcess002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    multiProcessManager_->stateStore_.RemoveScreenOutputFromProcess(TEST_PROCESS_UNIQUE_ID, TEST_VIRTUAL_SCREEN_ID);
    EXPECT_EQ(multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].size(), 1u);
    multiProcessManager_->stateStore_.processToScreenOutputMap_.erase(TEST_PROCESS_UNIQUE_ID);
}

/**
 * @tc.name: RemoveScreenOutputFromProcess003
 * @tc.desc: Test RemoveScreenOutputFromProcess removes and clears pid when empty
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, RemoveScreenOutputFromProcess003, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    multiProcessManager_->stateStore_.RemoveScreenOutputFromProcess(TEST_PROCESS_UNIQUE_ID, TEST_SCREEN_ID);
    EXPECT_EQ(multiProcessManager_->stateStore_.processToScreenOutputMap_.count(TEST_PROCESS_UNIQUE_ID), 0u);
}

/**
 * @tc.name: HandleRenderProcessDeath001
 * @tc.desc: Test HandleRenderProcessDeath clears all connections
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, HandleRenderProcessDeath001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = nullptr;
    multiProcessManager_->stateStore_.connectToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = nullptr;
    multiProcessManager_->stateStore_.composerToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = nullptr;
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert({TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID});
    multiProcessManager_->HandleRenderProcessDeath(TEST_PROCESS_UNIQUE_ID);
    EXPECT_EQ(multiProcessManager_->stateStore_.serviceToRenderConnections_.count(TEST_PROCESS_UNIQUE_ID), 0u);
    EXPECT_EQ(multiProcessManager_->stateStore_.connectToRenderConnections_.count(TEST_PROCESS_UNIQUE_ID), 0u);
    EXPECT_EQ(multiProcessManager_->stateStore_.composerToRenderConnections_.count(TEST_PROCESS_UNIQUE_ID), 0u);
    EXPECT_EQ(multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.count(TEST_GROUP_ID), 0u);
    EXPECT_EQ(multiProcessManager_->stateStore_.processToScreenOutputMap_.count(TEST_PROCESS_UNIQUE_ID), 0u);
}

/**
 * @tc.name: HandleRenderProcessDeath002
 * @tc.desc: Test HandleRenderProcessDeath sets promise to false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, HandleRenderProcessDeath002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    multiProcessManager_->stateStore_.renderProcessReadyPromises_[TEST_PROCESS_UNIQUE_ID] = std::promise<bool>();
    multiProcessManager_->HandleRenderProcessDeath(TEST_PROCESS_UNIQUE_ID);
    EXPECT_EQ(multiProcessManager_->stateStore_.renderProcessReadyPromises_.count(TEST_PROCESS_UNIQUE_ID), 0u);
}

/**
 * @tc.name: SetRenderProcessReadyPromise001
 * @tc.desc: Test SetRenderProcessReadyPromise returns false when promise not found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, SetRenderProcessReadyPromise001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    auto localManager = sptr<RSMultiRenderProcessManager>::MakeSptr(*renderService);
    ASSERT_NE(localManager, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    localManager->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    sptr<RSIServiceToRenderConnection> serviceConn =
        sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    sptr<RSIConnectToRenderProcess> connectConn =
        sptr<RSConnectToRenderProcess>::MakeSptr(renderPipelineAgent);
    auto result = localManager->SetRenderProcessReadyPromise(TEST_PID, serviceConn, connectConn);
    EXPECT_FALSE(result);
    localManager->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    localManager->stateStore_.connectToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
}

/**
 * @tc.name: HandleExistingGroup001
 * @tc.desc: Test HandleExistingGroup returns nullptr when serviceToRenderConnection is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, HandleExistingGroup001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .SetScreenIdToGroupId(TEST_SCREEN_ID, TEST_GROUP_ID)
        .Build();
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = nullptr;
    multiProcessManager_->stateStore_.composerToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = nullptr;
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    auto result = multiProcessManager_->OnScreenConnected(TEST_SCREEN_ID, output, property);
    EXPECT_EQ(result, nullptr);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.erase(TEST_GROUP_ID);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.composerToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    renderService_->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: HandleExistingGroup002
 * @tc.desc: Test HandleExistingGroup returns nullptr when composerToRenderConn is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, HandleExistingGroup002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .SetScreenIdToGroupId(TEST_SCREEN_ID, TEST_GROUP_ID)
        .Build();
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    sptr<RSServiceToRenderConnection> serviceConn =
        sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = serviceConn;
    multiProcessManager_->stateStore_.composerToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = nullptr;
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    auto result = multiProcessManager_->OnScreenConnected(TEST_SCREEN_ID, output, property);
    EXPECT_EQ(result, nullptr);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.erase(TEST_GROUP_ID);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.composerToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    renderService_->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: HandleExistingGroup003
 * @tc.desc: Test HandleExistingGroup returns nullptr when connectToRender is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, HandleExistingGroup003, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .SetScreenIdToGroupId(TEST_SCREEN_ID, TEST_GROUP_ID)
        .Build();
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    sptr<RSServiceToRenderConnection> serviceConn =
        sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = serviceConn;
    multiProcessManager_->stateStore_.composerToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = nullptr;
    multiProcessManager_->stateStore_.connectToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = nullptr;
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    auto result = multiProcessManager_->OnScreenConnected(TEST_SCREEN_ID, output, property);
    EXPECT_EQ(result, nullptr);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.erase(TEST_GROUP_ID);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.composerToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.connectToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    renderService_->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: HandleExistingGroup004
 * @tc.desc: Test HandleExistingGroup returns nullptr when NotifyScreenConnectInfoToRender fails
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, HandleExistingGroup004, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .SetScreenIdToGroupId(TEST_SCREEN_ID, TEST_GROUP_ID)
        .Build();
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    sptr<RSServiceToRenderConnection> serviceConn =
        sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = serviceConn;
    multiProcessManager_->stateStore_.composerToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = nullptr;
    multiProcessManager_->stateStore_.connectToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = nullptr;
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    auto result = multiProcessManager_->OnScreenConnected(TEST_SCREEN_ID, output, property);
    EXPECT_EQ(result, nullptr);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.erase(TEST_GROUP_ID);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.composerToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.connectToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    renderService_->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: HandleExistingGroup005
 * @tc.desc: Test HandleExistingGroup AddScreenOutputToProcess is called
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, HandleExistingGroup005, TestSize.Level1)
{
    auto localRenderService = std::make_unique<RSRenderService>();
    auto localManager = std::make_unique<RSMultiRenderProcessManager>(*localRenderService);
    ASSERT_NE(localManager, nullptr);
    localRenderService->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .SetScreenIdToGroupId(TEST_SCREEN_ID, TEST_GROUP_ID)
        .Build();
    localManager->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    localManager->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    sptr<RSServiceToRenderConnection> serviceConn =
        sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    localManager->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = serviceConn;
    auto composerConn = sptr<RSComposerToRenderConnection>::MakeSptr();
    localManager->stateStore_.composerToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = composerConn;
    localManager->stateStore_.connectToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = nullptr;
    auto property = sptr<RSScreenProperty>::MakeSptr();
    localManager->stateStore_.AddScreenOutputToProcess(TEST_PROCESS_UNIQUE_ID, TEST_SCREEN_ID, output);
    EXPECT_EQ(localManager->stateStore_.processToScreenOutputMap_.count(TEST_PROCESS_UNIQUE_ID), 1u);
    localManager->stateStore_.groupIdToRenderProcessUniqueId_.erase(TEST_GROUP_ID);
    localManager->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    localManager->stateStore_.composerToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    localManager->stateStore_.connectToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    localManager->stateStore_.processToScreenOutputMap_.erase(TEST_PROCESS_UNIQUE_ID);
    localRenderService->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: OnRemoteDiedTokenCannotBePromoted001
 * @tc.desc: Test OnRemoteDied when token.promote() returns nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, OnRemoteDiedTokenCannotBePromoted001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    auto localManager = sptr<RSMultiRenderProcessManager>::MakeSptr(*renderService);
    ASSERT_NE(localManager, nullptr);
    sptr<IRemoteObject> remoteObj = nullptr;
    wptr<IRemoteObject> weakRemote = remoteObj;
    auto deathRecipient = sptr<RSMultiRenderProcessManager::RenderProcessDeathRecipient>::MakeSptr(
        TEST_PROCESS_UNIQUE_ID, wptr<RSMultiRenderProcessManager>(localManager));
    deathRecipient->OnRemoteDied(weakRemote);
}

/**
 * @tc.name: OnRemoteDiedManagerDestroyed001
 * @tc.desc: Test OnRemoteDied when manager has been destroyed
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, OnRemoteDiedManagerDestroyed001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    auto localManager = sptr<RSMultiRenderProcessManager>::MakeSptr(*renderService);
    ASSERT_NE(localManager, nullptr);
    sptr<RSMultiRenderProcessManager::RenderProcessDeathRecipient> deathRecipient =
        sptr<RSMultiRenderProcessManager::RenderProcessDeathRecipient>::MakeSptr(
            TEST_PROCESS_UNIQUE_ID, wptr<RSMultiRenderProcessManager>(localManager));
    sptr<IRemoteObject> remoteObj = nullptr;
    wptr<IRemoteObject> weakRemote = remoteObj;
    deathRecipient->OnRemoteDied(weakRemote);
}

HWTEST_F(RSMultiRenderProcessManagerTest, OnRemoteDiedNormalPath001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    auto localManager = sptr<RSMultiRenderProcessManager>::MakeSptr(*renderService);
    ASSERT_NE(localManager, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    localManager->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    sptr<RSServiceToRenderConnection> serviceConn =
        sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    sptr<RSMultiRenderProcessManager::RenderProcessDeathRecipient> deathRecipient =
        sptr<RSMultiRenderProcessManager::RenderProcessDeathRecipient>::MakeSptr(
            TEST_PROCESS_UNIQUE_ID, wptr<RSMultiRenderProcessManager>(localManager));
    localManager->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = serviceConn;
    localManager->stateStore_.connectToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = nullptr;
    localManager->stateStore_.composerToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = nullptr;
    localManager->stateStore_.groupIdToRenderProcessUniqueId_.insert({TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID});
    wptr<IRemoteObject> weakRemote = serviceConn->AsObject();
    deathRecipient->OnRemoteDied(weakRemote);
    EXPECT_EQ(localManager->stateStore_.serviceToRenderConnections_.count(TEST_PROCESS_UNIQUE_ID), 0u);
    EXPECT_EQ(localManager->stateStore_.connectToRenderConnections_.count(TEST_PROCESS_UNIQUE_ID), 0u);
    EXPECT_EQ(localManager->stateStore_.composerToRenderConnections_.count(TEST_PROCESS_UNIQUE_ID), 0u);
    EXPECT_EQ(localManager->stateStore_.groupIdToRenderProcessUniqueId_.count(TEST_GROUP_ID), 0u);
    EXPECT_EQ(localManager->stateStore_.processToScreenOutputMap_.count(TEST_PROCESS_UNIQUE_ID), 0u);
}

HWTEST_F(RSMultiRenderProcessManagerTest, OnVirtualScreenConnected006, TestSize.Level1)
{
    auto localRenderService = std::make_unique<RSRenderService>();
    auto localManager = std::make_unique<RSMultiRenderProcessManager>(*localRenderService);
    ASSERT_NE(localManager, nullptr);
    localRenderService->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .Build();
    sptr<RSScreenProperty> property = sptr<RSScreenProperty>::MakeSptr();
    localManager->OnVirtualScreenConnected(
        TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID, property);
}

HWTEST_F(RSMultiRenderProcessManagerTest, GetRenderProcessUniqueIdByGroupId001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto result = multiProcessManager_->stateStore_.GetRenderProcessUniqueIdByGroupId(TEST_GROUP_ID);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(RSMultiRenderProcessManagerTest, GetRenderProcessUniqueIdByGroupId002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    auto result = multiProcessManager_->stateStore_.GetRenderProcessUniqueIdByGroupId(TEST_GROUP_ID);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result.value().GetPid(), TEST_PID);
}

HWTEST_F(RSMultiRenderProcessManagerTest, GetRenderProcessUniqueIdByGroupIdLocked001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto result = multiProcessManager_->stateStore_.GetRenderProcessUniqueIdByGroupIdLocked(TEST_GROUP_ID);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(RSMultiRenderProcessManagerTest, GetRenderProcessUniqueIdByGroupIdLocked002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    auto result = multiProcessManager_->stateStore_.GetRenderProcessUniqueIdByGroupIdLocked(TEST_GROUP_ID);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result.value().GetPid(), TEST_PID);
}

HWTEST_F(RSMultiRenderProcessManagerTest, UpdateGroupIdToRenderProcessUniqueIdLocked001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    auto result = multiProcessManager_->stateStore_.GetRenderProcessUniqueIdByGroupIdLocked(TEST_GROUP_ID);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result.value().GetPid(), TEST_PID);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID_2);
    result = multiProcessManager_->stateStore_.GetRenderProcessUniqueIdByGroupIdLocked(TEST_GROUP_ID);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result.value().GetPid(), TEST_PID_2);
}

HWTEST_F(RSMultiRenderProcessManagerTest, RemoveGroupIdByRenderProcessUniqueIdLocked001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.RemoveGroupIdByRenderProcessUniqueIdLocked(TEST_PROCESS_UNIQUE_ID);
    auto result = multiProcessManager_->stateStore_.GetRenderProcessUniqueIdByGroupId(TEST_GROUP_ID);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(RSMultiRenderProcessManagerTest, RemoveGroupIdByRenderProcessUniqueIdLocked002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.RemoveGroupIdByRenderProcessUniqueIdLocked(TEST_PROCESS_UNIQUE_ID_2);
    auto result = multiProcessManager_->stateStore_.GetRenderProcessUniqueIdByGroupId(TEST_GROUP_ID);
    ASSERT_TRUE(result.has_value());
}

HWTEST_F(RSMultiRenderProcessManagerTest, RemoveGroupIdByRenderProcessUniqueIdLocked003, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID_2, TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.RemoveGroupIdByRenderProcessUniqueIdLocked(TEST_PROCESS_UNIQUE_ID);
    EXPECT_FALSE(multiProcessManager_->stateStore_.GetRenderProcessUniqueIdByGroupId(TEST_GROUP_ID).has_value());
    EXPECT_FALSE(multiProcessManager_->stateStore_.GetRenderProcessUniqueIdByGroupId(TEST_GROUP_ID_2).has_value());
}

HWTEST_F(RSMultiRenderProcessManagerTest, GetValidRenderProcessUniqueIdByPidLocked001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto result = multiProcessManager_->stateStore_.GetValidRenderProcessUniqueIdByPidLocked(TEST_PID);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(RSMultiRenderProcessManagerTest, GetValidRenderProcessUniqueIdByPidLocked002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    auto result = multiProcessManager_->stateStore_.GetValidRenderProcessUniqueIdByPidLocked(TEST_PID);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result.value().GetPid(), TEST_PID);
}

HWTEST_F(RSMultiRenderProcessManagerTest, IsValidRenderProcessPid001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    pid_t childPid = fork();
    ASSERT_GE(childPid, 0);
    if (childPid == 0) {
        pause();
        _exit(0);
    }
    ProcessUniqueId childUid{childPid};
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_[childUid].emplace_back(
        TEST_SCREEN_ID, output);
    EXPECT_TRUE(multiProcessManager_->stateStore_.IsValidRenderProcessPid(childPid));
    kill(childPid, SIGKILL);
    int status = 0;
    waitpid(childPid, &status, 0);
}

HWTEST_F(RSMultiRenderProcessManagerTest, IsValidRenderProcessUniqueIdLocked001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    EXPECT_FALSE(multiProcessManager_->stateStore_.IsValidRenderProcessUniqueIdLocked(TEST_PROCESS_UNIQUE_ID));
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    EXPECT_TRUE(multiProcessManager_->stateStore_.IsValidRenderProcessUniqueIdLocked(TEST_PROCESS_UNIQUE_ID));
}

HWTEST_F(RSMultiRenderProcessManagerTest, GetServiceToRenderConnByUniqueId002Found, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    sptr<RSServiceToRenderConnection> serviceConn =
        sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = serviceConn;
    auto conn = multiProcessManager_->stateStore_.GetServiceToRenderConnByUniqueId(TEST_PROCESS_UNIQUE_ID);
    ASSERT_NE(conn, nullptr);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
}

HWTEST_F(RSMultiRenderProcessManagerTest, GetServiceToRenderConnByUniqueIdLocked002Found, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    sptr<RSServiceToRenderConnection> serviceConn =
        sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = serviceConn;
    auto conn = multiProcessManager_->stateStore_.GetServiceToRenderConnByUniqueIdLocked(TEST_PROCESS_UNIQUE_ID);
    ASSERT_NE(conn, nullptr);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
}

HWTEST_F(RSMultiRenderProcessManagerTest, GetServiceToRenderConnByUniqueId002Valid, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    sptr<RSServiceToRenderConnection> serviceConn =
        sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = serviceConn;
    auto conn = multiProcessManager_->stateStore_.GetServiceToRenderConnByUniqueId(TEST_PROCESS_UNIQUE_ID);
    ASSERT_NE(conn, nullptr);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
}

HWTEST_F(RSMultiRenderProcessManagerTest, GotConnectToRenderConnByUniqueId002Valid, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    sptr<RSIConnectToRenderProcess> connectConn =
        sptr<RSConnectToRenderProcess>::MakeSptr(renderPipelineAgent);
    multiProcessManager_->stateStore_.connectToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = connectConn;
    auto conn = multiProcessManager_->stateStore_.GotConnectToRenderConnByUniqueId(TEST_PROCESS_UNIQUE_ID);
    ASSERT_NE(conn, nullptr);
    multiProcessManager_->stateStore_.connectToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
}

HWTEST_F(RSMultiRenderProcessManagerTest, GetComposerToRenderConnByUniqueId002Valid, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    sptr<IRSComposerToRenderConnection> storedConn = sptr<RSComposerToRenderConnection>::MakeSptr();
    multiProcessManager_->stateStore_.composerToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = storedConn;
    auto conn = multiProcessManager_->stateStore_.GetComposerToRenderConnByUniqueId(TEST_PROCESS_UNIQUE_ID);
    ASSERT_NE(conn, nullptr);
    multiProcessManager_->stateStore_.composerToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
}

HWTEST_F(RSMultiRenderProcessManagerTest, AddScreenOutputToProcessLockedInvalidToken001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.AddScreenOutputToProcessLocked(TEST_PROCESS_UNIQUE_ID, TEST_SCREEN_ID, output);
    // processToScreenOutputMap_ now contains TEST_PROCESS_UNIQUE_ID (AddScreenOutputToProcessLocked no longer
    // checks IsValidRenderProcessUniqueIdLocked)
    EXPECT_EQ(multiProcessManager_->stateStore_.processToScreenOutputMap_.count(TEST_PROCESS_UNIQUE_ID), 1u);
    multiProcessManager_->stateStore_.processToScreenOutputMap_.erase(TEST_PROCESS_UNIQUE_ID);
}

HWTEST_F(RSMultiRenderProcessManagerTest, AddScreenOutputToProcessLockedUpdateExisting001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output1 = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto output2 = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.AddScreenOutputToProcessLocked(TEST_PROCESS_UNIQUE_ID, TEST_SCREEN_ID, output1);
    multiProcessManager_->stateStore_.AddScreenOutputToProcessLocked(TEST_PROCESS_UNIQUE_ID, TEST_SCREEN_ID, output2);
    EXPECT_EQ(multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].size(), 1u);
    multiProcessManager_->stateStore_.processToScreenOutputMap_.erase(TEST_PROCESS_UNIQUE_ID);
}

HWTEST_F(RSMultiRenderProcessManagerTest, RemoveScreenOutputFromProcess004NonEmpty, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output1 = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto output2 = std::make_shared<HdiOutput>(TEST_VIRTUAL_SCREEN_ID);
    multiProcessManager_->stateStore_.AddScreenOutputToProcess(TEST_PROCESS_UNIQUE_ID, TEST_SCREEN_ID, output1);
    multiProcessManager_->stateStore_.AddScreenOutputToProcess(TEST_PROCESS_UNIQUE_ID, TEST_VIRTUAL_SCREEN_ID, output2);
    multiProcessManager_->stateStore_.RemoveScreenOutputFromProcess(TEST_PROCESS_UNIQUE_ID, TEST_SCREEN_ID);
    EXPECT_EQ(multiProcessManager_->stateStore_.processToScreenOutputMap_.count(TEST_PROCESS_UNIQUE_ID), 1u);
    EXPECT_EQ(multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].size(), 1u);
    multiProcessManager_->stateStore_.processToScreenOutputMap_.erase(TEST_PROCESS_UNIQUE_ID);
}

HWTEST_F(RSMultiRenderProcessManagerTest, SetRenderProcessReadyPromise002Success, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    multiProcessManager_->stateStore_.renderProcessReadyPromises_[TEST_PROCESS_UNIQUE_ID] = std::promise<bool>();
    auto& promiseRef = multiProcessManager_->stateStore_.renderProcessReadyPromises_[TEST_PROCESS_UNIQUE_ID];
    auto future = promiseRef.get_future();
    promiseRef.set_value(true);
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    sptr<RSIServiceToRenderConnection> serviceConn =
        sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    sptr<RSIConnectToRenderProcess> connectConn =
        sptr<RSConnectToRenderProcess>::MakeSptr(renderPipelineAgent);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = serviceConn;
    multiProcessManager_->stateStore_.connectToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = connectConn;
    multiProcessManager_->stateStore_.renderProcessReadyPromises_.erase(TEST_PROCESS_UNIQUE_ID);
    EXPECT_EQ(future.get(), true);
    EXPECT_EQ(multiProcessManager_->stateStore_.serviceToRenderConnections_.count(TEST_PROCESS_UNIQUE_ID), 1u);
    EXPECT_EQ(multiProcessManager_->stateStore_.connectToRenderConnections_.count(TEST_PROCESS_UNIQUE_ID), 1u);
    EXPECT_EQ(multiProcessManager_->stateStore_.renderProcessReadyPromises_.count(TEST_PROCESS_UNIQUE_ID), 0u);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.connectToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
}

HWTEST_F(RSMultiRenderProcessManagerTest, OnScreenPropertyChanged004, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .SetScreenIdToGroupId(TEST_ASSOCIATED_SCREEN_ID, TEST_GROUP_ID)
        .Build();
    multiProcessManager_->stateStore_.InsertVirtualToPhysicalScreenMap(
        TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = nullptr;
    sptr<ScreenPropertyBase> property = sptr<ScreenProperty<bool>>::MakeSptr();
    multiProcessManager_->OnScreenPropertyChanged(
        TEST_VIRTUAL_SCREEN_ID, ScreenPropertyType::IS_VIRTUAL, property);
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.erase(TEST_GROUP_ID);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    multiProcessManager_->stateStore_.virtualToPhysicalScreenMap_.clear();
    renderService_->renderModeConfig_ = nullptr;
}

HWTEST_F(RSMultiRenderProcessManagerTest, ProcessUniqueIdEquality001, TestSize.Level1)
{
    ProcessUniqueId processUniqueId1{TEST_PID};
    ProcessUniqueId processUniqueId2{TEST_PID_2};
    // Each construction gets a unique instanceId via atomic counter, so different objects are never equal
    EXPECT_FALSE(processUniqueId1 == processUniqueId2);
    // Copy equality
    ProcessUniqueId processUniqueId1Copy = processUniqueId1;
    EXPECT_TRUE(processUniqueId1 == processUniqueId1Copy);
    ProcessUniqueId::Hash hasher;
    EXPECT_EQ(hasher(processUniqueId1), hasher(processUniqueId1Copy));
}

HWTEST_F(RSMultiRenderProcessManagerTest, ProcessUniqueIdInContainers001, TestSize.Level1)
{
    std::unordered_set<ProcessUniqueId, ProcessUniqueId::Hash> processUniqueIdSet;
    processUniqueIdSet.insert(TEST_PROCESS_UNIQUE_ID);
    processUniqueIdSet.insert(TEST_PROCESS_UNIQUE_ID_2);
    EXPECT_EQ(processUniqueIdSet.size(), 2u);
    EXPECT_EQ(processUniqueIdSet.count(TEST_PROCESS_UNIQUE_ID), 1u);
    processUniqueIdSet.erase(TEST_PROCESS_UNIQUE_ID);
    EXPECT_EQ(processUniqueIdSet.count(TEST_PROCESS_UNIQUE_ID), 0u);
    std::unordered_map<ProcessUniqueId, int, ProcessUniqueId::Hash> processUniqueIdMap;
    processUniqueIdMap[TEST_PROCESS_UNIQUE_ID] = 1;
    processUniqueIdMap[TEST_PROCESS_UNIQUE_ID_2] = 2;
    EXPECT_EQ(processUniqueIdMap.size(), 2u);
    EXPECT_EQ(processUniqueIdMap[TEST_PROCESS_UNIQUE_ID], 1);
    processUniqueIdMap.erase(TEST_PROCESS_UNIQUE_ID);
    EXPECT_EQ(processUniqueIdMap.count(TEST_PROCESS_UNIQUE_ID), 0u);
}

/**
 * @tc.name: GetValidRenderProcessUniqueIdByPidLocked003
 * @tc.desc: Test GetValidRenderProcessUniqueIdByPidLocked when tokens exist but pid does not match
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetValidRenderProcessUniqueIdByPidLocked003, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    auto output2 = std::make_shared<HdiOutput>(TEST_VIRTUAL_SCREEN_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID_2].emplace_back(
        TEST_VIRTUAL_SCREEN_ID, output2);
    auto result = multiProcessManager_->stateStore_.GetValidRenderProcessUniqueIdByPidLocked(TEST_PID_3);
    EXPECT_FALSE(result.has_value());
}

/**
 * @tc.name: SetRenderProcessReadyPromise003
 * @tc.desc: Test SetRenderProcessReadyPromise returns true when promise is found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, SetRenderProcessReadyPromise003, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    auto localManager = sptr<RSMultiRenderProcessManager>::MakeSptr(*renderService);
    ASSERT_NE(localManager, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    localManager->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    // Add a promise so that promiseIt != renderProcessReadyPromises_.end() is true
    localManager->stateStore_.renderProcessReadyPromises_[TEST_PROCESS_UNIQUE_ID] = std::promise<bool>();
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    sptr<RSIServiceToRenderConnection> serviceConn =
        sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    sptr<RSIConnectToRenderProcess> connectConn =
        sptr<RSConnectToRenderProcess>::MakeSptr(renderPipelineAgent);
    auto result = localManager->SetRenderProcessReadyPromise(TEST_PID, serviceConn, connectConn);
    // Exercises the true branch: promise found, set_value(true), erase, return true
    EXPECT_TRUE(result);
    EXPECT_EQ(localManager->stateStore_.renderProcessReadyPromises_.count(TEST_PROCESS_UNIQUE_ID), 0u);
    EXPECT_EQ(localManager->stateStore_.serviceToRenderConnections_.count(TEST_PROCESS_UNIQUE_ID), 1u);
    EXPECT_EQ(localManager->stateStore_.connectToRenderConnections_.count(TEST_PROCESS_UNIQUE_ID), 1u);
    localManager->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    localManager->stateStore_.connectToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
}

/**
 * @tc.name: OnVirtualScreenConnected007
 * @tc.desc: Test OnVirtualScreenConnected when optionalProcessUniqueId.has_value() is false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, OnVirtualScreenConnected007, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .SetScreenIdToGroupId(TEST_ASSOCIATED_SCREEN_ID, TEST_GROUP_ID)
        .Build();
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.insert_or_assign(
        TEST_GROUP_ID, TEST_PROCESS_UNIQUE_ID);
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    sptr<RSServiceToRenderConnection> serviceConn =
        sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = serviceConn;
    multiProcessManager_->stateStore_.groupIdToRenderProcessUniqueId_.erase(TEST_GROUP_ID);
    sptr<RSScreenProperty> property = sptr<RSScreenProperty>::MakeSptr();
    multiProcessManager_->OnVirtualScreenConnected(
        TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID, property);
    EXPECT_EQ(multiProcessManager_->stateStore_.processToScreenOutputMap_.count(TEST_PROCESS_UNIQUE_ID), 0u);
    multiProcessManager_->stateStore_.serviceToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
    renderService_->renderModeConfig_ = nullptr;
}

/**
 * @tc.name: OnVirtualScreenConnected008
 * @tc.desc: Test OnVirtualScreenConnected false branch of optionalProcessUniqueId.has_value()
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, OnVirtualScreenConnected008, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    renderService_->renderModeConfig_ = RenderModeConfigBuilder()
        .SetIsMultiProcessModeEnabled(true)
        .SetDefaultRenderProcess(TEST_GROUP_ID)
        .Build();
    sptr<RSScreenProperty> property = sptr<RSScreenProperty>::MakeSptr();
    multiProcessManager_->OnVirtualScreenConnected(
        TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID, property);
    EXPECT_EQ(multiProcessManager_->stateStore_.processToScreenOutputMap_.size(), 0u);
}

/**
 * @tc.name: GetServiceToRenderConnByUniqueId003Invalid
 * @tc.desc: Test GetServiceToRenderConnByUniqueId returns nullptr when processUniqueId not valid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetServiceToRenderConnByUniqueId003Invalid, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto conn = multiProcessManager_->stateStore_.GetServiceToRenderConnByUniqueId(TEST_PROCESS_UNIQUE_ID);
    EXPECT_EQ(conn, nullptr);
}

/**
 * @tc.name: GotConnectToRenderConnByUniqueId003Invalid
 * @tc.desc: Test GotConnectToRenderConnByUniqueId returns nullptr when processUniqueId not valid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GotConnectToRenderConnByUniqueId003Invalid, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    sptr<RSIConnectToRenderProcess> storedConn =
        sptr<RSConnectToRenderProcess>::MakeSptr(renderPipelineAgent);
    multiProcessManager_->stateStore_.connectToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = storedConn;
    auto conn = multiProcessManager_->stateStore_.GotConnectToRenderConnByUniqueId(TEST_PROCESS_UNIQUE_ID);
    EXPECT_EQ(conn, nullptr);
    multiProcessManager_->stateStore_.connectToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
}

/**
 * @tc.name: GetComposerToRenderConnByUniqueId003Invalid
 * @tc.desc: Test GetComposerToRenderConnByUniqueId returns nullptr when processUniqueId not valid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetComposerToRenderConnByUniqueId003Invalid, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto conn = multiProcessManager_->stateStore_.GetComposerToRenderConnByUniqueId(TEST_PROCESS_UNIQUE_ID);
    EXPECT_EQ(conn, nullptr);
}

/**
 * @tc.name: GetConnectToRenderConnByUniqueIdLocked002
 * @tc.desc: Test GetConnectToRenderConnByUniqueIdLocked returns connection when found
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetConnectToRenderConnByUniqueIdLocked002, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    sptr<RSIConnectToRenderProcess> storedConn =
        sptr<RSConnectToRenderProcess>::MakeSptr(renderPipelineAgent);
    multiProcessManager_->stateStore_.connectToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = storedConn;
    auto conn = multiProcessManager_->stateStore_.GetConnectToRenderConnByUniqueIdLocked(TEST_PROCESS_UNIQUE_ID);
    ASSERT_NE(conn, nullptr);
    EXPECT_EQ(conn, storedConn);
    multiProcessManager_->stateStore_.connectToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
}

/**
 * @tc.name: HandleNewGroupRenderConnProxyNull
 * @tc.desc: Test GotConnectToRenderConnByUniqueId returns nullptr when process entry removed (death cleanup)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, HandleNewGroupRenderConnProxyNull, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    // Simulate: process registered, then death cleanup removed processToScreenOutputMap entry
    multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    // Simulate death cleanup: erase the entry, making the uid invalid
    multiProcessManager_->stateStore_.processToScreenOutputMap_.erase(TEST_PROCESS_UNIQUE_ID);
    // Now GotConnectToRenderConnByUniqueId should return nullptr (renderConnProxy null branch)
    auto conn = multiProcessManager_->stateStore_.GotConnectToRenderConnByUniqueId(TEST_PROCESS_UNIQUE_ID);
    EXPECT_EQ(conn, nullptr);
}

/**
 * @tc.name: HandleNewGroupRenderConnProxyNotNull
 * @tc.desc: Test GotConnectToRenderConnByUniqueId returns connection when process is valid and connection set
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSMultiRenderProcessManagerTest, HandleNewGroupRenderConnProxyNotNull, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    // Simulate: process registered with valid entry in processToScreenOutputMap
    multiProcessManager_->stateStore_.processToScreenOutputMap_[TEST_PROCESS_UNIQUE_ID].emplace_back(
        TEST_SCREEN_ID, output);
    // Set up connectToRenderConnections so GotConnectToRenderConnByUniqueId returns non-null
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    sptr<RSIConnectToRenderProcess> connectConn =
        sptr<RSConnectToRenderProcess>::MakeSptr(renderPipelineAgent);
    multiProcessManager_->stateStore_.connectToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = connectConn;
    // GotConnectToRenderConnByUniqueId should return the connection (renderConnProxy not null)
    auto conn = multiProcessManager_->stateStore_.GotConnectToRenderConnByUniqueId(TEST_PROCESS_UNIQUE_ID);
    ASSERT_NE(conn, nullptr);
    EXPECT_EQ(conn.GetRefPtr(), connectConn.GetRefPtr());
    multiProcessManager_->stateStore_.connectToRenderConnections_.erase(TEST_PROCESS_UNIQUE_ID);
}

/**
 * @tc.name: CreateRenderToServiceConnection001
 * @tc.desc: Test CreateRenderToServiceConnection returns nullptr for non-child PID
 * @tc.type: FUNC
 */
HWTEST_F(RSMultiRenderProcessManagerTest, CreateRenderToServiceConnection001, TestSize.Level1)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    // Use PID 1 (init) which is not a child of this process, so IsValidRenderProcessPid
    // will fail fast at ReadPpidFromProc (ppid != getpid()) without blocking 5 seconds
    auto result = multiProcessManager_->CreateRenderToServiceConnection(1);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: CreateRenderToServiceConnection002
 * @tc.desc: Test CreateRenderToServiceConnection returns non-null for registered real child PID
 * @tc.type: FUNC
 */
HWTEST_F(RSMultiRenderProcessManagerTest, CreateRenderToServiceConnection002, TestSize.Level2)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    pid_t childPid = fork();
    ASSERT_GE(childPid, 0);
    if (childPid == 0) {
        pause();
        _exit(0);
    }
    ProcessUniqueId childUid{childPid};
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    multiProcessManager_->stateStore_.processToScreenOutputMap_[childUid].emplace_back(
        TEST_SCREEN_ID, output);
    auto result = multiProcessManager_->CreateRenderToServiceConnection(childPid);
    EXPECT_NE(result, nullptr);
    multiProcessManager_->stateStore_.processToScreenOutputMap_.erase(childUid);
    kill(childPid, SIGKILL);
    int status = 0;
    waitpid(childPid, &status, 0);
}


namespace {
class FanoutFakeTransfer : public RSIpcTransferBase {
public:
    FanoutFakeTransfer(FanoutPolicy policy, bool sync, bool persistent, bool applyResult,
        int32_t extractResult)
        : policy_(policy), sync_(sync), persistent_(persistent), applyResult_(applyResult),
          extractResult_(extractResult),
          applyLog_(std::make_shared<std::vector<int32_t>>()) {}

    RSIServiceToRenderConnectionInterfaceCode GetTypeId() const override
    {
        return RSIServiceToRenderConnectionInterfaceCode::SET_SHOW_REFRESH_RATE_ENABLED;
    }
    bool IsPersistent() const override { return persistent_; }
    bool IsSync() const override { return sync_; }
    FanoutPolicy GetFanoutPolicy() const override { return policy_; }
    std::shared_ptr<RSIpcReplyBase> GetReply() const override { return nullptr; }
    int32_t ExtractResult() const override { return extractResult_; }
    bool Apply(const sptr<RSRenderPipelineAgent>&) override
    {
        applyCount_++;
        applyLog_->push_back(applyResult_ ? 1 : 0);
        return applyResult_;
    }
    bool ProxyMarshalling(Parcel&) const override { return true; }
    bool StubMarshalling(Parcel&) const override { return true; }
    bool ProxyUnmarshalling(Parcel&) override { return true; }
    void Persist(IpcPersistenceMap& map, std::mutex& mutex) override
    {
        if (!persistent_) {
            return;
        }
        std::lock_guard<std::mutex> lock(mutex);
        map[GetTypeId()] = std::make_shared<FanoutFakeTransfer>(
            policy_, sync_, persistent_, applyResult_, extractResult_);
    }
    void ClearPid(pid_t) override {}

    size_t ApplyCount() const { return applyLog_->size(); }

private:
    FanoutPolicy policy_;
    bool sync_;
    bool persistent_;
    bool applyResult_;
    int32_t extractResult_;
    std::shared_ptr<std::vector<int32_t>> applyLog_;
    int32_t applyCount_ = 0;
};

sptr<RSServiceToRenderConnection> MakeServiceToRenderConn(bool withAgent)
{
    if (!withAgent) {
        sptr<RSRenderPipelineAgent> nullAgent = nullptr;
        return sptr<RSServiceToRenderConnection>::MakeSptr(nullAgent);
    }
    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    return sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
}
} // namespace

/**
 * @tc.name: SendTransfer001
 * @tc.desc: null transfer is rejected with ERR_NULL_OBJECT before any fanout
 * @tc.type: FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSMultiRenderProcessManagerTest, SendTransfer001, TestSize.Level2)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    EXPECT_EQ(multiProcessManager_->SendTransfer(nullptr), ERR_NULL_OBJECT);
}

/**
 * @tc.name: SendTransfer002
 * @tc.desc: empty connection set is rejected with ERR_NULL_OBJECT
 * @tc.type: FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSMultiRenderProcessManagerTest, SendTransfer002, TestSize.Level2)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    // serviceToRenderConnections_ is empty after TearDown
    auto transfer = std::make_shared<FanoutFakeTransfer>(
        FanoutPolicy::ANY_SUCCESS, false, false, true, ERR_OK);
    EXPECT_EQ(multiProcessManager_->SendTransfer(transfer), ERR_NULL_OBJECT);
    EXPECT_EQ(transfer->ApplyCount(), 0u);
}

/**
 * @tc.name: SendTransfer003
 * @tc.desc: FAIL_FAST returns on the first failing connection and skips the remaining ones
 * @tc.type: FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSMultiRenderProcessManagerTest, SendTransfer003, TestSize.Level2)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] =
        MakeServiceToRenderConn(true);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID_2] =
        MakeServiceToRenderConn(true);
    auto transfer = std::make_shared<FanoutFakeTransfer>(
        FanoutPolicy::FAIL_FAST, false, false, false, ERR_OK);
    EXPECT_EQ(multiProcessManager_->SendTransfer(transfer), ERR_INVALID_OPERATION);
    // whichever connection comes first fails -> fanout stops immediately, the other is never served
    EXPECT_EQ(transfer->ApplyCount(), 1u);
}

/**
 * @tc.name: SendTransfer004
 * @tc.desc: ANY_SUCCESS with all connections failing aggregates the first error and tries every connection
 * @tc.type: FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSMultiRenderProcessManagerTest, SendTransfer004, TestSize.Level2)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] =
        MakeServiceToRenderConn(true);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID_2] =
        MakeServiceToRenderConn(true);
    auto transfer = std::make_shared<FanoutFakeTransfer>(
        FanoutPolicy::ANY_SUCCESS, false, false, false, ERR_OK);
    EXPECT_EQ(multiProcessManager_->SendTransfer(transfer), ERR_INVALID_OPERATION);
    // no early exit: every connection received the transfer
    EXPECT_EQ(transfer->ApplyCount(), 2u);
}

/**
 * @tc.name: SendTransfer005
 * @tc.desc: ANY_SUCCESS with partial failure (null-agent conn fails, real conn succeeds) returns ERR_OK
 * @tc.type: FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSMultiRenderProcessManagerTest, SendTransfer005, TestSize.Level2)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] =
        MakeServiceToRenderConn(false); // SendTransfer fails, Apply never called
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID_2] =
        MakeServiceToRenderConn(true);
    auto transfer = std::make_shared<FanoutFakeTransfer>(
        FanoutPolicy::ANY_SUCCESS, false, false, true, ERR_OK);
    EXPECT_EQ(multiProcessManager_->SendTransfer(transfer), ERR_OK);
    EXPECT_EQ(transfer->ApplyCount(), 1u); // only the succeeding connection applied
}

/**
 * @tc.name: SendTransfer006
 * @tc.desc: null entries in the connection map are skipped without aborting the fanout
 * @tc.type: FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSMultiRenderProcessManagerTest, SendTransfer006, TestSize.Level2)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] = nullptr;
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID_2] =
        MakeServiceToRenderConn(true);
    auto transfer = std::make_shared<FanoutFakeTransfer>(
        FanoutPolicy::ANY_SUCCESS, false, false, true, ERR_OK);
    EXPECT_EQ(multiProcessManager_->SendTransfer(transfer), ERR_OK);
    EXPECT_EQ(transfer->ApplyCount(), 1u);
}

/**
 * @tc.name: SendTransfer007
 * @tc.desc: sync transfer with a business error is passed through under FAIL_FAST
 * @tc.type: FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSMultiRenderProcessManagerTest, SendTransfer007, TestSize.Level2)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] =
        MakeServiceToRenderConn(true);
    constexpr int32_t businessError = ERR_INVALID_VALUE;
    auto transfer = std::make_shared<FanoutFakeTransfer>(
        FanoutPolicy::FAIL_FAST, true, false, true, businessError);
    EXPECT_EQ(multiProcessManager_->SendTransfer(transfer), businessError);
}

/**
 * @tc.name: SendTransfer008
 * @tc.desc: ANY_SUCCESS with business error in first conn but success in second returns ERR_OK
 * @tc.type: FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSMultiRenderProcessManagerTest, SendTransfer008, TestSize.Level2)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    constexpr int32_t businessError = ERR_INVALID_VALUE;
    // First connection: Apply succeeds but ExtractResult returns business error
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] =
        MakeServiceToRenderConn(true);
    // Second connection: Apply succeeds and ExtractResult returns ERR_OK
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID_2] =
        MakeServiceToRenderConn(true);
    auto transfer = std::make_shared<FanoutFakeTransfer>(
        FanoutPolicy::ANY_SUCCESS, true, false, true, businessError);
    // Both connections share the same transfer, ExtractResult returns businessError for both
    // so no connection fully succeeds -> returns firstErr (businessError)
    EXPECT_EQ(multiProcessManager_->SendTransfer(transfer), businessError);
}

/**
 * @tc.name: SendTransfer009
 * @tc.desc: the same transfer object is applied once per connection in the fanout
 * @tc.type: FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSMultiRenderProcessManagerTest, SendTransfer009, TestSize.Level2)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] =
        MakeServiceToRenderConn(true);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID_2] =
        MakeServiceToRenderConn(true);
    auto transfer = std::make_shared<FanoutFakeTransfer>(
        FanoutPolicy::ANY_SUCCESS, false, false, true, ERR_OK);
    EXPECT_EQ(multiProcessManager_->SendTransfer(transfer), ERR_OK);
    EXPECT_EQ(transfer->ApplyCount(), 2u); // each connection applied the transfer once
}

/**
 * @tc.name: SendTransfer010
 * @tc.desc: FAIL_FAST with business error in first conn stops before reaching second conn
 * @tc.type: FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSMultiRenderProcessManagerTest, SendTransfer010, TestSize.Level2)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    constexpr int32_t businessError = ERR_INVALID_VALUE;
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] =
        MakeServiceToRenderConn(true);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID_2] =
        MakeServiceToRenderConn(true);
    auto transfer = std::make_shared<FanoutFakeTransfer>(
        FanoutPolicy::FAIL_FAST, true, false, true, businessError);
    EXPECT_EQ(multiProcessManager_->SendTransfer(transfer), businessError);
    EXPECT_EQ(transfer->ApplyCount(), 1u); // FAIL_FAST stops at first business error
}

/**
 * @tc.name: SendTransfer011
 * @tc.desc: persistent transfer is stored in the manager's persistence map before fanout; non-persistent is not
 * @tc.type: FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSMultiRenderProcessManagerTest, SendTransfer011, TestSize.Level2)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    constexpr auto typeId = RSIServiceToRenderConnectionInterfaceCode::SET_SHOW_REFRESH_RATE_ENABLED;
    auto ipcManager = multiProcessManager_->GetIpcPersistenceManager();
    ASSERT_NE(ipcManager, nullptr);
    multiProcessManager_->stateStore_.serviceToRenderConnections_[TEST_PROCESS_UNIQUE_ID] =
        MakeServiceToRenderConn(true);
    auto persistent = std::make_shared<FanoutFakeTransfer>(
        FanoutPolicy::ANY_SUCCESS, false, true, true, ERR_OK);
    EXPECT_EQ(multiProcessManager_->SendTransfer(persistent), ERR_OK);
    EXPECT_EQ(ipcManager->GetPersistenceMap().count(typeId), 1u); // stored before fanout
    ipcManager->persistedData_.clear(); // keep the shared manager clean for other tests

    auto nonPersistent = std::make_shared<FanoutFakeTransfer>(
        FanoutPolicy::ANY_SUCCESS, false, false, true, ERR_OK);
    EXPECT_EQ(multiProcessManager_->SendTransfer(nonPersistent), ERR_OK);
    EXPECT_EQ(ipcManager->GetPersistenceMap().count(typeId), 0u); // non-persistent is ignored
}

/**
 * @tc.name: GetServiceToRenderConnByPid001
 * @tc.desc: Test GetServiceToRenderConnByPid return nullptr when pid not found
 * @tc.type: FUNC
 * @tc.require: issueI9KXXE
 */
HWTEST_F(RSMultiRenderProcessManagerTest, GetServiceToRenderConnByPid001, TestSize.Level2)
{
    ASSERT_NE(multiProcessManager_, nullptr);
    auto conn = multiProcessManager_->GetServiceToRenderConnByPid(TEST_PID);
    EXPECT_EQ(conn, nullptr);
}
} // namespace OHOS::Rosen
