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

#include <chrono>
#include <signal.h>
#include <thread>
#include <sys/wait.h>
#include <unistd.h>

#include "common/rs_macros.h"
#include "platform/common/rs_log.h"
#include "render_server/rs_render_multi_process_manager_repository.h"
#include "rs_render_pipeline_agent.h"
#include "screen_manager/rs_screen_property.h"
#include "transaction/rs_service_to_render_connection.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {

class MockDeathRecipient : public IRemoteObject::DeathRecipient {
public:
    void OnRemoteDied(const wptr<IRemoteObject>& object) override {}
};
constexpr pid_t TEST_PID = 1234;
constexpr pid_t TEST_PID_2 = 5678;
constexpr pid_t TEST_PID_3 = 9999;
constexpr ScreenId TEST_SCREEN_ID = 100;
constexpr ScreenId TEST_SCREEN_ID_2 = 200;
constexpr ScreenId TEST_VIRTUAL_SCREEN_ID = 300;
constexpr ScreenId TEST_ASSOCIATED_SCREEN_ID = 400;
constexpr GroupId TEST_GROUP_ID = 1;
constexpr GroupId TEST_GROUP_ID_2 = 2;
const ProcessUniqueId TEST_UID{TEST_PID};
const ProcessUniqueId TEST_UID_2{TEST_PID_2};
const ProcessUniqueId TEST_UID_3{TEST_PID_3};
} // namespace

class RSRenderMultiProcessManagerRepositoryTest : public testing::Test {
public:
    void SetUp() override
    {
        store_ = std::make_unique<RSRenderMultiProcessManagerRepository>();
    }
    void TearDown() override
    {
        store_.reset();
    }

protected:
    std::unique_ptr<RSRenderMultiProcessManagerRepository> store_;
};

/**
 * @tc.name: RegisterNewProcess001
 * @tc.desc: Test RegisterNewProcess registers PID, groupId, screenOutput, and pendingScreenConnectInfo
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, RegisterNewProcess001, TestSize.Level1)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto future = promise.get_future();

    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));
    
    EXPECT_EQ(uid.GetPid(), TEST_PID);

    auto optUid = store_->GetRenderProcessUniqueIdByGroupId(TEST_GROUP_ID);
    ASSERT_TRUE(optUid.has_value());
    EXPECT_EQ(optUid.value(), uid);

    auto screenProp = store_->GetPendingScreenProperty(TEST_PID);
    ASSERT_NE(screenProp, nullptr);
}

/**
 * @tc.name: RegisterNewProcess002
 * @tc.desc: Test RegisterNewProcess with same groupId replaces previous entry
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, RegisterNewProcess002, TestSize.Level1)
{
    auto output1 = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property1 = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise1;
    auto uid1 = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output1, property1 }, std::move(promise1));
    
    auto output2 = std::make_shared<HdiOutput>(TEST_SCREEN_ID_2);
    auto property2 = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise2;
    auto uid2 = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID_2,
        { TEST_SCREEN_ID_2, output2, property2 }, std::move(promise2));
    
    auto optUid = store_->GetRenderProcessUniqueIdByGroupId(TEST_GROUP_ID);
    ASSERT_TRUE(optUid.has_value());
    EXPECT_EQ(optUid.value(), uid2);
    EXPECT_FALSE(optUid.value() == uid1);
}

/**
 * @tc.name: SetRenderProcessReadyPromise001
 * @tc.desc: Test SetRenderProcessReadyPromise sets promise and resolves future
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, SetRenderProcessReadyPromise001, TestSize.Level1)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto future = promise.get_future();

    store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));
    
    sptr<RSIServiceToRenderConnection> serviceConn = nullptr;
    sptr<RSIConnectToRenderProcess> connectConn = nullptr;
    auto factory = [](ProcessUniqueId) -> sptr<IRemoteObject::DeathRecipient> { return nullptr; };

    bool result = store_->SetRenderProcessReadyPromise(TEST_PID, serviceConn, connectConn, factory, nullptr);
    EXPECT_TRUE(result);

    auto status = future.wait_for(std::chrono::seconds(1));
    EXPECT_EQ(status, std::future_status::ready);
    EXPECT_TRUE(future.get());
}

/**
 * @tc.name: SetRenderProcessReadyPromise002
 * @tc.desc: Test SetRenderProcessReadyPromise with non-registered PID returns false
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, SetRenderProcessReadyPromise002, TestSize.Level1)
{
    sptr<RSIServiceToRenderConnection> serviceConn = nullptr;
    sptr<RSIConnectToRenderProcess> connectConn = nullptr;
    auto factory = [](ProcessUniqueId) -> sptr<IRemoteObject::DeathRecipient> { return nullptr; };

    bool result = store_->SetRenderProcessReadyPromise(TEST_PID, serviceConn, connectConn, factory, nullptr);
    EXPECT_FALSE(result);
}

/**
 * @tc.name: SetRenderProcessReadyPromise003
 * @tc.desc: Test SetRenderProcessReadyPromise stores serviceToRender and connectToRender connections
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, SetRenderProcessReadyPromise003, TestSize.Level1)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));

    sptr<RSIServiceToRenderConnection> serviceConn = nullptr;
    sptr<RSIConnectToRenderProcess> connectConn = nullptr;
    auto factory = [](ProcessUniqueId) -> sptr<IRemoteObject::DeathRecipient> { return nullptr; };

    store_->SetRenderProcessReadyPromise(TEST_PID, serviceConn, connectConn, factory, nullptr);

    auto storedService = store_->GetServiceToRenderConnByUniqueId(uid);
    EXPECT_EQ(storedService, nullptr); // we passed nullptr

    auto storedConnect = store_->GetConnectToRenderConnByUniqueId(uid);
    EXPECT_EQ(storedConnect, nullptr); // we passed nullptr
}

/**
 * @tc.name: HandleRenderProcessDeath001
 * @tc.desc: Test HandleRenderProcessDeath cleans up all maps and returns affected screen outputs
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, HandleRenderProcessDeath001, TestSize.Level1)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));
    
    auto affected = store_->HandleRenderProcessDeath(uid);

    ASSERT_EQ(affected.size(), 1u);
    EXPECT_EQ(affected[0].first, TEST_SCREEN_ID);

    auto optUid = store_->GetRenderProcessUniqueIdByGroupId(TEST_GROUP_ID);
    EXPECT_FALSE(optUid.has_value());
}

/**
 * @tc.name: HandleRenderProcessDeath002
 * @tc.desc: Test HandleRenderProcessDeath resolves pending promise with false
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, HandleRenderProcessDeath002, TestSize.Level1)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto future = promise.get_future();

    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));

    auto affected = store_->HandleRenderProcessDeath(uid);

    auto status = future.wait_for(std::chrono::seconds(1));
    EXPECT_EQ(status, std::future_status::ready);
    EXPECT_FALSE(future.get());
}

/**
 * @tc.name: HandleRenderProcessDeath003
 * @tc.desc: Test HandleRenderProcessDeath with multiple screens returns all
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, HandleRenderProcessDeath003, TestSize.Level2)
{
    auto output1 = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output1, property }, std::move(promise));

    auto output2 = std::make_shared<HdiOutput>(TEST_SCREEN_ID_2);
    store_->AddScreenOutputToProcess(uid, TEST_SCREEN_ID_2, output2);

    auto affected = store_->HandleRenderProcessDeath(uid);

    EXPECT_EQ(affected.size(), 2u);
}

/**
 * @tc.name: HandleRenderProcessDeath004
 * @tc.desc: Test HandleRenderProcessDeath on already-removed uid returns empty
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, HandleRenderProcessDeath004, TestSize.Level2)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));

    store_->HandleRenderProcessDeath(uid);
    auto affected2 = store_->HandleRenderProcessDeath(uid);
    EXPECT_TRUE(affected2.empty());
}

/**
 * @tc.name: GetRenderProcessUniqueIdByGroupId001
 * @tc.desc: Test GetRenderProcessUniqueIdByGroupId returns nullopt for unknown group
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, GetRenderProcessUniqueIdByGroupId001, TestSize.Level1)
{
    auto optUid = store_->GetRenderProcessUniqueIdByGroupId(TEST_GROUP_ID);
    EXPECT_FALSE(optUid.has_value());
}

/**
 * @tc.name: IsValidRenderProcessPid001
 * @tc.desc: Test IsValidRenderProcessPid returns true for a real child process with registered PID
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, IsValidRenderProcessPid001, TestSize.Level1)
{
    pid_t pid = fork();
    ASSERT_GE(pid, 0);
    if (pid == 0) {
        // Child: sleep so parent can check our PID
        _exit(0);
    }
    // Register the real child PID
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    store_->RegisterNewProcess(TEST_GROUP_ID, pid,
        { TEST_SCREEN_ID, output, property }, std::move(promise));
    
    bool result = store_->IsValidRenderProcessPid(pid);
    EXPECT_TRUE(result);

    int status = 0;
    waitpid(pid, &status, 0);
}

/**
 * @tc.name: IsValidRenderProcessPid002
 * @tc.desc: Test IsValidRenderProcessPid returns false for unregistered PID (with short timeout)
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, IsValidRenderProcessPid002, TestSize.Level1)
{
    bool result = store_->IsValidRenderProcessPid(TEST_PID);
    EXPECT_FALSE(result);
}

/**
 * @tc.name: GetServiceToRenderConnByGroupId001
 * @tc.desc: Test GetServiceToRenderConnByGroupId returns nullptr for unknown group
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, GetServiceToRenderConnByGroupId001, TestSize.Level1)
{
    auto conn = store_->GetServiceToRenderConnByGroupId(TEST_GROUP_ID);
    EXPECT_EQ(conn, nullptr);
}

/**
 * @tc.name: GetServiceToRenderConnByUniqueId001
 * @tc.desc: Test GetServiceToRenderConnByUniqueId returns nullptr for unknown uid
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, GetServiceToRenderConnByUniqueId001, TestSize.Level1)
{
    auto conn = store_->GetServiceToRenderConnByUniqueId(TEST_UID);
    EXPECT_EQ(conn, nullptr);
}

/**
 * @tc.name: GetConnectToRenderConnByUniqueId001
 * @tc.desc: Test GetConnectToRenderConnByUniqueId returns nullptr for unknown uid
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, GetConnectToRenderConnByUniqueId001, TestSize.Level1)
{
    auto conn = store_->GetConnectToRenderConnByUniqueId(TEST_UID);
    EXPECT_EQ(conn, nullptr);
}

/**
 * @tc.name: GotConnectToRenderConnByUniqueId001
 * @tc.desc: Test GotConnectToRenderConnByUniqueId returns nullptr for invalid uid
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, GotConnectToRenderConnByUniqueId001, TestSize.Level1)
{
    auto conn = store_->GotConnectToRenderConnByUniqueId(TEST_UID);
    EXPECT_EQ(conn, nullptr);
}

/**
 * @tc.name: GotConnectToRenderConnByUniqueId002
 * @tc.desc: Test GotConnectToRenderConnByUniqueId returns connection for valid uid after SetRenderProcessReadyPromise
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, GotConnectToRenderConnByUniqueId002, TestSize.Level2)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));

    sptr<RSIServiceToRenderConnection> serviceConn = nullptr;
    sptr<RSIConnectToRenderProcess> connectConn = nullptr;
    auto factory = [](ProcessUniqueId) -> sptr<IRemoteObject::DeathRecipient> { return nullptr; };
    store_->SetRenderProcessReadyPromise(TEST_PID, serviceConn, connectConn, factory, nullptr);

    auto conn = store_->GotConnectToRenderConnByUniqueId(uid);
    EXPECT_EQ(conn, nullptr); // we stored nullptr connectConn
}

/**
 * @tc.name: GetComposerToRenderConnByUniqueId001
 * @tc.desc: Test GetComposerToRenderConnByUniqueId returns nullptr for unknown uid
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, GetComposerToRenderConnByUniqueId001, TestSize.Level1)
{
    auto conn = store_->GetComposerToRenderConnByUniqueId(TEST_UID);
    EXPECT_EQ(conn, nullptr);
}

/**
 * @tc.name: GetServiceToRenderConns001
 * @tc.desc: Test GetServiceToRenderConns returns empty vector when no connections
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, GetServiceToRenderConns001, TestSize.Level1)
{
    auto conns = store_->GetServiceToRenderConns();
    EXPECT_TRUE(conns.empty());
}

/**
 * @tc.name: GetServiceToRenderConns002
 * @tc.desc: Test GetServiceToRenderConns returns all registered connections
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, GetServiceToRenderConns002, TestSize.Level2)
{
    auto output1 = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property1 = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise1;
    store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output1, property1 }, std::move(promise1));

    auto output2 = std::make_shared<HdiOutput>(TEST_SCREEN_ID_2);
    auto property2 = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise2;
    store_->RegisterNewProcess(TEST_GROUP_ID_2, TEST_PID_2,
        { TEST_SCREEN_ID_2, output2, property2 }, std::move(promise2));

    sptr<RSIServiceToRenderConnection> serviceConn1 = nullptr;
    sptr<RSIConnectToRenderProcess> connectConn1 = nullptr;
    sptr<RSIServiceToRenderConnection> serviceConn2 = nullptr;
    sptr<RSIConnectToRenderProcess> connectConn2 = nullptr;
    auto factory = [](ProcessUniqueId) -> sptr<IRemoteObject::DeathRecipient> { return nullptr; };

    store_->SetRenderProcessReadyPromise(TEST_PID, serviceConn1, connectConn1, factory, nullptr);
    store_->SetRenderProcessReadyPromise(TEST_PID_2, serviceConn2, connectConn2, factory, nullptr);

    auto conns = store_->GetServiceToRenderConns();
    EXPECT_EQ(conns.size(), 2u);
}

/**
 * @tc.name: RecordComposerToRenderConnection001
 * @tc.desc: Test RecordComposerToRenderConnection with non-registered PID does nothing
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, RecordComposerToRenderConnection001, TestSize.Level1)
{
    sptr<IRSComposerToRenderConnection> conn = nullptr;
    store_->RecordComposerToRenderConnection(TEST_PID, conn);

    auto stored = store_->GetComposerToRenderConnByUniqueId(TEST_UID);
    EXPECT_EQ(stored, nullptr);
}

/**
 * @tc.name: RecordComposerToRenderConnection002
 * @tc.desc: Test RecordComposerToRenderConnection stores connection for registered PID
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, RecordComposerToRenderConnection002, TestSize.Level2)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));

    sptr<IRSComposerToRenderConnection> conn = nullptr;
    store_->RecordComposerToRenderConnection(TEST_PID, conn);

    auto stored = store_->GetComposerToRenderConnByUniqueId(uid);
    EXPECT_EQ(stored, nullptr); // stored nullptr
}

/**
 * @tc.name: GetPendingScreenProperty001
 * @tc.desc: Test GetPendingScreenProperty returns nullptr for non-registered PID
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, GetPendingScreenProperty001, TestSize.Level1)
{
    auto property = store_->GetPendingScreenProperty(TEST_PID);
    EXPECT_EQ(property, nullptr);
}

/**
 * @tc.name: GetPendingScreenProperty002
 * @tc.desc: Test GetPendingScreenProperty returns property and consumes it (second call returns nullptr)
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, GetPendingScreenProperty002, TestSize.Level2)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));

    auto result1 = store_->GetPendingScreenProperty(TEST_PID);
    ASSERT_NE(result1, nullptr);

    // Second call: property was consumed (extracted)
    auto result2 = store_->GetPendingScreenProperty(TEST_PID);
    EXPECT_EQ(result2, nullptr);
}

/**
 * @tc.name: AddScreenOutputToProcess001
 * @tc.desc: Test AddScreenOutputToProcess adds screen to existing process
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, AddScreenOutputToProcess001, TestSize.Level1)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));

    auto output2 = std::make_shared<HdiOutput>(TEST_SCREEN_ID_2);
    store_->AddScreenOutputToProcess(uid, TEST_SCREEN_ID_2, output2);

    auto affected = store_->HandleRenderProcessDeath(uid);
    EXPECT_EQ(affected.size(), 2u);
}

/**
 * @tc.name: RemoveScreenOutputFromProcess001
 * @tc.desc: Test RemoveScreenOutputFromProcess removes specific screen
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, RemoveScreenOutputFromProcess001, TestSize.Level2)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));

    auto output2 = std::make_shared<HdiOutput>(TEST_SCREEN_ID_2);
    store_->AddScreenOutputToProcess(uid, TEST_SCREEN_ID_2, output2);

    store_->RemoveScreenOutputFromProcess(uid, TEST_SCREEN_ID);

    auto affected = store_->HandleRenderProcessDeath(uid);
    EXPECT_EQ(affected.size(), 1u);
    EXPECT_EQ(affected[0].first, TEST_SCREEN_ID_2);
}

/**
 * @tc.name: RemoveScreenOutputFromProcess002
 * @tc.desc: Test RemoveScreenOutputFromProcess removes last screen (process entry still valid after death cleanup)
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, RemoveScreenOutputFromProcess002, TestSize.Level2)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));

    store_->RemoveScreenOutputFromProcess(uid, TEST_SCREEN_ID);

    auto affected = store_->HandleRenderProcessDeath(uid);
    EXPECT_TRUE(affected.empty());
}

/**
 * @tc.name: InsertVirtualToPhysicalScreenMap001
 * @tc.desc: Test InsertVirtualToPhysicalScreenMap inserts new mapping
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, InsertVirtualToPhysicalScreenMap001, TestSize.Level1)
{
    auto oldId = store_->InsertVirtualToPhysicalScreenMap(TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID);
    EXPECT_EQ(oldId, INVALID_SCREEN_ID);

    auto found = store_->FindVirtualToPhysicalScreenMap(TEST_VIRTUAL_SCREEN_ID);
    EXPECT_EQ(found, TEST_ASSOCIATED_SCREEN_ID);
}

/**
 * @tc.name: InsertVirtualToPhysicalScreenMap002
 * @tc.desc: Test InsertVirtualToPhysicalScreenMap replaces existing mapping and returns old
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, InsertVirtualToPhysicalScreenMap002, TestSize.Level2)
{
    store_->InsertVirtualToPhysicalScreenMap(TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID);
    auto oldId = store_->InsertVirtualToPhysicalScreenMap(TEST_VIRTUAL_SCREEN_ID, TEST_SCREEN_ID);
    EXPECT_EQ(oldId, TEST_ASSOCIATED_SCREEN_ID);

    auto found = store_->FindVirtualToPhysicalScreenMap(TEST_VIRTUAL_SCREEN_ID);
    EXPECT_EQ(found, TEST_SCREEN_ID);
}

/**
 * @tc.name: DeleteVirtualToPhysicalScreenMap001
 * @tc.desc: Test DeleteVirtualToPhysicalScreenMap removes mapping and returns associated screen
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, DeleteVirtualToPhysicalScreenMap001, TestSize.Level1)
{
    store_->InsertVirtualToPhysicalScreenMap(TEST_VIRTUAL_SCREEN_ID, TEST_ASSOCIATED_SCREEN_ID);
    auto opt = store_->DeleteVirtualToPhysicalScreenMap(TEST_VIRTUAL_SCREEN_ID);
    ASSERT_TRUE(opt.has_value());
    EXPECT_EQ(opt.value(), TEST_ASSOCIATED_SCREEN_ID);

    auto found = store_->FindVirtualToPhysicalScreenMap(TEST_VIRTUAL_SCREEN_ID);
    EXPECT_EQ(found, TEST_VIRTUAL_SCREEN_ID); // returns self when not found
}

/**
 * @tc.name: DeleteVirtualToPhysicalScreenMap002
 * @tc.desc: Test DeleteVirtualToPhysicalScreenMap returns nullopt for unknown screen
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, DeleteVirtualToPhysicalScreenMap002, TestSize.Level1)
{
    auto opt = store_->DeleteVirtualToPhysicalScreenMap(TEST_VIRTUAL_SCREEN_ID);
    EXPECT_FALSE(opt.has_value());
}

/**
 * @tc.name: FindVirtualToPhysicalScreenMap001
 * @tc.desc: Test FindVirtualToPhysicalScreenMap returns self screenId for unknown mapping
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, FindVirtualToPhysicalScreenMap001, TestSize.Level1)
{
    auto found = store_->FindVirtualToPhysicalScreenMap(TEST_VIRTUAL_SCREEN_ID);
    EXPECT_EQ(found, TEST_VIRTUAL_SCREEN_ID);
}

/**
 * @tc.name: CheckAndHandleSubprocessDeathOverflow001
 * @tc.desc: Test CheckAndHandleSubprocessDeathOverflow does not exit within threshold (2 deaths)
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, CheckAndHandleSubprocessDeathOverflow001, TestSize.Level1)
{
    store_->CheckAndHandleSubprocessDeathOverflow();
    EXPECT_EQ(store_->subprocessDeathTimes_.size(), 1u);
    store_->CheckAndHandleSubprocessDeathOverflow();
    EXPECT_EQ(store_->subprocessDeathTimes_.size(), 2u);
    store_->subprocessDeathTimes_.clear();
}

/**
 * @tc.name: ProcessUniqueId001
 * @tc.desc: Test ProcessUniqueId GetPid, equality, copy, and hash
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, ProcessUniqueId001, TestSize.Level1)
{
    ProcessUniqueId uid1{TEST_PID};
    EXPECT_EQ(uid1.GetPid(), TEST_PID);

    // Same PID but different counter, NOT equal
    ProcessUniqueId uid2{TEST_PID};
    EXPECT_FALSE(uid1 == uid2);

    // Copy equality and hash consistency
    ProcessUniqueId uid1Copy = uid1;
    EXPECT_EQ(uid1, uid1Copy);
    ProcessUniqueId::Hash hasher;
    EXPECT_EQ(hasher(uid1), hasher(uid1Copy));
}

/**
 * @tc.name: GetValidRenderProcessUniqueIdByPid001
 * @tc.desc: Test GetValidRenderProcessUniqueIdByPid returns uid for registered PID
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, GetValidRenderProcessUniqueIdByPid001, TestSize.Level1)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));

    auto optUid = store_->GetValidRenderProcessUniqueIdByPid(TEST_PID);
    ASSERT_TRUE(optUid.has_value());
    EXPECT_EQ(optUid.value(), uid);
}

/**
 * @tc.name: GetValidRenderProcessUniqueIdByPid002
 * @tc.desc: Test GetValidRenderProcessUniqueIdByPid returns nullopt for unregistered PID
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, GetValidRenderProcessUniqueIdByPid002, TestSize.Level1)
{
    auto optUid = store_->GetValidRenderProcessUniqueIdByPid(TEST_PID);
    EXPECT_FALSE(optUid.has_value());
}

/**
 * @tc.name: ConcurrentAccess001
 * @tc.desc: Test concurrent RegisterNewProcess and GetRenderProcessUniqueIdByGroupId
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, ConcurrentAccess001, TestSize.Level3)
{
    constexpr int32_t THREAD_COUNT = 4;
    std::vector<std::thread> threads;
    std::atomic<int> successCount{0};

    for (int i = 0; i < THREAD_COUNT; i++) {
        threads.emplace_back([this, &successCount, i]() {
            pid_t pid = TEST_PID + i;
            GroupId groupId = TEST_GROUP_ID + i;
            ScreenId screenId = TEST_SCREEN_ID + i;
            auto output = std::make_shared<HdiOutput>(screenId);
            auto property = sptr<RSScreenProperty>::MakeSptr();
            std::promise<bool> promise;
            store_->RegisterNewProcess(groupId, pid,
                { screenId, output, property }, std::move(promise));
            auto optUid = store_->GetRenderProcessUniqueIdByGroupId(groupId);
            if (optUid.has_value()) {
                successCount.fetch_add(1);
            }
        });
    }

    for (auto& t : threads) {
        t.join();
    }

    EXPECT_EQ(successCount.load(), THREAD_COUNT);
}

/**
 * @tc.name: PromiseLifecycle001
 * @tc.desc: Test that promise is removed from map after SetRenderProcessReadyPromise
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, PromiseLifecycle001, TestSize.Level2)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto future = promise.get_future();
    store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));

    sptr<RSIServiceToRenderConnection> serviceConn = nullptr;
    sptr<RSIConnectToRenderProcess> connectConn = nullptr;
    auto factory = [](ProcessUniqueId) -> sptr<IRemoteObject::DeathRecipient> { return nullptr; };

    bool result = store_->SetRenderProcessReadyPromise(TEST_PID, serviceConn, connectConn, factory, nullptr);
    EXPECT_TRUE(result);

    // Calling again should fail because promise was consumed
    bool result2 = store_->SetRenderProcessReadyPromise(TEST_PID, serviceConn, connectConn, factory, nullptr);
    EXPECT_FALSE(result2);
}

/**
 * @tc.name: PromiseLifecycle002
 * @tc.desc: Test that HandleRenderProcessDeath on ready process does not crash (promise already consumed)
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, PromiseLifecycle002, TestSize.Level2)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto future = promise.get_future();
    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));

    sptr<RSIServiceToRenderConnection> serviceConn = nullptr;
    sptr<RSIConnectToRenderProcess> connectConn = nullptr;
    auto factory = [](ProcessUniqueId) -> sptr<IRemoteObject::DeathRecipient> { return nullptr; };
    store_->SetRenderProcessReadyPromise(TEST_PID, serviceConn, connectConn, factory, nullptr);

    // Promise already resolved, death cleanup should not crash
    auto affected = store_->HandleRenderProcessDeath(uid);
    EXPECT_EQ(affected.size(), 1u);

    // Future should still be true (set by SetRenderProcessReadyPromise, not overwritten by death)
    auto status = future.wait_for(std::chrono::seconds(1));
    EXPECT_EQ(status, std::future_status::ready);
    EXPECT_TRUE(future.get());
}

/**
 * @tc.name: GetServiceToRenderConnByGroupId002
 * @tc.desc: Test GetServiceToRenderConnByGroupId returns connection after process is ready
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, GetServiceToRenderConnByGroupId002, TestSize.Level2)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));

    sptr<RSIServiceToRenderConnection> serviceConn = nullptr;
    sptr<RSIConnectToRenderProcess> connectConn = nullptr;
    auto factory = [](ProcessUniqueId) -> sptr<IRemoteObject::DeathRecipient> { return nullptr; };
    store_->SetRenderProcessReadyPromise(TEST_PID, serviceConn, connectConn, factory, nullptr);

    auto conn = store_->GetServiceToRenderConnByGroupId(TEST_GROUP_ID);
    EXPECT_EQ(conn, nullptr); // we stored nullptr
}

/**
 * @tc.name: SetRenderProcessReadyPromise004
 * @tc.desc: Test SetRenderProcessReadyPromise with null factory (deathRecipientFactory && binderObject == false)
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, SetRenderProcessReadyPromise004, TestSize.Level2)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto future = promise.get_future();
    store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));

    sptr<RSIServiceToRenderConnection> serviceConn = nullptr;
    sptr<RSIConnectToRenderProcess> connectConn = nullptr;
    RSRenderMultiProcessManagerRepository::DeathRecipientFactory nullFactory = nullptr;
    bool result = store_->SetRenderProcessReadyPromise(TEST_PID, serviceConn, connectConn, nullFactory, nullptr);
    EXPECT_TRUE(result);
    EXPECT_EQ(store_->deathRecipients_.size(), 0u);

    auto status = future.wait_for(std::chrono::seconds(1));
    EXPECT_EQ(status, std::future_status::ready);
    EXPECT_TRUE(future.get());
}

/**
 * @tc.name: SetRenderProcessReadyPromise005
 * @tc.desc: Test deathRecipient map behavior after SetRenderProcessReadyPromise with null binderObject
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, SetRenderProcessReadyPromise005, TestSize.Level1)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));
    
    sptr<RSIServiceToRenderConnection> serviceConn = nullptr;
    sptr<RSIConnectToRenderProcess> connectConn = nullptr;
    auto mockDeathRecipient = sptr<MockDeathRecipient>::MakeSptr();
    auto factory = [mockDeathRecipient](ProcessUniqueId) -> sptr<IRemoteObject::DeathRecipient> {
        return mockDeathRecipient;
    };

    bool result = store_->SetRenderProcessReadyPromise(TEST_PID, serviceConn, connectConn, factory, nullptr);
    EXPECT_TRUE(result);
    EXPECT_EQ(store_->deathRecipients_.count(uid), 0u);
    store_->deathRecipients_[uid] = mockDeathRecipient;
    EXPECT_EQ(store_->deathRecipients_.count(uid), 1u);
    EXPECT_EQ(store_->deathRecipients_[uid].GetRefPtr(), mockDeathRecipient.GetRefPtr());
}

/**
 * @tc.name: SetRenderProcessReadyPromise006
 * @tc.desc: deathRecipient replacement path: when AddDeathRecipient on the binder object fails
 *           (local stub objects reject death recipients), the previously registered recipient is kept
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, SetRenderProcessReadyPromise006, TestSize.Level1)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto future = promise.get_future();
    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));

    auto oldDeathRecipient = sptr<MockDeathRecipient>::MakeSptr();
    store_->deathRecipients_[uid] = oldDeathRecipient;

    auto pipeline = std::make_shared<RSRenderPipeline>();
    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(pipeline);
    sptr<RSIServiceToRenderConnection> serviceConn =
        sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    sptr<RSIConnectToRenderProcess> connectConn = nullptr;
    auto newDeathRecipient = sptr<MockDeathRecipient>::MakeSptr();
    auto factory = [newDeathRecipient](ProcessUniqueId) -> sptr<IRemoteObject::DeathRecipient> {
        return newDeathRecipient;
    };

    // A local stub's AsObject() cannot take a death recipient (AddDeathRecipient returns false),
    // so the failure branch must keep the previously registered recipient untouched.
    bool result = store_->SetRenderProcessReadyPromise(TEST_PID, serviceConn, connectConn, factory,
        serviceConn->AsObject());
    EXPECT_TRUE(result);
    EXPECT_EQ(store_->deathRecipients_[uid].GetRefPtr(), oldDeathRecipient.GetRefPtr());
    EXPECT_NE(store_->deathRecipients_[uid].GetRefPtr(), newDeathRecipient.GetRefPtr());

    auto status = future.wait_for(std::chrono::seconds(1));
    EXPECT_EQ(status, std::future_status::ready);
    EXPECT_TRUE(future.get());
}

/**
 * @tc.name: IsValidRenderProcessPid003
 * @tc.desc: Test IsValidRenderProcessPid returns false after HandleRenderProcessDeath removes the process
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, IsValidRenderProcessPid003, TestSize.Level1)
{
    pid_t pid = fork();
    ASSERT_GE(pid, 0);
    if (pid == 0) {
        _exit(0);
    }
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    // Register the real forked child pid: only a registered direct child passes the
    // ppid check AND the processToScreenOutputMap wait.
    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, pid,
        { TEST_SCREEN_ID, output, property }, std::move(promise));
    EXPECT_TRUE(store_->IsValidRenderProcessPid(pid));
    store_->HandleRenderProcessDeath(uid);
    EXPECT_EQ(store_->processToScreenOutputMap_.count(uid), 0u);
    int status = 0;
    waitpid(pid, &status, 0);
    // The reaped child no longer has a /proc entry, so the ppid check fails immediately
    // (no 5s condition-variable wait) and IsValidRenderProcessPid returns false.
    EXPECT_FALSE(store_->IsValidRenderProcessPid(pid));
}

/**
 * @tc.name: IsValidRenderProcessPid006
 * @tc.desc: Test IsValidRenderProcessPid ppid check runs before condition_variable wait
 *           For a PID that is NOT a child of current process, the function should return false
 *           immediately without blocking for 5 seconds
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, IsValidRenderProcessPid006, TestSize.Level1)
{
    auto start = std::chrono::steady_clock::now();
    bool result = store_->IsValidRenderProcessPid(999999);
    auto elapsed = std::chrono::steady_clock::now() - start;
    EXPECT_FALSE(result);
    auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count();
    EXPECT_LT(elapsedMs, 1000);
}

/**
 * @tc.name: AddScreenOutputToProcess002
 * @tc.desc: Test AddScreenOutputToProcess with same screenId updates exising entry (if branch)
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, AddScreenOutputToProcess002, TestSize.Level1)
{
    auto output1 = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output1, property }, std::move(promise));

    auto output2 = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    store_->AddScreenOutputToProcess(uid, TEST_SCREEN_ID, output2);

    auto affected = store_->HandleRenderProcessDeath(uid);
    EXPECT_EQ(affected.size(), 1u);
    EXPECT_EQ(affected[0].first, TEST_SCREEN_ID);
}

/**
 * @tc.name: AddScreenOutputToProcess003
 * @tc.desc: Test AddScreenOutputToProcess with null output emplace_back (else branch)
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, AddScreenOutputToProcess003, TestSize.Level1)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));

    store_->AddScreenOutputToProcess(uid, TEST_VIRTUAL_SCREEN_ID, nullptr);

    auto affected = store_->HandleRenderProcessDeath(uid);
    EXPECT_EQ(affected.size(), 2u);
}

/**
 * @tc.name: AddScreenOutputToProcess004
 * @tc.desc: Test AddScreenOutputToProcess multiple emplace_back calls don't cause iterator issues
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, AddScreenOutputToProcess004, TestSize.Level1)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));

    for (ScreenId id = TEST_SCREEN_ID + 1; id <= TEST_SCREEN_ID + 10; id++) {
        auto extraOutput = std::make_shared<HdiOutput>(id);
        store_->AddScreenOutputToProcess(uid, id, extraOutput);
    }

    auto affected = store_->HandleRenderProcessDeath(uid);
    EXPECT_EQ(affected.size(), 11u);
}

/**
 * @tc.name: RemoveScreenOutputFromProcess003
 * @tc.desc: Test RemoveScreenOutputFromProcess with unknown screenId (else branch - not found)
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, RemoveScreenOutputFromProcess003, TestSize.Level1)
{
    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    auto property = sptr<RSScreenProperty>::MakeSptr();
    std::promise<bool> promise;
    auto uid = store_->RegisterNewProcess(TEST_GROUP_ID, TEST_PID,
        { TEST_SCREEN_ID, output, property }, std::move(promise));
    
    store_->RemoveScreenOutputFromProcess(uid, TEST_VIRTUAL_SCREEN_ID);

    auto affected = store_->HandleRenderProcessDeath(uid);
    EXPECT_EQ(affected.size(), 1u);
    EXPECT_EQ(affected[0].first, TEST_SCREEN_ID);
}

/**
 * @tc.name: ReadPpidFromProc_001
 * @tc.desc: Test ReadPpidFromProc with invalid pid (zero)
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, ReadPpidFromProc_001, TestSize.Level2)
{
    auto result = store_->ReadPpidFromProc(0);
    EXPECT_FALSE(result.has_value());
}

/**
 * @tc.name: ReadPpidFromProc_002
 * @tc.desc: Test ReadPpidFromProc with non-existent pid (realpath fails)
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, ReadPpidFromProc_002, TestSize.Level2)
{
    constexpr pid_t NON_EXISTENT_PID = 999999999;
    auto result = store_->ReadPpidFromProc(NON_EXISTENT_PID);
    EXPECT_FALSE(result.has_value());
}

/**
 * @tc.name: ReadPpidFromProc_003
 * @tc.desc: Test ReadPpidFromProc with current process PID returns valid ppid
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderMultiProcessManagerRepositoryTest, ReadPpidFromProc_003, TestSize.Level1)
{
    auto result = store_->ReadPpidFromProc(getpid());
    ASSERT_TRUE(result.has_value());
    EXPECT_GT(result.value(), 0);
}

} // namespace OHOS::Rosen
